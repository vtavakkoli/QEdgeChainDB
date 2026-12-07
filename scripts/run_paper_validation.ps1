param(
    [ValidateSet("pilot", "paper", "extended", "targeted", "netem", "iptables")][string]$Profile = "pilot",
    [string]$Campaign = "",
    [int]$MaxRuns = 0,
    [switch]$PlanOnly,
    [switch]$RerunFailed,
    [switch]$SkipHttpStudy,
    [switch]$SkipResearchStudies,
    [switch]$SkipMatrix
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
if (-not $Campaign) { $Campaign = "$Profile-" + (Get-Date -Format "yyyyMMdd-HHmmss") }
if ($Campaign -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$') { throw "Invalid campaign identifier" }
$root = "/app/result/paper/$Campaign"
$matrixRoot = "/result/experiments/paper/$Campaign"
$config = switch ($Profile) {
    "pilot" {"paper-pilot.yaml"}
    "paper" {"paper-reproduction.yaml"}
    "extended" {"one-day-5-repetitions.yaml"}
    "targeted" {"regression-timeout.yaml"}
    "netem" {"regression-netem.yaml"}
    "iptables" {"regression-iptables.yaml"}
}
function Invoke-Docker([string[]]$CommandArgs) {
    & docker @CommandArgs
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed ($LASTEXITCODE): $($CommandArgs -join ' ')" }
}
Invoke-Docker @("compose","build","test","experiment")
$hostRoot = Join-Path "result/paper" $Campaign
New-Item -ItemType Directory -Force $hostRoot | Out-Null
if (-not (Test-Path (Join-Path $hostRoot "host-manifest.json"))) {
    $revision = (& git rev-parse HEAD | Out-String).Trim()
    $dirty = (& git status --porcelain --untracked-files=no | Out-String).Trim()
    if ($dirty) { Write-Warning "Local tracked changes detected. Continuing; the manifest marks this run as a modified checkout." }
    $image = (& docker image inspect qedgechaindb:0.2.0 --format '{{.Id}}' | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw "Cannot identify test image" }
    @{commit=$revision;working_tree_modified=[bool]$dirty;image_id=$image;profile=$Profile;campaign=$Campaign;date_utc=(Get-Date).ToUniversalTime().ToString("o");docker_version=(& docker version --format '{{.Server.Version}}' | Out-String).Trim();host_os=[System.Environment]::OSVersion.VersionString;logical_cpus=[System.Environment]::ProcessorCount} | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $hostRoot "host-manifest.json")
} else {
    $previous = Get-Content (Join-Path $hostRoot "host-manifest.json") -Raw | ConvertFrom-Json
    $revision = (& git rev-parse HEAD | Out-String).Trim()
    $image = (& docker image inspect qedgechaindb:0.2.0 --format '{{.Id}}' | Out-String).Trim()
    if ($previous.commit -ne $revision -or $previous.image_id -ne $image -or $previous.profile -ne $Profile) { throw "Source/image/profile differs from the original campaign. Use a new Campaign name." }
}
$matrix = @("compose","--profile","experiment","run","--rm","--no-deps","experiment","python","-m","edgechaindb.experiments.runner","--config","/app/experiments/$config","--result-dir",$matrixRoot,"--resume","--report-every","1")
if ($MaxRuns -gt 0) { $matrix += @("--max-runs","$MaxRuns") }
if ($RerunFailed) { $matrix += @("--rerun-failed") }
if ($PlanOnly) { Invoke-Docker ($matrix + @("--dry-run")); return }
if ($Profile -in @("targeted","netem","iptables")) { $SkipHttpStudy=$true; $SkipResearchStudies=$true }
$studyProfile = if ($Profile -eq "pilot") { "pilot" } else { "full" }
$researchProfile = if ($Profile -eq "pilot") { "smoke" } else { "full" }
$reps = if ($Profile -eq "pilot") { "2" } else { "10" }
$testArgs = @("compose","run","--rm","--no-deps","test","python","-m")
function Assert-SuccessfulStage([string]$Path, [string]$Evidence, [string]$Kind) {
    if (-not (Test-Path $Path)) { return }
    $target = Join-Path $Path $Evidence
    if (-not (Test-Path $target)) { throw "Incomplete stage $Path. Preserve evidence and choose a new campaign or explicitly skip that stage." }
    $data = Get-Content $target -Raw | ConvertFrom-Json
    if ($Kind -eq "http" -and ($data.failed -ne 0 -or $data.passed -ne $data.planned)) { throw "Failed HTTP study: $Path" }
    if ($Kind -eq "pq" -and -not $data.artifacts) { throw "Incomplete PQ study: $Path" }
}
if (-not $SkipHttpStudy) { Assert-SuccessfulStage (Join-Path $hostRoot "http-study") "summary.json" "http" }
if (-not $SkipResearchStudies) { Assert-SuccessfulStage (Join-Path $hostRoot "pq-study") "manifest.json" "pq" }
if (-not $SkipHttpStudy -and -not (Test-Path (Join-Path $hostRoot "http-study"))) {
    Invoke-Docker ($testArgs + @("edgechaindb.benchmarks.paper_system","--profile",$studyProfile,"--out","$root/http-study"))
}
if (-not $SkipResearchStudies) {
    if (-not (Test-Path (Join-Path $hostRoot "pq-study"))) { Invoke-Docker ($testArgs + @("edgechaindb.benchmarks.pq_research","--profile",$researchProfile,"--out","$root/pq-study")) }
    if (-not (Test-Path (Join-Path $hostRoot "bft.json"))) { Invoke-Docker ($testArgs + @("edgechaindb.benchmarks.bft_faults","--repetitions",$reps,"--out","$root/bft.json")) }
    if (-not (Test-Path (Join-Path $hostRoot "recovery.json"))) { Invoke-Docker ($testArgs + @("edgechaindb.benchmarks.security_recovery","--repetitions",$reps,"--out","$root/recovery.json")) }
    if (-not (Test-Path (Join-Path $hostRoot "batching.json"))) { Invoke-Docker ($testArgs + @("edgechaindb.benchmarks.batching_policy","--repetitions",$reps,"--out","$root/batching.json")) }
}
if (-not $SkipMatrix) {
    Invoke-Docker $matrix
    $summaryPath = Join-Path "result/experiments/paper/$Campaign" "summary.json"
    $summary = Get-Content $summaryPath -Raw | ConvertFrom-Json
    if ($summary.coverage.failed_runs -gt 0) { throw "Matrix includes failed runs. Inspect the report; use -RerunFailed to retry and retain attempt history." }
    if ($MaxRuns -le 0 -and $summary.coverage.remaining_runs -gt 0) { throw "Incomplete matrix: inspect the report." }
}
if (-not $SkipHttpStudy -and (Test-Path (Join-Path $hostRoot "http-study/results.csv")) -and -not (Test-Path (Join-Path $hostRoot "statistics.json"))) {
    Invoke-Docker ($testArgs + @("edgechaindb.benchmarks.statistics_report","--http","$root/http-study/results.csv","--out","$root/statistics.json"))
}
Write-Host "Evidence: result/paper/$Campaign"
Write-Host "Docker matrix report: result/experiments/paper/$Campaign/report.html"
