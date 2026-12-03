import subprocess
import pytest
from edgechaindb import deployment_checks as d

def test_volume_gate(tmp_path,monkeypatch):
    def runner(args,timeout=20):
        output=b"/dev/mapper/qedge\n" if args[0]=="findmnt" else b"type: LUKS2\ncipher: aes-xts-plain64\nkeysize: 512 bits\n"
        return subprocess.CompletedProcess(args,0,output)
    monkeypatch.setattr(d,"run",runner)
    assert d.require_crypt_volume(tmp_path)["cipher"]=="AES-256-XTS"
    monkeypatch.setattr(d,"run",lambda args: subprocess.CompletedProcess(args,0,b"/dev/sda1\n"))
    with pytest.raises(ValueError):d.require_crypt_volume(tmp_path)

def test_tls_gate(monkeypatch):
    def runner(args,timeout=20):
        if args[1]=="version":return subprocess.CompletedProcess(args,0,b"OpenSSL 3.5")
        if args[-1]=="X25519":return subprocess.CompletedProcess(args,1,b"alert handshake failure")
        return subprocess.CompletedProcess(args,0,b"Verification: OK\nCiphersuite: TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: X25519MLKEM768\n")
    monkeypatch.setattr(d,"run",runner)
    assert d.tls_check("example.test",443,"ca.pem")["classical_only_rejected"]
    monkeypatch.setattr(d,"run",lambda args: subprocess.CompletedProcess(args,0,b"Verification: OK\n"))
    with pytest.raises(ValueError):d.tls_check("example.test",443,"ca.pem")
