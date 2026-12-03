#!/usr/bin/env bash
# Real local nginx+OpenSSL test. No production service or certificate is modified.
set -euo pipefail
D=$(mktemp -d)
cleanup() {
  if [[ -f "$D/nginx.pid" ]]; then kill "$(cat "$D/nginx.pid")" 2>/dev/null || true; fi
  rm -rf "$D"
}
trap cleanup EXIT
openssl req -x509 -newkey ML-DSA-65 -keyout "$D/key.pem" -out "$D/cert.pem" -nodes -days 1 -subj /CN=qedge.test -addext 'subjectAltName=DNS:qedge.test' >/dev/null 2>&1
PORT=$(python -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
cat > "$D/nginx.conf" <<EOF
pid $D/nginx.pid;
error_log $D/error.log;
events {}
http {
access_log off;
server {
listen 127.0.0.1:$PORT ssl;
server_name qedge.test;
ssl_certificate $D/cert.pem;
ssl_certificate_key $D/key.pem;
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;
ssl_early_data off;
location / { return 200 'QEdgeChainDB TLS smoke test'; }
}
}
EOF
nginx -t -c "$D/nginx.conf" -p "$D"
nginx -c "$D/nginx.conf" -p "$D"
python -m edgechaindb.deployment_checks tls --host qedge.test --connect-host 127.0.0.1 --port "$PORT" --ca "$D/cert.pem"
