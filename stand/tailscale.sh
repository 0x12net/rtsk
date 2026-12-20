#!/bin/bash
# Invoked by the namespace owner. The last namespace is the control plane.
set -eu
: "${STAND_DATA:?run this through stand.py}"
if [ "${1:-}" != private ]; then
    exec unshare -m --propagation private bash "$0" private
fi
umask 077
mount -t sysfs -o ro sysfs /sys
cd "$STAND_DATA"
mkdir -p etc lib run
cp /etc/{passwd,group,nsswitch.conf} etc/
for dir in etc var/lib run; do mount --bind "$PWD/${dir##*/}" "/$dir"; done
export HOME=$PWD GOMAXPROCS=2
url=https://10.77.0.$STAND_N:8080
export SSL_CERT_FILE=$STAND_RUN/stand.crt
auth=$STAND_RUN/authkey
if [ "$STAND_ID" = "$STAND_N" ]; then
    openssl req -config /dev/null -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -subj /CN=stand -addext "subjectAltName=IP:$STAND_IP" -keyout "$PWD/key.pem" -out "$SSL_CERT_FILE"
    cat >config.yaml <<YAML
server_url: $url
tls_cert_path: $SSL_CERT_FILE
tls_key_path: $PWD/key.pem
listen_addr: $STAND_IP:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
disable_check_updates: true
unix_socket: /run/headscale.sock
noise: {private_key_path: /var/lib/noise.key}
prefixes: {v4: 100.64.0.0/10, v6: 'fd7a:115c:a1e0::/48'}
database: {type: sqlite, sqlite: {path: /var/lib/headscale.sqlite}}
dns: {magic_dns: false, override_local_dns: false}
derp:
  server:
    enabled: true
    region_id: 999
    region_code: stand
    region_name: stand
    stun_listen_addr: "$STAND_IP:3478"
    private_key_path: /var/lib/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: $STAND_IP
  urls: []
  auto_update_enabled: false
YAML
    (
        until test -S /run/headscale.sock; do sleep .1; done
        headscale -c config.yaml users create stand
        headscale -c config.yaml preauthkeys create --user 1 --reusable --expiration 10m >"$auth.tmp"
        mv "$auth.tmp" "$auth"
    ) &
    exec headscale -c config.yaml serve
fi
(
    until test -S /run/tailscaled.sock; do sleep .1; done
    tailscale --socket=/run/tailscaled.sock up --login-server="$url" --auth-key="file:$auth" \
        --hostname="n$STAND_ID" --accept-dns=false --netfilter-mode=off --timeout=45s
) &
until test -s "$auth"; do sleep .1; done
exec tailscaled --statedir=/var/lib/tailscale --socket=/run/tailscaled.sock --no-logs-no-support --tun=tailscale0
