#!/bin/bash
set -eu
# Always use a private mount namespace for each overlay instance.
bin=${YGGTAIL:-yggtail}
case $1 in
setup)
    cd "$2"; umask 077
    mkdir overlay; cd overlay
    head -c 24 /dev/urandom | base64 >pass
    "$bin" net init --id a1b2c3 --base-domain bench.lan
    for i in $(seq "$3"); do
        "$bin" net add-node --generate-key --name n"$i" --address 10.77.0."$i"
    done
    for i in $(seq "$3"); do
        "$bin" net invite --name n"$i" --passphrase-file pass
    done
    ;;
start)
    exec unshare -m --propagation private bash "$0" daemon
    ;;
daemon)
    cd "$STAND_DATA"
    mkdir -p etc lib run
    cp /etc/{passwd,group,nsswitch.conf} etc/
    for dir in etc var/lib run; do mount --bind "$PWD/${dir##*/}" "/$dir"; done
    if ! test -d etc/yggtail/a1b2c3; then
        "$bin" join "$STAND_RUN/overlay/n$STAND_ID.invite" --passphrase-file "$STAND_RUN/overlay/pass"
        echo '{"firewall":"nftables","dns":{"enabled":false}}' >etc/yggtail/a1b2c3/config.hjson
    fi
    exec "$bin" run --id a1b2c3
    ;;
esac
