#!/usr/bin/env bash
# A private NetBird network in Docker to test the client against:
#   testnet.sh up      server (nbt-server) and an official client (nbt-laptop)
#   testnet.sh node    runs our client (nbt-node) and makes it the exit node
#   testnet.sh down
# With PUBLISH=ADDRESS:PORT the server can also be reached from outside, for tests with the chip:
# tools/flash.sh exit-node with TESTNET=ADDRESS:PORT uses it, with the settings from $STATE.
# nbt-web stands for the internet, only nbt-node can reach it. State goes to $STATE, all throwaway.
set -euo pipefail
version=0.85.2
STATE=${STATE:-/tmp/nb-testnet}
containers="nbt-server nbt-laptop nbt-web nbt-node"
api() { # METHOD PATH [JSON]
  docker exec nbt-web curl -sk --fail-with-body -X "$1" "https://nb.test/api/$2" ${3:+-H 'Content-Type: application/json' -d "$3"} \
    -H "Authorization: Token $(cat "$STATE/token")"
}
json() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

case ${1:-} in
  down)
    docker rm -fv $containers >/dev/null 2>&1 || true
    docker network rm nbt nbt-internet >/dev/null 2>&1 || true
    rm -rf "$STATE"
    ;;
  up)
    "$0" down
    mkdir -p "$STATE" && cd "$STATE"
    # Like Let's Encrypt: root, intermediate, server. RSA, because that is what the real server has.
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 3650 -subj "/CN=Test Root" 2>/dev/null
    sign() { # NAME CN ISSUER EXTENSIONS
      openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" 2>/dev/null
      openssl x509 -req -in "$1.csr" -CA "$3.pem" -CAkey "$3.key" -CAcreateserial -days 3000 -out "$1.pem" -extfile <(printf "$4") 2>/dev/null
    }
    sign inter "Test Intermediate" ca "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign"
    sign server nb.test inter "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:nb.test"
    cat server.pem inter.pem > chain.pem
    openssl x509 -in ca.pem -outform der -out ca.der
    chmod 644 ./*
    cat > config.yaml <<C
server:
  listenAddress: ":443"
  exposedAddress: "https://nb.test:443"
  healthcheckAddress: ":9000"
  logLevel: info
  logFile: console
  tls: {certFile: /etc/netbird/chain.pem, keyFile: /etc/netbird/server.key}
  authSecret: "$(openssl rand -hex 16)"
  dataDir: /var/lib/netbird/
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  auth: {issuer: "https://nb.test/oauth2"}
  store: {engine: sqlite, encryptionKey: "$(openssl rand -base64 32)"}
C
    docker network create nbt >/dev/null
    # Files go in by copy, the Docker host may not share our file system.
    docker create -q --name nbt-server --network nbt --network-alias nb.test -v /var/lib/netbird ${PUBLISH:+-p "$PUBLISH:443"} -e NB_SETUP_PAT_ENABLED=true \
      netbirdio/netbird-server:$version >/dev/null
    tar -c config.yaml chain.pem server.key | docker cp -q - nbt-server:/etc/netbird 2>/dev/null ||
      { mkdir -p t/netbird && cp config.yaml chain.pem server.key t/netbird && docker cp -q t/netbird nbt-server:/etc/; }
    docker start nbt-server >/dev/null
    docker run -dq --name nbt-web --network nbt --entrypoint sh curlimages/curl:latest -c 'sleep infinity' >/dev/null
    for _ in $(seq 40); do docker exec nbt-web curl -sk https://nb.test/api/instance >/dev/null && break
      [ "$(docker inspect -f "{{.State.Running}}" nbt-server)" = true ] || { docker logs --tail 5 nbt-server; exit 1; }
      sleep 0.3; done
    docker exec nbt-web curl -sk https://nb.test/api/setup -H 'Content-Type: application/json' \
      -d '{"email":"admin@nb.test","password":"testnet-only-1","name":"Admin","create_pat":true}' > setup.json
    json 'd["personal_access_token"]' < setup.json > token
    api POST setup-keys '{"name":"test","type":"reusable","expires_in":86400,"auto_groups":[],"usage_limit":0}' | json 'd["key"]' > setup-key
    docker create -q --name nbt-laptop --network nbt --hostname laptop --cap-add NET_ADMIN --cap-add SYS_ADMIN --cap-add SYS_RESOURCE \
      --device /dev/net/tun -e NB_MANAGEMENT_URL=https://nb.test -e NB_SETUP_KEY="$(cat setup-key)" \
      -e SSL_CERT_FILE=/ca.pem -e NB_LOG_LEVEL=debug netbirdio/netbird:$version >/dev/null
    docker cp -q ca.pem nbt-laptop:/ca.pem
    docker start nbt-laptop >/dev/null
    echo "test network is up, state in $STATE"
    ;;
  node)
    here=$(cd "$(dirname "$0")" && pwd)
    (cd "$here/pc" && cargo +stable build --release --quiet --target x86_64-unknown-linux-musl)
    cd "$STATE"
    docker rm -f nbt-node >/dev/null 2>&1 || true
    docker network create nbt-internet >/dev/null 2>&1 || true
    docker network connect nbt-internet nbt-web 2>/dev/null || true
    docker create -q --name nbt-node --network nbt --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
      -e RUST_LOG="${RUST_LOG:-info,netbird_core=debug}" --entrypoint sh netbirdio/netbird:$version -c '
        /exit-node-pc nb.test /state 10.99.0.2 /state/ca.der &
        until ip link show wan0 >/dev/null 2>&1; do sleep 0.1; done
        ip addr add 10.99.0.1/24 dev wan0
        iptables -t nat -A POSTROUTING -s 10.99.0.2 -j MASQUERADE
        wait' >/dev/null
    mkdir -p state && cp ca.der setup-key state/
    docker cp -q state nbt-node:/state
    docker cp -q "$here/pc/target/x86_64-unknown-linux-musl/release/exit-node-pc" nbt-node:/exit-node-pc
    docker network connect nbt-internet nbt-node
    docker start nbt-node >/dev/null
    for _ in $(seq 30); do docker cp -q nbt-node:/state/private-key state/ 2>/dev/null && break; sleep 0.2; done
    ;;
  exit-node) # NAME of the peer that becomes the exit node
    peer=$(api GET peers | json "next(p['id'] for p in d if p['name'] == '$2')")
    group=$(api GET groups | json "next(g['id'] for g in d if g['name'] == 'All')")
    api GET routes | json "'\n'.join(r['id'] for r in d)" | while read -r id; do [ -z "$id" ] || api DELETE "routes/$id" >/dev/null; done
    api POST routes "{\"description\":\"\",\"network_id\":\"exit\",\"network\":\"0.0.0.0/0\",\"peer\":\"$peer\",\"enabled\":true,\"masquerade\":true,\"metric\":9999,\"keep_route\":false,\"groups\":[\"$group\"]}"
    ;;
  api) shift; api "$@" ;;
  *) echo "usage: testnet.sh up|node|exit-node NAME|down|api METHOD PATH [JSON]" >&2; exit 1 ;;
esac
