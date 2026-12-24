#!/usr/bin/env bash
# A private NetBird network in Docker to test the client against: testnet.sh up|down|env
# Server (nbt-server), an official client that uses the exit node (nbt-laptop) and a web server that
# stands for the internet (nbt-web). State for the tests goes to $STATE, all of it is throwaway.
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
    docker network rm nbt >/dev/null 2>&1 || true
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
    docker create -q --name nbt-server --network nbt --network-alias nb.test -v /var/lib/netbird -e NB_SETUP_PAT_ENABLED=true \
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
  api) shift; api "$@" ;;
  *) echo "usage: testnet.sh up|down|api METHOD PATH [JSON]" >&2; exit 1 ;;
esac
