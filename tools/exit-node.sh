#!/usr/bin/env bash
# Talks to the exit node on the ESP32-C6, or with CHIP=c3 on the ESP32-C3:
#   tools/exit-node.sh setup          asks for the settings and stores them on the device
#   tools/exit-node.sh log [SECONDS]  shows its status and log
#   tools/exit-node.sh password       shows name and password of its setup network
#   tools/exit-node.sh portal         opens the setup network, to choose another Wi-Fi with a phone
#   tools/exit-node.sh update [ADDRESS]  sends new firmware over the local network, no USB needed
#   tools/exit-node.sh version [ADDRESS] asks over the network which build is running
#   tools/exit-node.sh status [ADDRESS]  and how it is doing, also whether it sleeps
# For scripts, setup takes WIFI_SSID, WIFI_PASSWORD_FILE, SETUP_KEY_FILE, NETBIRD_HOST and NODE_NAME from the
# environment. Secrets only travel through standard input.
set -euo pipefail
. "$(dirname "$0")/common.sh"
case ${1:-} in
  setup)
    need DEVICE_HOST EXIT_NODE
    ask() { # VARIABLE QUESTION [-s]
      [ -n "${!1:-}" ] || { read -r ${3:-} -p "$2: " "$1" </dev/tty; [ -z "${3:-}" ] || echo >/dev/tty; }
    }
    [ -z "${WIFI_PASSWORD_FILE:-}" ] || WIFI_PASSWORD=$(cat "$WIFI_PASSWORD_FILE")
    [ -z "${SETUP_KEY_FILE:-}" ] || SETUP_KEY=$(cat "$SETUP_KEY_FILE")
    ask WIFI_SSID "Wi-Fi name (2.4 GHz)"
    ask WIFI_PASSWORD "Wi-Fi password" -s
    ask NETBIRD_HOST "NetBird server, for example netbird.example.com"
    ask SETUP_KEY "NetBird setup key" -s
    ask NODE_NAME "Name of the device"
    printf '!set %s %s\n' wifi_ssid "$WIFI_SSID" wifi_password "$WIFI_PASSWORD" host "$NETBIRD_HOST" \
      setup_key "$SETUP_KEY" name "$NODE_NAME" |
      { cat; echo '!save'; } |
      remote "stty -F $EXIT_NODE 115200 raw -echo -hupcl; exec 3<>$EXIT_NODE; sleep 6 # opening the port can restart the board
        while IFS= read -r line; do printf '%s\n' \"\$line\" >&3; sleep 0.15; done
        timeout --foreground 3 cat <&3 || true"
    ;;
  log)
    need DEVICE_HOST EXIT_NODE
    remote "stty -F $EXIT_NODE 115200 raw -echo -hupcl; exec 3<>$EXIT_NODE; echo '!status' >&3
      timeout --foreground ${2:-10} cat <&3 || true" | tr -d '\r'
    ;;
  password | portal)
    need DEVICE_HOST EXIT_NODE
    remote "stty -F $EXIT_NODE 115200 raw -echo -hupcl; exec 3<>$EXIT_NODE; echo '!password' >&3; sleep 0.3
      [ $1 = password ] || echo '!portal' >&3; timeout --foreground 2 cat <&3 || true" | tr -d '\r' | grep "setup network"
    ;;
  update)
    address=${2:-$EXIT_NODE_ADDRESS}
    [ -n "$address" ] || need EXIT_NODE_ADDRESS
    build=$(date +%s) fw=$ROOT/fw work=$(mktemp -d)
    elf=$(build_firmware "$build")
    "$ESPFLASH" save-image --skip-update-check --chip "esp32$CHIP" --flash-freq 40mhz --flash-mode qio --flash-size 4mb \
      --partition-table "$fw/partitions.csv" "$elf" "$work/image" >/dev/null
    pc() { (cd "$ROOT/pc" && cargo +stable run --quiet --release --bin "$@"); }
    pc sign-update -- "$UPDATE_KEY" public "$work/public"
    cmp -s "$work/public" "$ROOT/update-key.pub" || { echo "$UPDATE_KEY does not belong to update-key.pub" >&2; exit 1; }
    pc sign-update -- "$UPDATE_KEY" "$build" "$work/image" "$work/update"
    echo "sending build $build to $address, this takes one to two minutes"
    pc send-update -- "$address" "$work/update"
    ;;
  version | status)
    address=${2:-$EXIT_NODE_ADDRESS}
    [ -n "$address" ] || need EXIT_NODE_ADDRESS
    curl -sS --max-time 10 "tftp://$address/$1"
    ;;
  *) sed -n '2,11s/^# \{0,1\}//p' "$0" ;;
esac
