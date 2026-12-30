# Shared settings for the helper scripts. Set yours in tools/local.sh (git ignores it) or through the environment:
#   DEVICE_HOST        the computer that the chip is connected to over USB, as USER@HOST for ssh
#   DEVICE_KEY         SSH key for it, optional
#   EXIT_NODE          serial port of the chip on that computer, best one in /dev/serial/by-id
#   EXIT_NODE_ADDRESS  address of the chip in the network
#   UPDATE_KEY         the key that signs updates (keep a copy!)
#   ESPFLASH           espflash on this computer, only for updates over the network
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
: "${CHIP:=c6}"
case $CHIP in
  c6) TARGET=riscv32imac-unknown-none-elf ;;
  c3) TARGET=riscv32imc-unknown-none-elf ;;
  *) echo "CHIP is c3 or c6" >&2; exit 1 ;;
esac
[ ! -f "$ROOT/tools/local.sh" ] || . "$ROOT/tools/local.sh"
: "${DEVICE_HOST:=}" "${DEVICE_KEY:=}" "${EXIT_NODE:=}" "${EXIT_NODE_ADDRESS:=}"
: "${UPDATE_KEY:=$HOME/.config/netbird-esp32-rs/update-key}"
: "${ESPFLASH:=espflash}"
SSH_OPTS=(${DEVICE_KEY:+-i "$DEVICE_KEY" -o IdentitiesOnly=yes} -o ConnectTimeout=15
  -o ControlMaster=auto -o ControlPath=/tmp/netbird-esp32-%C -o ControlPersist=10m)
need() { # VARIABLE...
  local name
  for name; do [ -n "${!name}" ] || { echo "Set $name in tools/local.sh, see tools/common.sh" >&2; exit 1; }; done
}
remote() { ssh "${SSH_OPTS[@]}" "$DEVICE_HOST" "$@"; }
push() { scp -q "${SSH_OPTS[@]}" "$1" "$DEVICE_HOST:$2"; }
build_firmware() { # BUILD-NUMBER, prints the ELF file
  (cd "$ROOT/fw" && BUILD=$1 cargo build --release --target "$TARGET" --no-default-features \
    --features "esp32$CHIP${TESTNET:+,testnet}" >&2)
  echo "$ROOT/fw/target/$TARGET/release/exit-node-fw"
}
