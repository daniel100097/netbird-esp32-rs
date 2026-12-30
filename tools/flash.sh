#!/usr/bin/env bash
# Builds the firmware and flashes it over USB. For the ESP32-C3: CHIP=c3 tools/flash.sh
set -euo pipefail
. "$(dirname "$0")/common.sh"
need DEVICE_HOST EXIT_NODE
elf=$(build_firmware "$(date +%s)")
push "$elf" /opt/esp/exit-node-fw.elf
push "$ROOT/fw/partitions.csv" /opt/esp/exit-node-partitions.csv
# Not 80 MHz: at that speed the board sometimes misreads its bootloader and does not start.
# Without otadata it starts the first slot, which is the one that gets written here.
remote "/opt/esp/espflash flash --non-interactive --chip esp32$CHIP --port $EXIT_NODE --baud 460800 --flash-freq 40mhz --flash-mode qio \
  --flash-size 4mb --partition-table /opt/esp/exit-node-partitions.csv --erase-parts otadata /opt/esp/exit-node-fw.elf"
