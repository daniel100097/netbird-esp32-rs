# netbird-esp32-rs

A [NetBird](https://netbird.io) client and exit node for the ESP32-C6 and ESP32-C3 in bare-metal Rust (`no_std`,
`esp-hal`), about 1.2 MB of flash. Peers can use it as exit node: their traffic leaves through the Wi-Fi of the chip.

| Folder       | What it is                                                                              |
|--------------|-----------------------------------------------------------------------------------------|
| `core`       | The protocol, firewall, NAT and setup page, without any input or output, so a PC can test it |
| `net`        | TLS and the connections to the NetBird server                                           |
| `fw`         | The firmware                                                                            |
| `pc`         | Runs the client on a PC, and signs and sends updates                                    |
| `testnet.sh` | A private NetBird network in Docker to test against                                     |

## Setup

- Build machine: a stable Rust toolchain from `rustup`, `fw/rust-toolchain.toml` adds the targets. For updates over the
  network also `espflash`.
- The computer that the chip is connected to over USB: SSH access and the `espflash` binary in `/opt/esp`.
- `tools/local.sh`, not in git, says where the chip is. `tools/common.sh` explains the settings:

  ```sh
  DEVICE_HOST=root@usb-host.example.com
  EXIT_NODE=/dev/serial/by-id/usb-Espressif_USB_JTAG_serial_debug_unit_...
  EXIT_NODE_ADDRESS=192.168.1.50
  ```

- The key that signs updates: `update-key.pub` is the public half and part of the firmware. To use an own pair, run in
  `pc`: `cargo +stable run --release --bin sign-update -- ~/.config/netbird-esp32-rs/update-key public ../update-key.pub`

## Use

```sh
tools/flash.sh             # build and flash
tools/exit-node.sh setup   # asks for Wi-Fi, server and setup key, stores them on the chip
tools/exit-node.sh log     # status and log
```

That is for the C6. For the C3 put `CHIP=c3` in front of each command. Instead of `setup` the page below also works.
Then add it in the NetBird dashboard as an exit node.

**The page.** A new device opens its own Wi-Fi, see below, with a page for the Wi-Fi, the NetBird server, the setup key
and the name. Later the same page is at the address of the device in the network, with its status. Everybody there can
see it, changes need the device password (the one of the setup network). It is plain HTTP, so only change settings in a
network that you trust.

**Another Wi-Fi, without a computer.** The device opens its own network, called `<name>-setup`, when its Wi-Fi is
gone for 3 minutes, when the Wi-Fi refuses the password, when the BOOT button is held for 3 seconds, or on
`tools/exit-node.sh portal`. Join it with a phone and the setup page opens by itself, otherwise go to
<http://192.168.4.1/>. The network has a password that each device makes for itself:
`tools/exit-node.sh password` shows it. Note it down before the device moves away. If nobody comes within 5 minutes,
the device tries its Wi-Fi again.

**Updates over the network.** `tools/exit-node.sh update` builds, signs and sends new firmware over the local
network, with TFTP (UDP port 69). `tools/exit-node.sh log` shows the Wi-Fi address of the device. If it changes, give
the new one as the last argument or as `EXIT_NODE_ADDRESS`. The NetBird address works the same way from anywhere, if
the access rules allow that port. The device only takes files that are signed with the key in `UPDATE_KEY` and not older
than what it runs. Keep a copy of that key: without it only updates over USB work. New firmware goes to an unused slot.
The old one comes back if it crashes, or if it has not reached NetBird and stayed connected while sleeping within
5 minutes. Until then it takes no other update. The command waits and says which one is running, that takes about two
minutes in all.

**Power.** After 30 seconds without traffic for peers the Wi-Fi goes to power save, and the chip sleeps between the
beacons of the access point, about 80 % of the time. It stays connected. Answers then take about 110 ms instead of
11 ms in the local network. Traffic or an update ends that within a second. The chip never sleeps while it is
connected to a computer, because its USB port does not work then, and not after the watchdog had to restart it.
`tools/exit-node.sh status` tells over the network how it is doing.

## Limits and notes

- The Wi-Fi of the chip loses about 1 to 3 % of the received packets above 500 bytes, small ones never. They do not
  get past the driver, and other settings (AMPDU, protocols, buffers) did not help.
- Measured: about 200 KB/s, 70 ms ping, 8 s from power-up to connected. It restarts by itself after a crash.
- All traffic goes through the relay of the NetBird server, never directly. IPv4 only, IPv6 is refused so that
  programs switch over. Up to 64 peers and 512 connections.
- It follows the access rules of NetBird for routed traffic. The node itself only answers pings and takes signed
  updates.
- Like any exit node it also gives access to the network that it is in.
- The settings, with Wi-Fi password and private key, are stored unencrypted in the chip's flash.
- Learned from the Apache-2.0 licensed [netbird-esp32](https://github.com/insight-it-gmbh/netbird-esp32).
- Not an official NetBird project.
