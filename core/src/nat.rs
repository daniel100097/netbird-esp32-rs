//! Network address translation: many peers share the one address of the Wi-Fi.

use alloc::vec::Vec;

use crate::ip::{self, ICMP, Ip, TCP, UDP};

/// Ports for translated connections. The chip's own connections use higher ones.
pub const PORTS: core::ops::Range<u16> = 20_000..40_000;
const ENTRIES: usize = 512;

struct Entry {
    protocol: u8,
    inside: (Ip, u16),
    remote: (Ip, u16),
    port: u16,
    used: u64,
    closing: bool,
}

impl Entry {
    fn expired(&self, now: u64) -> bool {
        let seconds = match self.protocol {
            _ if self.closing => 10,
            TCP => 1800,
            UDP => 120,
            _ => 30,
        };
        now - self.used > seconds * 1000
    }
}

#[derive(Default)]
pub struct Nat {
    entries: Vec<Entry>,
    next: u16,
}

impl Nat {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn tick(&mut self, now: u64) {
        self.entries.retain(|e| !e.expired(now));
    }

    /// Rewrites a packet from a peer so that it comes from `wan`. `false`: it cannot be forwarded.
    pub fn outbound(&mut self, now: u64, wan: Ip, packet: &mut [u8]) -> bool {
        // ponytail: fragments are dropped, they would need reassembly to find their port.
        let Some(header) = ip::header_len(packet).filter(|_| !ip::is_fragment(packet) && packet[8] > 1)
        else {
            return false;
        };
        let protocol = packet[9];
        let (from, to) = match protocol {
            TCP if packet.len() >= header + 20 => (header, header + 2),
            UDP if packet.len() >= header + 8 => (header, header + 2),
            ICMP if packet.len() >= header + 8 && packet[header] == 8 => (header + 4, header + 4),
            _ => return false,
        };
        let inside = (ip::source(packet), ip::port(packet, from));
        // The identifier of a ping plays the part of our port only.
        let remote = (
            ip::destination(packet),
            if protocol == ICMP { 0 } else { ip::port(packet, to) },
        );

        let same = |e: &&mut Entry| e.protocol == protocol && e.inside == inside && e.remote == remote;
        let port = if let Some(entry) = self.entries.iter_mut().find(same) {
            entry.used = now;
            entry.port
        } else {
            let port = self.free_port(now, protocol, inside);
            self.entries.push(Entry {
                protocol,
                inside,
                remote,
                port,
                used: now,
                closing: false,
            });
            port
        };
        self.note_end(protocol, port, remote, packet, header);
        rewrite(packet, header, 12, wan, from, port);
        decrement_ttl(packet);
        true
    }

    /// The same port for everything from one socket of a peer, that helps games and calls.
    fn free_port(&mut self, now: u64, protocol: u8, inside: (Ip, u16)) -> u16 {
        self.tick(now);
        if self.entries.len() >= ENTRIES {
            let oldest = (0..self.entries.len())
                .min_by_key(|&i| self.entries[i].used)
                .unwrap();
            self.entries.swap_remove(oldest);
        }
        let used = self.entries.iter().filter(|e| e.protocol == protocol);
        if let Some(entry) = used.clone().find(|e| e.inside == inside) {
            return entry.port;
        }
        loop {
            self.next = (self.next + 1) % PORTS.len() as u16;
            let port = PORTS.start + self.next;
            if used.clone().all(|e| e.port != port) {
                return port;
            }
        }
    }

    /// Connections that end free their entry soon.
    fn note_end(&mut self, protocol: u8, port: u16, remote: (Ip, u16), packet: &[u8], header: usize) {
        const FIN_OR_RST: u8 = 5;
        if protocol == TCP && packet[header + 13] & FIN_OR_RST != 0 {
            let entry = |e: &&mut Entry| e.protocol == TCP && e.port == port && e.remote == remote;
            if let Some(entry) = self.entries.iter_mut().find(entry) {
                entry.closing = true;
            }
        }
    }

    /// Rewrites an answer from the internet so that it goes to the peer. Returns the peer's address.
    pub fn inbound(&mut self, now: u64, packet: &mut [u8]) -> Option<Ip> {
        let header = ip::header_len(packet).filter(|_| !ip::is_fragment(packet) && packet[8] > 1)?;
        let protocol = packet[9];
        if packet.len() < header + 8 {
            return None;
        }
        let (to, remote_port) = match (protocol, packet[header]) {
            (TCP, _) if packet.len() >= header + 20 => (header + 2, ip::port(packet, header)),
            (UDP, _) => (header + 2, ip::port(packet, header)),
            (ICMP, 0) => (header + 4, 0),
            (ICMP, 3 | 11) => return self.inbound_error(packet, header),
            _ => return None,
        };
        let (port, remote) = (ip::port(packet, to), (ip::source(packet), remote_port));
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.protocol == protocol && e.port == port && e.remote == remote)?;
        entry.used = now;
        let inside = entry.inside;
        self.note_end(protocol, port, remote, packet, header);
        rewrite(packet, header, 16, inside.0, to, inside.1);
        decrement_ttl(packet);
        Some(inside.0)
    }

    /// "Unreachable" and "time exceeded" quote the packet that caused them.
    fn inbound_error(&mut self, packet: &mut [u8], header: usize) -> Option<Ip> {
        let quote = header + 8;
        let inner_header = usize::from(packet.get(quote)? & 15) * 4;
        let l4 = quote + inner_header;
        if packet.len() < l4 + 8 || inner_header < 20 {
            return None;
        }
        let protocol = packet[quote + 9];
        let (from, remote_port) = match protocol {
            TCP | UDP => (l4, ip::port(packet, l4 + 2)),
            ICMP => (l4 + 4, 0),
            _ => return None,
        };
        let (port, remote) = (
            ip::port(packet, from),
            (ip::destination(&packet[quote..]), remote_port),
        );
        let entry = self
            .entries
            .iter()
            .find(|e| e.protocol == protocol && e.port == port && e.remote == remote)?;
        let inside = entry.inside;
        packet[from..from + 2].copy_from_slice(&inside.1.to_be_bytes());
        packet[quote + 12..quote + 16].copy_from_slice(&inside.0);
        put_checksum(packet, quote, quote + 10, l4);
        let end = packet.len();
        put_checksum(packet, header, header + 2, end);
        packet[16..20].copy_from_slice(&inside.0);
        put_checksum(packet, 0, 10, header);
        decrement_ttl(packet);
        Some(inside.0)
    }
}

/// Computes the checksum at `at` over `from..to`.
fn put_checksum(packet: &mut [u8], from: usize, at: usize, to: usize) {
    packet[at..at + 2].fill(0);
    let checksum = !ip::fold(ip::sum(&packet[from..to], 0));
    packet[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
}

/// Replaces an address and a port and corrects the checksums by the difference.
fn rewrite(packet: &mut [u8], header: usize, ip_at: usize, ip: Ip, port_at: usize, port: u16) {
    // Subtracting is adding the complement.
    let not = |b: &[u8]| ip::sum(b, 0) ^ if b.len() == 2 { 0xFFFF } else { 0 };
    let old_ip: Vec<u8> = packet[ip_at..ip_at + 4].iter().map(|b| !b).collect();
    let ip_change = ip::sum(&ip, ip::sum(&old_ip, 0));
    let port_change = not(&packet[port_at..port_at + 2]) + u32::from(port);
    packet[ip_at..ip_at + 4].copy_from_slice(&ip);
    packet[port_at..port_at + 2].copy_from_slice(&port.to_be_bytes());
    adjust(packet, 10, ip_change);
    match packet[9] {
        TCP => adjust(packet, header + 16, ip_change + port_change),
        // UDP can leave out its checksum.
        UDP if ip::port(packet, header + 6) != 0 => {
            adjust(packet, header + 6, ip_change + port_change);
            if ip::port(packet, header + 6) == 0 {
                packet[header + 6..header + 8].fill(0xFF);
            }
        }
        ICMP => adjust(packet, header + 2, port_change),
        _ => {}
    }
}

fn adjust(packet: &mut [u8], at: usize, change: u32) {
    let checksum = !ip::fold(u32::from(!ip::port(packet, at)) + change);
    packet[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
}

fn decrement_ttl(packet: &mut [u8]) {
    packet[8] -= 1;
    adjust(packet, 10, 0xFEFF); // one less in the upper byte
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::tests::{build, checksums_ok};

    const PEER: Ip = [100, 64, 0, 9];
    const WAN: Ip = [192, 168, 8, 77];
    const WEB: Ip = [93, 184, 216, 34];

    #[test]
    fn there_and_back() {
        let mut nat = Nat::default();
        for protocol in [TCP, UDP, ICMP] {
            let mut p = build(protocol, PEER, WEB, (51_000, 443), b"hello");
            assert!(nat.outbound(0, WAN, &mut p));
            assert!(checksums_ok(&p), "outbound {protocol}");
            assert_eq!((ip::source(&p), ip::destination(&p), p[8]), (WAN, WEB, 63));
            let port = ip::port(&p, if protocol == ICMP { 24 } else { 20 });
            assert!(PORTS.contains(&port));

            let mut answer = if protocol == ICMP {
                let mut a = build(ICMP, WEB, WAN, (port, 443), b"hello");
                a[20] = 0; // echo reply
                put_checksum(&mut a, 20, 22, 33);
                a
            } else {
                build(protocol, WEB, WAN, (443, port), b"hello")
            };
            // From somebody else it does not get in.
            let mut other = answer.clone();
            other[15] ^= 1;
            assert_eq!(nat.inbound(0, &mut other), None);
            assert_eq!(nat.inbound(0, &mut answer), Some(PEER));
            assert!(checksums_ok(&answer), "inbound {protocol}");
            assert_eq!(ip::destination(&answer), PEER);
            assert_eq!(ip::port(&answer, if protocol == ICMP { 24 } else { 22 }), 51_000);
        }
        assert_eq!(nat.len(), 3);
        nat.tick(121_000);
        assert_eq!(nat.len(), 1);
    }

    #[test]
    fn errors_find_their_peer() {
        let mut nat = Nat::default();
        let mut p = build(UDP, PEER, WEB, (51_000, 33_434), b"trace");
        assert!(nat.outbound(0, WAN, &mut p));
        let mut error = build(ICMP, [10, 0, 0, 1], WAN, (0, 0), &p[..28]);
        error[20] = 11;
        put_checksum(&mut error, 20, 22, 56);
        assert_eq!(nat.inbound(0, &mut error), Some(PEER));
        assert!(checksums_ok(&error));
        assert_eq!((ip::source(&error[28..]), ip::port(&error, 48)), (PEER, 51_000));
        assert_eq!(ip::fold(ip::sum(&error[28..48], 0)), 0xFFFF);
    }

    #[test]
    fn many_connections() {
        let mut nat = Nat::default();
        let mut ports = std::collections::HashSet::new();
        for i in 0..2000u16 {
            let mut p = build(TCP, PEER, WEB, (1000 + i, 443), &[]);
            assert!(nat.outbound(i.into(), WAN, &mut p));
            ports.insert(ip::port(&p, 20));
        }
        assert_eq!((nat.len(), ports.len()), (ENTRIES, 2000));
        // One socket keeps its port for all its destinations.
        let port = |nat: &mut Nat, to: u8| {
            let mut p = build(UDP, PEER, [9, 9, 9, to], (5, 5), &[]);
            nat.outbound(3000, WAN, &mut p);
            ip::port(&p, 20)
        };
        assert_eq!(port(&mut nat, 1), port(&mut nat, 2));
        // Garbage does not get through.
        assert!(!nat.outbound(0, WAN, &mut [0x45; 10]));
        assert!(!nat.outbound(0, WAN, &mut []));
    }
}
