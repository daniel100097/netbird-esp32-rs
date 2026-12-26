//! IPv4 packets, network prefixes and the firewall rules of NetBird.

use alloc::vec::Vec;

pub type Ip = [u8; 4];
pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// Adds up 16-bit words in ones' complement.
pub fn sum(data: &[u8], start: u32) -> u32 {
    let words = data
        .chunks(2)
        .map(|c| u32::from(c[0]) << 8 | c.get(1).map_or(0, |&b| b.into()));
    words.fold(start, |sum, word| sum + word)
}

pub fn fold(mut sum: u32) -> u16 {
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

/// Length of the IP header, if this is a complete IPv4 packet.
pub fn header_len(packet: &[u8]) -> Option<usize> {
    let len = usize::from(packet.first()? & 15) * 4;
    let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
    (packet[0] >> 4 == 4 && len >= 20 && total >= len && packet.len() >= total).then_some(len)
}

pub fn source(packet: &[u8]) -> Ip {
    packet[12..16].try_into().unwrap()
}

pub fn destination(packet: &[u8]) -> Ip {
    packet[16..20].try_into().unwrap()
}

/// Whether this is a fragment other than the first one, or the first one of several.
pub fn is_fragment(packet: &[u8]) -> bool {
    u16::from_be_bytes([packet[6], packet[7]]) & 0x3FFF != 0
}

pub fn port(packet: &[u8], at: usize) -> u16 {
    packet
        .get(at..at + 2)
        .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]))
}

/// Builds a UDP packet.
pub fn udp(from: (Ip, u16), to: (Ip, u16), data: &[u8]) -> Vec<u8> {
    let len = (8 + data.len()) as u16;
    let mut packet = Vec::with_capacity(28 + data.len());
    packet.extend([0x45, 0]);
    packet.extend((20 + len).to_be_bytes());
    packet.extend([0, 0, 0x40, 0, 64, UDP, 0, 0]);
    packet.extend(from.0);
    packet.extend(to.0);
    let checksum = !fold(sum(&packet, 0));
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    for number in [from.1, to.1, len, 0] {
        packet.extend(number.to_be_bytes());
    }
    packet.extend_from_slice(data);
    let checksum = !fold(sum(&packet[12..], u32::from(UDP) + u32::from(len)));
    // Zero would mean "no checksum".
    let checksum = if checksum == 0 { 0xFFFF } else { checksum };
    packet[26..28].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// The answer "no route" to an IPv6 packet, so that programs switch to IPv4 right away.
pub fn refuse_ipv6(packet: &[u8]) -> Option<Vec<u8>> {
    const ICMPV6: u8 = 58;
    let (source, destination) = (packet.get(8..24)?, packet.get(24..40)?);
    let is_error = packet[6] == ICMPV6 && packet.get(40).is_none_or(|&kind| kind < 128);
    if packet[0] >> 4 != 6 || is_error || destination[0] == 0xFF {
        return None; // never answer errors or multicast
    }
    let quote = &packet[..packet.len().min(1232)];
    let len = (8 + quote.len()) as u16;
    let mut answer = Vec::with_capacity(48 + quote.len());
    answer.extend([0x60, 0, 0, 0]);
    answer.extend(len.to_be_bytes());
    answer.extend([ICMPV6, 64]);
    answer.extend_from_slice(destination);
    answer.extend_from_slice(source);
    answer.extend([1, 0, 0, 0, 0, 0, 0, 0]); // destination unreachable, no route
    answer.extend_from_slice(quote);
    let checksum = !fold(sum(&answer[8..], u32::from(ICMPV6) + u32::from(len)));
    answer[42..44].copy_from_slice(&checksum.to_be_bytes());
    Some(answer)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Prefix {
    pub ip: Ip,
    pub bits: u8,
}

impl Prefix {
    /// "10.0.0.0/8" or a single address. IPv6 gives `None`.
    pub fn parse(text: &str) -> Option<Self> {
        let (ip, bits) = text.split_once('/').unwrap_or((text, "32"));
        let ip: core::net::Ipv4Addr = ip.parse().ok()?;
        Some(Self {
            ip: ip.octets(),
            bits: bits.parse().ok().filter(|&b| b <= 32)?,
        })
    }

    /// Address bytes, then the length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let &[a, b, c, d, bits] = bytes else { return None };
        (bits <= 32).then_some(Self {
            ip: [a, b, c, d],
            bits,
        })
    }

    pub fn contains(&self, ip: Ip) -> bool {
        let mask = u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0);
        (u32::from_be_bytes(self.ip) ^ u32::from_be_bytes(ip)) & mask == 0
    }
}

/// An access rule. Nothing matches a rule without sources.
#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub sources: Vec<Prefix>,
    pub destination: Prefix,
    pub accept: bool,
    /// IP protocol, or any.
    pub protocol: Option<u8>,
    /// Destination ports, or any.
    pub ports: Option<(u16, u16)>,
}

/// Whether the rules let a packet pass: refusals win, and without a match it is refused.
pub fn allowed(rules: &[Rule], packet: &[u8]) -> bool {
    let Some(header) = header_len(packet) else {
        return false;
    };
    let (source, destination, protocol) = (source(packet), destination(packet), packet[9]);
    let matches = |rule: &&Rule| {
        let ports = rule.ports.is_none_or(|(from, to)| {
            matches!(protocol, TCP | UDP) && (from..=to).contains(&port(packet, header + 2))
        });
        rule.sources.iter().any(|s| s.contains(source))
            && rule.destination.contains(destination)
            && rule.protocol.is_none_or(|p| p == protocol)
            && ports
    };
    let mut found = rules.iter().filter(matches).peekable();
    found.peek().is_some() && found.all(|rule| rule.accept)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A packet with correct checksums. `ports` are the identifier and the sequence for ICMP.
    pub fn build(protocol: u8, from: Ip, to: Ip, ports: (u16, u16), data: &[u8]) -> Vec<u8> {
        let mut l4 = Vec::new();
        if protocol == ICMP {
            l4.extend([8, 0, 0, 0]);
        }
        l4.extend(ports.0.to_be_bytes());
        l4.extend(ports.1.to_be_bytes());
        let (len, checksum_at) = match protocol {
            ICMP => (0, 2),
            UDP => {
                l4.extend((8 + data.len() as u16).to_be_bytes());
                l4.extend([0, 0]);
                (8 + data.len(), 6)
            }
            _ => {
                l4.extend([0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 1, 0, 0, 0, 0, 0]);
                (20 + data.len(), 16)
            }
        };
        l4.extend(data);
        let pseudo = if protocol == ICMP {
            0
        } else {
            sum(&from, sum(&to, u32::from(protocol) + len as u32))
        };
        let checksum = !fold(sum(&l4, pseudo));
        l4[checksum_at..checksum_at + 2].copy_from_slice(&checksum.to_be_bytes());
        let mut p = std::vec![0x45, 0];
        p.extend((20 + l4.len() as u16).to_be_bytes());
        p.extend([0, 7, 0x40, 0, 64, protocol, 0, 0]);
        p.extend(from);
        p.extend(to);
        let checksum = !fold(sum(&p, 0));
        p[10..12].copy_from_slice(&checksum.to_be_bytes());
        p.extend(l4);
        p
    }

    pub fn checksums_ok(p: &[u8]) -> bool {
        let pseudo = if p[9] == ICMP {
            0
        } else {
            sum(&p[12..20], u32::from(p[9]) + p.len() as u32 - 20)
        };
        fold(sum(&p[..20], 0)) == 0xFFFF && fold(sum(&p[20..], pseudo)) == 0xFFFF
    }

    #[test]
    fn udp_like_the_other_builder() {
        let (from, to) = ([100, 64, 0, 1], [100, 64, 0, 2]);
        for data in [&b""[..], b"odd", b"even"] {
            let packet = udp((from, 69), (to, 5000), data);
            assert!(checksums_ok(&packet));
            assert_eq!(packet[20..], build(UDP, from, to, (69, 5000), data)[20..]);
        }
    }

    #[test]
    fn ipv6_gets_an_answer() {
        let mut packet = std::vec![0x60, 0, 0, 0, 0, 21, TCP, 64];
        packet.extend((1..=32).collect::<Vec<u8>>());
        packet.extend([9; 21]);
        let answer = refuse_ipv6(&packet).unwrap();
        assert_eq!(
            (&answer[8..24], &answer[24..40]),
            (&packet[24..40], &packet[8..24])
        );
        assert_eq!(answer[48..], packet);
        assert_eq!(fold(sum(&answer[8..], 58 + answer.len() as u32 - 40)), 0xFFFF);
        // No answer to an error, that could go on forever, and none to garbage.
        assert!(refuse_ipv6(&answer).is_none() && refuse_ipv6(&packet[..39]).is_none());
    }

    #[test]
    fn prefixes() {
        let p = Prefix::parse("10.1.2.3/8").unwrap();
        assert!(p.contains([10, 200, 0, 1]) && !p.contains([11, 1, 2, 3]));
        assert!(Prefix::parse("0.0.0.0/0").unwrap().contains([255; 4]));
        assert!(Prefix::parse("1.2.3.4").unwrap().contains([1, 2, 3, 4]));
        assert!(Prefix::parse("::/0").is_none() && Prefix::parse("1.2.3.4/33").is_none());
    }

    #[test]
    fn rules() {
        let rule = |accept, ports| Rule {
            sources: std::vec![Prefix::parse("100.64.0.1/32").unwrap()],
            destination: Prefix::parse("0.0.0.0/0").unwrap(),
            accept,
            protocol: Some(TCP),
            ports,
        };
        let tcp = |from, port| build(TCP, from, [1, 1, 1, 1], (999, port), &[]);
        let me = [100, 64, 0, 1];
        assert!(allowed(&[rule(true, None)], &tcp(me, 80)));
        assert!(!allowed(&[rule(true, None)], &tcp([100, 64, 0, 2], 80)));
        assert!(!allowed(
            &[rule(true, None)],
            &build(UDP, me, [1, 1, 1, 1], (999, 80), &[])
        ));
        assert!(allowed(&[rule(true, Some((80, 90)))], &tcp(me, 90)));
        assert!(!allowed(&[rule(true, Some((80, 90)))], &tcp(me, 91)));
        assert!(!allowed(
            &[rule(true, None), rule(false, Some((80, 80)))],
            &tcp(me, 80)
        ));
        assert!(!allowed(&[], &tcp(me, 80)));
    }
}
