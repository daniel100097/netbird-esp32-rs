//! WebSocket client framing (RFC 6455), binary messages only.

use alloc::{format, string::String, vec::Vec};

use sha1::{Digest, Sha1};

use crate::base64;

const MESSAGE_MAX: usize = 9000; // the relay's own limit is 8820

pub struct WebSocket {
    input: Vec<u8>,
    message: Vec<u8>,
    /// Expected answer to the upgrade, until it arrived.
    accept: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Open,
    Message(Vec<u8>),
    /// Data for a pong.
    Ping(Vec<u8>),
}

#[derive(Debug)]
pub struct Broken(#[allow(dead_code, reason = "shown through Debug")] pub &'static str);

impl WebSocket {
    /// Appends the upgrade request to `out`.
    pub fn new(host: &str, path: &str, random: [u8; 16], out: &mut Vec<u8>) -> Self {
        let key = base64::encode(&random);
        out.extend(
            format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .bytes(),
        );
        let accept = base64::encode(&Sha1::digest(format!(
            "{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        )));
        Self {
            input: Vec::new(),
            message: Vec::new(),
            accept: Some(accept),
        }
    }

    pub fn receive(&mut self, data: &[u8], events: &mut Vec<Event>) -> Result<(), Broken> {
        self.input.extend_from_slice(data);
        if let Some(accept) = &self.accept {
            let Some(end) = self.input.windows(4).position(|w| w == b"\r\n\r\n") else {
                return if self.input.len() > 4096 {
                    Err(Broken("no answer to the upgrade"))
                } else {
                    Ok(())
                };
            };
            let head = String::from_utf8_lossy(&self.input[..end]).into_owned();
            let accepted = head.lines().any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.eq_ignore_ascii_case("sec-websocket-accept") && value.trim() == accept
                })
            });
            if !head.starts_with("HTTP/1.1 101") || !accepted {
                return Err(Broken("the relay refused the upgrade"));
            }
            self.input.drain(..end + 4);
            self.accept = None;
            events.push(Event::Open);
        }
        let mut at = 0;
        while let Some((opcode, fin, body)) = frame(&self.input[at..])? {
            let payload = &self.input[at..][body.clone()];
            match opcode {
                0..=2 => {
                    if self.message.len() + payload.len() > MESSAGE_MAX {
                        return Err(Broken("message too large"));
                    }
                    self.message.extend_from_slice(payload);
                    if fin {
                        events.push(Event::Message(core::mem::take(&mut self.message)));
                    }
                }
                8 => return Err(Broken("closed by the relay")),
                9 => events.push(Event::Ping(payload.to_vec())),
                _ => {}
            }
            at += body.end;
        }
        self.input.drain(..at);
        Ok(())
    }
}

/// Opcode, whether it is the last fragment, and the range of the payload, once the frame is complete.
#[allow(clippy::type_complexity)]
fn frame(data: &[u8]) -> Result<Option<(u8, bool, core::ops::Range<usize>)>, Broken> {
    let [first, second, ..] = data else {
        return Ok(None);
    };
    if second & 0x80 != 0 {
        return Err(Broken("masked frame from the server"));
    }
    let (start, len) = match second & 0x7F {
        126 => match data.get(2..4) {
            Some(b) => (4, usize::from(u16::from_be_bytes([b[0], b[1]]))),
            None => return Ok(None),
        },
        127 => return Err(Broken("frame too large")),
        len => (2, len.into()),
    };
    if len > MESSAGE_MAX {
        return Err(Broken("frame too large"));
    }
    Ok((data.len() >= start + len).then_some((first & 15, first & 0x80 != 0, start..start + len)))
}

const BINARY: u8 = 2;
const PONG: u8 = 10;

/// Appends a frame with the payload `parts`.
fn put(out: &mut Vec<u8>, opcode: u8, mask: [u8; 4], parts: &[&[u8]]) {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    out.push(0x80 | opcode);
    if len < 126 {
        out.push(0x80 | len as u8);
    } else {
        out.push(0x80 | 126);
        out.extend((len as u16).to_be_bytes());
    }
    out.extend(mask);
    let bytes = parts.iter().flat_map(|p| p.iter());
    out.extend(bytes.zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
}

pub fn put_message(out: &mut Vec<u8>, mask: [u8; 4], parts: &[&[u8]]) {
    put(out, BINARY, mask, parts);
}

pub fn put_pong(out: &mut Vec<u8>, mask: [u8; 4], data: &[u8]) {
    put(out, PONG, mask, &[data]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_and_frames() {
        let mut out = Vec::new();
        // Key and answer from the RFC.
        let mut ws = WebSocket::new("h", "/relay", *b"the sample nonce", &mut out);
        assert!(String::from_utf8_lossy(&out).contains("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="));
        let mut wire =
            b"HTTP/1.1 101 OK\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".to_vec();
        wire.extend(b"\x02\x02he\x80\x03llo\x89\x01p\x82\x7e\x00\xc8");
        wire.extend([7; 200]);
        let mut events = Vec::new();
        for byte in wire {
            ws.receive(&[byte], &mut events).unwrap();
        }
        assert_eq!(
            events,
            [
                Event::Open,
                Event::Message(b"hello".to_vec()),
                Event::Ping(b"p".to_vec()),
                Event::Message([7; 200].to_vec())
            ]
        );
    }

    #[test]
    fn refuses_a_wrong_answer() {
        let mut ws = WebSocket::new("h", "/", [0; 16], &mut Vec::new());
        assert!(
            ws.receive(
                b"HTTP/1.1 101 OK\r\nSec-WebSocket-Accept: x\r\n\r\n",
                &mut Vec::new()
            )
            .is_err()
        );
    }
}
