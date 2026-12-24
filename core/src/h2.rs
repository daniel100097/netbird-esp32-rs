//! A minimal HTTP/2 client (RFC 9113) for gRPC. It does no input or output itself: feed received
//! bytes to `receive`, send what `out` holds.

use alloc::{string::String, vec::Vec};

use crate::huffman::CODES;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_MAX: usize = 16_384;
/// Largest gRPC message that is accepted. A network map must fit into the RAM of the chip.
const MESSAGE_MAX: usize = 96 * 1024;
const HEADERS_MAX: usize = 8 * 1024;
const WINDOW: u32 = 1 << 20;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;
const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;

#[derive(Debug, PartialEq)]
pub enum Event {
    Header {
        stream: u32,
        name: String,
        value: String,
    },
    Message {
        stream: u32,
        data: Vec<u8>,
    },
    /// gRPC status, if the server sent one.
    End {
        stream: u32,
        status: Option<u32>,
        message: String,
    },
}

struct Stream {
    id: u32,
    window: i64,
    /// Received bytes of the current gRPC message, with its header of 5 bytes.
    input: Vec<u8>,
    /// Bytes that wait for flow control.
    blocked: Vec<u8>,
    end: bool,
    status: Option<u32>,
    message: String,
}

pub struct Connection {
    pub out: Vec<u8>,
    host: String,
    input: Vec<u8>,
    streams: Vec<Stream>,
    next_id: u32,
    window: i64,
    initial_window: i64,
    /// Header block that continues in the next frame: stream, flags, data.
    headers: Option<(u32, u8, Vec<u8>)>,
    credit: u32,
    seen_settings: bool,
}

/// The connection cannot be used any more.
#[derive(Debug)]
pub struct Broken(#[allow(dead_code, reason = "shown through Debug")] pub &'static str);

impl Connection {
    pub fn new(host: &str) -> Self {
        let mut connection = Self {
            out: PREFACE.to_vec(),
            host: host.into(),
            input: Vec::new(),
            streams: Vec::new(),
            next_id: 1,
            window: 65_535,
            initial_window: 65_535,
            headers: None,
            credit: 0,
            seen_settings: false,
        };
        let mut settings = Vec::new();
        // No dynamic header table, no push, large windows for the network map.
        for (id, value) in [(1u16, 0u32), (2, 0), (4, WINDOW)] {
            settings.extend(id.to_be_bytes());
            settings.extend(value.to_be_bytes());
        }
        connection.frame(SETTINGS, 0, 0, &settings);
        connection.frame(WINDOW_UPDATE, 0, 0, &(WINDOW - 65_535).to_be_bytes());
        connection
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        self.out
            .extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
        self.out.extend([kind, flags]);
        self.out.extend(stream.to_be_bytes());
        self.out.extend_from_slice(payload);
    }

    /// Starts a gRPC call with one message. Returns the stream's number.
    pub fn call(&mut self, path: &str, header: Option<(&str, &str)>, message: &[u8]) -> u32 {
        let id = self.next_id;
        self.next_id += 2;
        // Header fields as indexes into the static table and as plain literals.
        let mut block = alloc::vec![0x83, 0x87]; // :method POST, :scheme https
        let host = self.host.clone();
        for (name, value) in [(4, path), (1, host.as_str())] {
            block.push(name); // :path and :authority, literal without indexing
            put_string(&mut block, value);
        }
        let extra = [("te", "trailers"), ("content-type", "application/grpc")];
        for (name, value) in extra.into_iter().chain(header) {
            block.push(0);
            put_string(&mut block, name);
            put_string(&mut block, value);
        }
        self.frame(HEADERS, END_HEADERS, id, &block);

        let mut blocked = Vec::with_capacity(message.len() + 5);
        blocked.push(0); // not compressed
        blocked.extend((message.len() as u32).to_be_bytes());
        blocked.extend_from_slice(message);
        self.streams.push(Stream {
            id,
            window: self.initial_window,
            input: Vec::new(),
            blocked,
            end: true,
            status: None,
            message: String::new(),
        });
        self.flush();
        id
    }

    /// Sends what flow control allows.
    fn flush(&mut self) {
        for i in 0..self.streams.len() {
            loop {
                let stream = &mut self.streams[i];
                if !stream.end {
                    break;
                }
                let allowed = self.window.min(stream.window).max(0) as usize;
                let len = stream.blocked.len().min(FRAME_MAX).min(allowed);
                let last = len == stream.blocked.len();
                if len == 0 && !last {
                    break;
                }
                let (id, part) = (stream.id, stream.blocked.drain(..len).collect::<Vec<_>>());
                stream.window -= len as i64;
                stream.end = !last;
                self.window -= len as i64;
                self.frame(DATA, if last { END_STREAM } else { 0 }, id, &part);
            }
        }
    }

    /// Processes received bytes. Afterwards `out` can have data.
    pub fn receive(&mut self, data: &[u8], events: &mut Vec<Event>) -> Result<(), Broken> {
        self.input.extend_from_slice(data);
        let input = core::mem::take(&mut self.input);
        let mut rest = &input[..];
        while let Some((header, body)) = rest.split_first_chunk::<9>() {
            let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            if len > FRAME_MAX {
                return Err(Broken("frame too large"));
            }
            let Some((payload, next)) = body.split_at_checked(len) else {
                break;
            };
            let stream = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7FFF_FFFF;
            self.process(header[3], header[4], stream, payload, events)?;
            rest = next;
        }
        self.input = rest.to_vec();
        if self.credit > 0 {
            let credit = self.credit.to_be_bytes();
            self.credit = 0;
            self.frame(WINDOW_UPDATE, 0, 0, &credit);
        }
        Ok(())
    }

    fn process(
        &mut self,
        kind: u8,
        flags: u8,
        id: u32,
        payload: &[u8],
        events: &mut Vec<Event>,
    ) -> Result<(), Broken> {
        if !self.seen_settings && kind != SETTINGS {
            return Err(Broken("the server does not speak HTTP/2"));
        }
        if self.headers.is_some() && kind != CONTINUATION {
            return Err(Broken("header block interrupted"));
        }
        let number = |b: &[u8]| b.first_chunk().map_or(0, |b| u32::from_be_bytes(*b));
        match kind {
            DATA => {
                self.credit += payload.len() as u32;
                let payload = unpad(flags, payload)?;
                if let Some(stream) = self.streams.iter_mut().find(|s| s.id == id) {
                    stream.input.extend_from_slice(payload);
                    while let Some((head, body)) = stream.input.split_first_chunk::<5>() {
                        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
                        if head[0] != 0 || len > MESSAGE_MAX {
                            return Err(Broken("message compressed or too large"));
                        }
                        if body.len() < len {
                            break;
                        }
                        let data = body[..len].to_vec();
                        stream.input.drain(..5 + len);
                        events.push(Event::Message { stream: id, data });
                    }
                    if !payload.is_empty() {
                        let credit = (payload.len() as u32).to_be_bytes();
                        self.frame(WINDOW_UPDATE, 0, id, &credit);
                    }
                }
                if flags & END_STREAM != 0 {
                    self.end(id, events);
                }
            }
            HEADERS => {
                let mut block = unpad(flags, payload)?;
                if flags & PRIORITY != 0 {
                    block = block.get(5..).ok_or(Broken("short priority"))?;
                }
                self.header_block(id, flags, block.to_vec(), events)?;
            }
            CONTINUATION => {
                let (stream, first, mut block) = self.headers.take().ok_or(Broken("stray continuation"))?;
                if stream != id || block.len() + payload.len() > HEADERS_MAX {
                    return Err(Broken("bad continuation"));
                }
                block.extend_from_slice(payload);
                self.header_block(id, first & END_STREAM | flags & END_HEADERS, block, events)?;
            }
            RST_STREAM => self.end(id, events),
            SETTINGS if flags & ACK == 0 => {
                self.seen_settings = true;
                for setting in payload.as_chunks::<6>().0 {
                    if setting[..2] == [0, 4] {
                        let window = i64::from(number(&setting[2..]));
                        for stream in &mut self.streams {
                            stream.window += window - self.initial_window;
                        }
                        self.initial_window = window;
                    }
                }
                self.frame(SETTINGS, ACK, 0, &[]);
                self.flush();
            }
            PING if flags & ACK == 0 => {
                let data = payload.to_vec();
                self.frame(PING, ACK, 0, &data);
            }
            GOAWAY => return Err(Broken("the server closes the connection")),
            WINDOW_UPDATE => {
                let credit = i64::from(number(payload) & 0x7FFF_FFFF);
                if id == 0 {
                    self.window += credit;
                } else if let Some(stream) = self.streams.iter_mut().find(|s| s.id == id) {
                    stream.window += credit;
                }
                self.flush();
            }
            _ => {}
        }
        Ok(())
    }

    fn header_block(
        &mut self,
        id: u32,
        flags: u8,
        block: Vec<u8>,
        events: &mut Vec<Event>,
    ) -> Result<(), Broken> {
        if flags & END_HEADERS == 0 {
            self.headers = Some((id, flags, block));
            return Ok(());
        }
        for (name, value) in decode_headers(&block).ok_or(Broken("bad header block"))? {
            let Some(stream) = self.streams.iter_mut().find(|s| s.id == id) else {
                break;
            };
            match name.as_str() {
                "grpc-status" => stream.status = value.parse().ok(),
                "grpc-message" => stream.message = value,
                _ => events.push(Event::Header {
                    stream: id,
                    name,
                    value,
                }),
            }
        }
        if flags & END_STREAM != 0 {
            self.end(id, events);
        }
        Ok(())
    }

    fn end(&mut self, id: u32, events: &mut Vec<Event>) {
        if let Some(i) = self.streams.iter().position(|s| s.id == id) {
            let stream = self.streams.swap_remove(i);
            events.push(Event::End {
                stream: id,
                status: stream.status,
                message: stream.message,
            });
        }
    }
}

fn unpad(flags: u8, payload: &[u8]) -> Result<&[u8], Broken> {
    if flags & PADDED == 0 {
        return Ok(payload);
    }
    let (&pad, rest) = payload.split_first().ok_or(Broken("bad padding"))?;
    rest.get(..rest.len().wrapping_sub(pad.into()))
        .ok_or(Broken("bad padding"))
}

/// A string without Huffman code.
fn put_string(out: &mut Vec<u8>, s: &str) {
    if s.len() < 127 {
        out.push(s.len() as u8);
    } else {
        out.push(127);
        let mut rest = s.len() - 127;
        while rest >= 128 {
            out.push(rest as u8 | 128);
            rest >>= 7;
        }
        out.push(rest as u8);
    }
    out.extend_from_slice(s.as_bytes());
}

/// Names of the static table from index 8 on, as far as they matter here.
fn static_header(index: usize) -> (&'static str, &'static str) {
    match index {
        8 => (":status", "200"),
        9..=14 => (":status", ["204", "206", "304", "400", "404", "500"][index - 9]),
        31 => ("content-type", ""),
        _ => ("", ""),
    }
}

fn decode_headers(mut block: &[u8]) -> Option<Vec<(String, String)>> {
    let mut headers = Vec::new();
    while let Some(&first) = block.first() {
        // Indexed field, literal with indexing, size update, literal without indexing.
        let bits = match first {
            0x80.. => 7,
            0x40.. => 6,
            0x20.. => 5,
            _ => 4,
        };
        let index = take_number(&mut block, bits)?;
        let (name, value) = static_header(index);
        match first {
            0x80.. => {
                // We allow no dynamic table, so larger indexes cannot be valid.
                if index == 0 || index > 61 {
                    return None;
                }
                headers.push((name.into(), value.into()));
            }
            0x20..0x40 => {}
            _ => {
                let name = if index == 0 {
                    take_string(&mut block)?
                } else {
                    name.into()
                };
                headers.push((name, take_string(&mut block)?));
            }
        }
    }
    Some(headers)
}

fn take_number(block: &mut &[u8], bits: u32) -> Option<usize> {
    let (&first, rest) = block.split_first()?;
    *block = rest;
    let max = (1usize << bits) - 1;
    let mut value = usize::from(first) & max;
    if value < max {
        return Some(value);
    }
    for shift in (0..21).step_by(7) {
        let (&byte, rest) = block.split_first()?;
        *block = rest;
        value += usize::from(byte & 127) << shift;
        if byte < 128 {
            return Some(value);
        }
    }
    None
}

fn take_string(block: &mut &[u8]) -> Option<String> {
    let huffman = *block.first()? & 128 != 0;
    let len = take_number(block, 7)?;
    let (data, rest) = block.split_at_checked(len)?;
    *block = rest;
    let bytes = if huffman {
        decode_huffman(data)?
    } else {
        data.to_vec()
    };
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn decode_huffman(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut code, mut bits) = (0u32, 0u8);
    for byte in data {
        for bit in (0..8).rev() {
            code = code << 1 | u32::from(byte >> bit & 1);
            bits += 1;
            // ponytail: linear search, header strings are short and rare.
            if bits >= 5
                && let Some(symbol) = CODES.iter().position(|&c| c == (bits, code))
            {
                out.push(u8::try_from(symbol).ok()?); // the end symbol is not allowed
                (code, bits) = (0, 0);
            }
            if bits > 30 {
                return None;
            }
        }
    }
    // Only a few one bits may remain as padding.
    (bits < 8 && code == (1 << bits) - 1).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn huffman_vectors_from_the_rfc() {
        assert_eq!(
            decode_huffman(&hex("f1e3c2e5f23a6ba0ab90f4ff")).unwrap(),
            b"www.example.com"
        );
        assert_eq!(
            decode_huffman(&hex("d07abe941054d444a8200595040b8166e082a62d1bff")).unwrap(),
            b"Mon, 21 Oct 2013 20:13:21 GMT"
        );
        assert!(decode_huffman(&[0xFF; 4]).is_none());
    }

    fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        f.extend([kind, flags]);
        f.extend(id.to_be_bytes());
        f.extend(payload);
        f
    }

    #[test]
    fn unary_call_in_single_bytes() {
        let mut c = Connection::new("host");
        let id = c.call("/a/b", None, b"ping");
        assert!(c.out.ends_with(&frame(DATA, END_STREAM, id, b"\0\0\0\0\x04ping")));
        let mut wire = frame(SETTINGS, 0, 0, &[]);
        wire.extend(frame(HEADERS, END_HEADERS, id, &[0x88]));
        // One message in two frames, the first one padded.
        wire.extend(frame(DATA, PADDED, id, b"\x02\0\0\0\0\x04po\0\0"));
        wire.extend(frame(DATA, 0, id, b"ng"));
        let mut trailers = alloc::vec![0x40];
        put_string(&mut trailers, "grpc-status");
        put_string(&mut trailers, "7");
        // Trailers in two frames.
        wire.extend(frame(HEADERS, END_STREAM, id, &trailers[..5]));
        wire.extend(frame(CONTINUATION, END_HEADERS, id, &trailers[5..]));
        let mut events = Vec::new();
        for byte in wire {
            c.receive(&[byte], &mut events).unwrap();
        }
        assert_eq!(
            events,
            [
                Event::Header {
                    stream: id,
                    name: ":status".into(),
                    value: "200".into()
                },
                Event::Message {
                    stream: id,
                    data: b"pong".to_vec()
                },
                Event::End {
                    stream: id,
                    status: Some(7),
                    message: String::new()
                },
            ]
        );
    }

    #[test]
    fn flow_control_holds_data_back() {
        let mut c = Connection::new("host");
        c.out.clear();
        c.call("/", None, &[1; 70_000]);
        let sent = c.out.len();
        assert!(sent < 66_000);
        c.out.clear();
        let mut events = Vec::new();
        let mut wire = frame(SETTINGS, 0, 0, &[]);
        wire.extend(frame(WINDOW_UPDATE, 0, 0, &100_000u32.to_be_bytes()));
        wire.extend(frame(WINDOW_UPDATE, 0, 1, &100_000u32.to_be_bytes()));
        c.receive(&wire, &mut events).unwrap();
        assert!(sent + c.out.len() > 70_000);
    }
}
