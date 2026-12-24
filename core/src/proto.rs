//! The few parts of protocol buffers that the messages need.

use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

impl<'a> Value<'a> {
    pub fn bytes(self) -> &'a [u8] {
        if let Value::Bytes(b) = self { b } else { &[] }
    }

    pub fn str(self) -> &'a str {
        core::str::from_utf8(self.bytes()).unwrap_or("")
    }

    pub fn number(self) -> u64 {
        if let Value::Number(n) = self { n } else { 0 }
    }
}

/// Iterates over the fields of a message. Ends early if the message is malformed.
pub struct Fields<'a>(pub &'a [u8]);

impl<'a> Fields<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let (&byte, rest) = self.0.split_first()?;
            self.0 = rest;
            value |= u64::from(byte & 0x7F).checked_shl(shift).unwrap_or(0);
            if byte < 0x80 {
                return Some(value);
            }
        }
        None
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(part)
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = (u32, Value<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        let key = self.varint()?;
        let value = match key & 7 {
            0 => Value::Number(self.varint()?),
            1 => Value::Number(u64::from_le_bytes(self.take(8)?.try_into().ok()?)),
            2 => {
                let len = self.varint()?;
                Value::Bytes(self.take(usize::try_from(len).ok()?)?)
            }
            5 => Value::Number(u32::from_le_bytes(self.take(4)?.try_into().ok()?).into()),
            _ => return None,
        };
        Some((u32::try_from(key >> 3).ok()?, value))
    }
}

/// The last value of a field, as protocol buffers define it for single fields.
pub fn find(message: &[u8], field: u32) -> Option<Value<'_>> {
    Fields(message)
        .filter(|&(f, _)| f == field)
        .last()
        .map(|(_, v)| v)
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn put_number(out: &mut Vec<u8>, field: u32, value: u64) {
    put_varint(out, u64::from(field) << 3);
    put_varint(out, value);
}

pub fn put_bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_varint(out, u64::from(field) << 3 | 2);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_garbage() {
        let mut m = Vec::new();
        put_number(&mut m, 1, 300);
        put_bytes(&mut m, 15, b"hi");
        put_number(&mut m, 1, u64::MAX);
        assert_eq!(find(&m, 1), Some(Value::Number(u64::MAX)));
        assert_eq!(find(&m, 15).unwrap().str(), "hi");
        assert_eq!(find(&m, 2), None);
        // A length beyond the end, and an endless number.
        assert_eq!(Fields(&[0x0A, 0x7F, 1]).count(), 0);
        assert_eq!(Fields(&[0xFF; 20]).count(), 0);
    }
}
