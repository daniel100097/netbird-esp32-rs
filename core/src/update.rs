//! Firmware updates over the network: a small TFTP server (RFC 1350, 2347, 2348) that only accepts files
//! signed with the right key.
//!
//! A file starts with a header, so that nothing is written before the signature was checked:
//! `MAGIC`, build number, length of the image, SHA-256 of the image, Ed25519 signature of all that.

use alloc::{boxed::Box, string::String, vec::Vec};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use log::{info, warn};
use sha2::{Digest, Sha256};

pub const PORT: u16 = 69;
/// Size of the pieces that `Storage` gets.
pub const SECTOR: usize = 4096;

const MAGIC: [u8; 4] = *b"XNU1";
const SIGNED: usize = 4 + 4 + 4 + 32;
const HEADER: usize = SIGNED + 64;
/// Keeps signatures for other purposes from being valid here.
const CONTEXT: &[u8] = b"exit-node firmware update";

const READ_REQUEST: u8 = 1;
const WRITE_REQUEST: u8 = 2;
const DATA: u8 = 3;
const ACK: u8 = 4;
const ERROR: u8 = 5;
const OPTIONS_ACK: u8 = 6;
/// The largest block that fits through the tunnel in one packet.
const BLOCK_MAX: usize = 1200;
const SILENCE_MS: u64 = 20_000;

/// Where the new firmware goes. All functions return whether they worked.
pub trait Storage {
    /// Prepares for an image of this length.
    fn begin(&mut self, len: usize) -> bool;
    /// Stores a sector, the last one can be shorter.
    fn write(&mut self, offset: usize, data: &[u8]) -> bool;
    /// The image is complete and genuine: start it next time.
    fn activate(&mut self) -> bool;
}

/// Who is sending: address and port.
type Client = ([u8; 4], u16);

struct Transfer {
    client: Client,
    /// Number of the last block that was accepted.
    block: u16,
    block_size: usize,
    heard: u64,
    /// Received bytes that are not stored yet, at first the header.
    waiting: Vec<u8>,
    image: Option<Image>,
}

struct Image {
    len: usize,
    hash: [u8; 32],
    hasher: Sha256,
    stored: usize,
}

pub struct Updater {
    key: VerifyingKey,
    /// Build number of the running firmware, older ones are refused.
    build: u32,
    storage: Box<dyn Storage>,
    transfer: Option<Transfer>,
    done: bool,
    /// One line for whoever reads the file `status`.
    pub status: String,
}

impl Updater {
    /// `None` if this is not a valid public key.
    pub fn new(key: &[u8; 32], build: u32, storage: Box<dyn Storage>) -> Option<Self> {
        let key = VerifyingKey::from_bytes(key).ok()?;
        Some(Self {
            key,
            build,
            storage,
            transfer: None,
            done: false,
            status: String::new(),
        })
    }

    /// Whether a new firmware is ready to be started.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Whether somebody is sending an update.
    pub fn is_busy(&self, now: u64) -> bool {
        self.transfer.as_ref().is_some_and(|t| now - t.heard < SILENCE_MS)
    }

    /// Handles a message. Returns the answer.
    pub fn receive(&mut self, now: u64, client: Client, message: &[u8]) -> Option<Vec<u8>> {
        match message {
            [0, WRITE_REQUEST, request @ ..] => Some(self.start(now, client, request)),
            [0, DATA, a, b, data @ ..] => self.data(now, client, u16::from_be_bytes([*a, *b]), data),
            [0, ERROR, ..] => {
                self.transfer.take_if(|t| t.client == client);
                None
            }
            // Reading any file tells which firmware runs.
            [0, READ_REQUEST, name @ ..] => {
                let mut text = alloc::format!("build {}\n", self.build);
                if name.starts_with(b"status\0") {
                    text += &self.status;
                    // A longer one would need a second block.
                    text.truncate(510);
                    text.push('\n');
                }
                Some([&[0, DATA, 0, 1], text.as_bytes()].concat())
            }
            _ => None,
        }
    }

    fn start(&mut self, now: u64, client: Client, request: &[u8]) -> Vec<u8> {
        let busy = |t: &Transfer| t.client.0 != client.0 && now - t.heard < SILENCE_MS;
        if self.done || self.transfer.as_ref().is_some_and(busy) {
            return error("another update is running");
        }
        // File name, mode, then pairs of options.
        let mut words = request.split(|&b| b == 0).skip(2);
        let mut block_size = 512;
        let mut answer = Vec::from([0, ACK, 0, 0]);
        while let (Some(name), Some(value)) = (words.next(), words.next()) {
            let value = core::str::from_utf8(value)
                .ok()
                .and_then(|v| v.parse::<usize>().ok());
            if name.eq_ignore_ascii_case(b"blksize")
                && let Some(value) = value.filter(|&v| v >= 8)
            {
                block_size = value.min(BLOCK_MAX);
                answer = Vec::from([0, OPTIONS_ACK]);
                answer.extend(b"blksize\0");
                answer.extend(alloc::format!("{block_size}\0").bytes());
            }
        }
        info!("update from {}", core::net::Ipv4Addr::from(client.0));
        self.transfer = Some(Transfer {
            client,
            block: 0,
            block_size,
            heard: now,
            waiting: Vec::new(),
            image: None,
        });
        answer
    }

    fn data(&mut self, now: u64, client: Client, block: u16, data: &[u8]) -> Option<Vec<u8>> {
        let transfer = self.transfer.as_mut().filter(|t| t.client == client)?;
        let [high, low] = block.to_be_bytes();
        let ack = Vec::from([0, ACK, high, low]);
        if block == transfer.block {
            return Some(ack); // our answer got lost
        }
        if block != transfer.block.wrapping_add(1) || data.len() > transfer.block_size {
            return None;
        }
        transfer.block = block;
        transfer.heard = now;
        transfer.waiting.extend_from_slice(data);
        let last = data.len() < transfer.block_size;
        match self.store(last) {
            Ok(()) => {
                if last {
                    self.transfer = None;
                    self.done = true;
                    info!("update complete");
                }
                Some(ack)
            }
            Err(problem) => {
                warn!("update refused: {problem}");
                self.transfer = None;
                Some(error(problem))
            }
        }
    }

    fn store(&mut self, last: bool) -> Result<(), &'static str> {
        let transfer = self.transfer.as_mut().ok_or("no update")?;
        if transfer.image.is_none() {
            let Some(header) = transfer.waiting.first_chunk::<HEADER>() else {
                return if last { Err("not an update file") } else { Ok(()) };
            };
            let image = check(header, &self.key, self.build)?;
            if !self.storage.begin(image.len) {
                return Err("the image does not fit");
            }
            transfer.image = Some(image);
            transfer.waiting.drain(..HEADER);
        }
        let image = transfer.image.as_mut().unwrap();
        if image.stored + transfer.waiting.len() > image.len {
            return Err("longer than announced");
        }
        while transfer.waiting.len() >= SECTOR || last && !transfer.waiting.is_empty() {
            let part = &transfer.waiting[..transfer.waiting.len().min(SECTOR)];
            image.hasher.update(part);
            if !self.storage.write(image.stored, part) {
                return Err("cannot write to the flash");
            }
            image.stored += part.len();
            let len = part.len();
            transfer.waiting.drain(..len);
        }
        if !last {
            return Ok(());
        }
        let hash: [u8; 32] = image.hasher.clone().finalize().into();
        if image.stored != image.len || hash != image.hash {
            return Err("damaged on the way");
        }
        if self.storage.activate() {
            Ok(())
        } else {
            Err("cannot activate the update")
        }
    }
}

fn check(header: &[u8; HEADER], key: &VerifyingKey, build: u32) -> Result<Image, &'static str> {
    let (signed, signature) = header.split_at(SIGNED);
    if signed[..4] != MAGIC {
        return Err("not an update file");
    }
    let signature = Signature::from_slice(signature).map_err(|_| "bad signature")?;
    key.verify_strict(&[CONTEXT, signed].concat(), &signature)
        .map_err(|_| "bad signature")?;
    let number = |at: usize| u32::from_le_bytes(signed[at..at + 4].try_into().unwrap());
    if number(4) < build {
        return Err("older than the running firmware");
    }
    Ok(Image {
        len: number(8) as usize,
        hash: signed[12..].try_into().unwrap(),
        hasher: Sha256::new(),
        stored: 0,
    })
}

fn error(text: &str) -> Vec<u8> {
    [&[0, ERROR, 0, 0], text.as_bytes(), &[0]].concat()
}

/// Makes an update file, for the build machine.
pub fn sign(key: &[u8; 32], build: u32, image: &[u8]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend(build.to_le_bytes());
    out.extend((image.len() as u32).to_le_bytes());
    out.extend(Sha256::digest(image));
    let signature = SigningKey::from_bytes(key).sign(&[CONTEXT, &out[..]].concat());
    out.extend(signature.to_bytes());
    out.extend_from_slice(image);
    out
}

pub fn public_key(key: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(key).verifying_key().to_bytes()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const ME: Client = ([100, 64, 0, 2], 5000);

    /// The stored bytes, and whether they were activated.
    #[derive(Clone, Default)]
    struct Memory(Arc<Mutex<(Vec<u8>, bool)>>);

    impl Storage for Memory {
        fn begin(&mut self, len: usize) -> bool {
            self.0.lock().unwrap().0.clear();
            len <= 20_000
        }

        fn write(&mut self, offset: usize, data: &[u8]) -> bool {
            let mut memory = self.0.lock().unwrap();
            assert!(offset == memory.0.len() && offset.is_multiple_of(SECTOR) && data.len() <= SECTOR);
            memory.0.extend(data);
            true
        }

        fn activate(&mut self) -> bool {
            self.0.lock().unwrap().1 = true;
            true
        }
    }

    /// Sends a file, every block twice. Returns the error message, if any.
    fn send(updater: &mut Updater, file: &[u8]) -> Option<String> {
        let hello = updater
            .receive(0, ME, b"\0\x02fw\0octet\0blksize\01024\0tsize\01\0")
            .unwrap();
        assert_eq!(hello, b"\0\x06blksize\01024\0");
        for (i, block) in file
            .chunks(1024)
            .chain((file.len() % 1024 == 0).then_some(&[][..]))
            .enumerate()
        {
            let number = (i as u16 + 1).to_be_bytes();
            let message = [&[0, DATA], &number[..], block].concat();
            let answer = updater.receive(0, ME, &message).unwrap();
            if answer[1] == ERROR {
                return Some(String::from_utf8_lossy(&answer[4..answer.len() - 1]).into());
            }
            assert_eq!(answer, [&[0, ACK], &number[..]].concat());
            if !updater.is_done() {
                assert_eq!(updater.receive(0, ME, &message), Some(answer));
            }
        }
        None
    }

    fn updater() -> (Updater, Memory) {
        let memory = Memory::default();
        (
            Updater::new(&public_key(&KEY), 100, Box::new(memory.clone())).unwrap(),
            memory,
        )
    }

    #[test]
    fn installs_a_signed_image() {
        for len in [1, 4096, 4096 * 2 - HEADER % 1024, 10_000] {
            let image: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let (mut updater, memory) = updater();
            assert_eq!(send(&mut updater, &sign(&KEY, 100, &image)), None);
            assert!(updater.is_done());
            assert_eq!(*memory.0.lock().unwrap(), (image, true));
        }
    }

    #[test]
    fn refuses_everything_else() {
        let good = sign(&KEY, 100, &[1; 10_000]);
        let changed = |at: usize| {
            let mut file = good.clone();
            file[at] ^= 1;
            file
        };
        // These must not even touch the flash.
        for (file, why) in [
            (sign(&[8; 32], 100, &[1; 100]), "bad signature"),
            (changed(8), "bad signature"),
            (changed(20), "bad signature"),
            (changed(60), "bad signature"),
            (changed(0), "not an update file"),
            (good[..50].to_vec(), "not an update file"),
            (sign(&KEY, 99, &[1; 100]), "older than the running firmware"),
            (sign(&KEY, 100, &[1; 20_001]), "the image does not fit"),
        ] {
            let (mut updater, memory) = updater();
            assert_eq!(send(&mut updater, &file).as_deref(), Some(why));
            assert!(memory.0.lock().unwrap().0.is_empty() && !updater.is_done());
        }
        // And these must not be started.
        for (file, why) in [
            (changed(9_000), "damaged on the way"),
            (good[..9_000].to_vec(), "damaged on the way"),
            ([&good[..], &[0]].concat(), "longer than announced"),
        ] {
            let (mut updater, memory) = updater();
            assert_eq!(send(&mut updater, &file).as_deref(), Some(why));
            assert!(!memory.0.lock().unwrap().1 && !updater.is_done());
        }
    }

    #[test]
    fn one_client_at_a_time() {
        let (mut updater, _) = updater();
        let other = ([100, 64, 0, 3], 1);
        let hello = b"\0\x02fw\0octet\0";
        assert_eq!(updater.receive(0, ME, hello).unwrap(), [0, ACK, 0, 0]);
        assert_eq!(updater.receive(1, other, hello).unwrap()[1], ERROR);
        assert!(updater.receive(1, other, &[0, DATA, 0, 1, 9]).is_none());
        assert_eq!(updater.receive(30_000, other, hello).unwrap()[1], ACK);
        assert!(updater.is_busy(31_000) && !updater.is_busy(60_000));
        updater.status = "all is well".into();
        for (request, answer) in [
            (&b"\0\x01version\0octet\0"[..], &b"\0\x03\0\x01build 100\n"[..]),
            (b"\0\x01status\0octet\0", b"\0\x03\0\x01build 100\nall is well\n"),
        ] {
            assert_eq!(updater.receive(0, ME, request).unwrap(), answer);
        }
        assert!(updater.receive(0, ME, &[]).is_none());
    }
}
