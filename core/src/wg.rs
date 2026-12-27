//! WireGuard: the Noise_IKpsk2 handshake and the encrypted transport of one peer.

use alloc::vec::Vec;

use blake2::{Blake2s256, Blake2sMac, Digest, digest::consts::U16};
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, KeyInit, Tag};
use hmac::{Mac, SimpleHmac};
use x25519_dalek::{PublicKey, StaticSecret};

pub type Key = [u8; 32];
type Rng = fn(&mut [u8]);

const INITIATION: u8 = 1;
const RESPONSE: u8 = 2;
const DATA: u8 = 4;
/// Header and tag of a data message.
pub const OVERHEAD: usize = 32;

const REKEY_AFTER_MS: u64 = 120_000;
const REJECT_AFTER_MS: u64 = 180_000;
const RETRY_MS: u64 = 5_000;
const GIVE_UP_MS: u64 = 60_000;
const KEEPALIVE_MS: u64 = 10_000;
/// Packets that wait for a handshake.
const QUEUE: usize = 8;

pub struct Keys {
    pub private: StaticSecret,
    pub public: PublicKey,
}

impl Keys {
    pub fn new(private: Key) -> Self {
        let private = StaticSecret::from(private);
        Self {
            public: PublicKey::from(&private),
            private,
        }
    }
}

fn hash(parts: &[&[u8]]) -> Key {
    let mut h = Blake2s256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Key {
    let mut h = <SimpleHmac<Blake2s256> as Mac>::new_from_slice(key).unwrap();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into_bytes().into()
}

/// The key derivation function with up to 3 results.
fn kdf<const N: usize>(key: &Key, input: &[u8]) -> [Key; N] {
    let secret = hmac(key, &[input]);
    let mut out = [[0; 32]; N];
    let mut previous = &[][..];
    for (i, key) in out.iter_mut().enumerate() {
        *key = hmac(&secret, &[previous, &[i as u8 + 1]]);
        previous = key;
    }
    out
}

fn mac1(receiver: &PublicKey, message: &[u8]) -> [u8; 16] {
    let key = hash(&[b"mac1----", receiver.as_bytes()]);
    let mut mac = <Blake2sMac<U16> as Mac>::new_from_slice(&key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// Chaining key and transcript hash.
#[derive(Clone)]
struct Noise {
    chain: Key,
    hash: Key,
}

impl Noise {
    fn new(responder: &PublicKey) -> Self {
        let chain = hash(&[b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"]);
        let id = hash(&[&chain, b"WireGuard v1 zx2c4 Jason@zx2c4.com"]);
        Self {
            chain,
            hash: hash(&[&id, responder.as_bytes()]),
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = hash(&[&self.hash, data]);
    }

    fn mix_key(&mut self, input: &[u8]) {
        [self.chain] = kdf(&self.chain, input);
    }

    /// Mixes in a shared secret and returns the key for the next field.
    fn mix_secret(&mut self, secret: &[u8]) -> Key {
        let [chain, key] = kdf(&self.chain, secret);
        self.chain = chain;
        key
    }

    fn seal(&mut self, key: &Key, plain: &[u8]) -> Vec<u8> {
        let mut data = plain.to_vec();
        let tag = cipher(key)
            .encrypt_in_place_detached(&[0; 12].into(), &self.hash, &mut data)
            .unwrap();
        data.extend_from_slice(&tag);
        self.mix_hash(&data);
        data
    }

    fn open(&mut self, key: &Key, sealed: &[u8]) -> Option<Vec<u8>> {
        let (data, tag) = sealed.split_at_checked(sealed.len().checked_sub(16)?)?;
        let mut data = data.to_vec();
        cipher(key)
            .decrypt_in_place_detached(&[0; 12].into(), &self.hash, &mut data, Tag::from_slice(tag))
            .ok()?;
        self.mix_hash(sealed);
        Some(data)
    }

    /// The steps of the response that both sides share, and the key for its empty field.
    fn response(&mut self, ephemeral: &PublicKey, secrets: [&[u8]; 2], psk: &Key) -> Key {
        self.mix_key(ephemeral.as_bytes());
        self.mix_hash(ephemeral.as_bytes());
        secrets.iter().for_each(|s| self.mix_key(s));
        let [chain, tau, key] = kdf(&self.chain, psk);
        self.chain = chain;
        self.mix_hash(&tau);
        key
    }
}

fn cipher(key: &Key) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}

struct Handshake {
    index: u32,
    ephemeral: StaticSecret,
    noise: Noise,
    first_try: u64,
    last_try: u64,
}

struct Session {
    local: u32,
    remote: u32,
    send: ChaCha20Poly1305,
    receive: ChaCha20Poly1305,
    counter: u64,
    /// Highest received counter + 1, and a bitmap of the 128 before it.
    top: u64,
    seen: u128,
    created: u64,
    initiator: bool,
    last_sent: u64,
    /// Time of received data that nothing was sent after.
    unanswered: Option<u64>,
}

impl Session {
    fn new(chain: &Key, local: u32, remote: u32, initiator: bool, now: u64) -> Self {
        let [first, second] = kdf(chain, &[]);
        let (send, receive) = if initiator {
            (first, second)
        } else {
            (second, first)
        };
        Self {
            local,
            remote,
            send: cipher(&send),
            receive: cipher(&receive),
            counter: 0,
            top: 0,
            seen: 0,
            created: now,
            initiator,
            last_sent: now,
            unanswered: None,
        }
    }

    fn alive(&self, now: u64) -> bool {
        now - self.created < REJECT_AFTER_MS
    }

    /// Whether the counter is new. Call it only for authentic messages.
    fn fresh(&mut self, counter: u64) -> bool {
        if counter >= self.top {
            let shift = counter + 1 - self.top;
            self.seen = if shift < 128 { self.seen << shift } else { 0 } | 1;
            self.top = counter + 1;
            return true;
        }
        let age = self.top - 1 - counter;
        if age >= 128 || self.seen >> age & 1 == 1 {
            return false;
        }
        self.seen |= 1 << age;
        true
    }

    fn seal(&mut self, now: u64, packet: &[u8]) -> Vec<u8> {
        let padded = packet.len().next_multiple_of(16);
        let mut message = Vec::with_capacity(padded + OVERHEAD);
        message.extend([DATA, 0, 0, 0]);
        message.extend(self.remote.to_le_bytes());
        message.extend(self.counter.to_le_bytes());
        message.extend_from_slice(packet);
        message.resize(16 + padded, 0);
        let tag = self
            .send
            .encrypt_in_place_detached(&nonce(self.counter).into(), &[], &mut message[16..]);
        message.extend_from_slice(&tag.unwrap());
        self.counter += 1;
        self.last_sent = now;
        self.unanswered = None;
        message
    }
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// The connection with one peer. Messages to send are appended to `out`.
pub struct Tunnel {
    peer: PublicKey,
    static_secret: Key,
    psk: Key,
    handshake: Option<Handshake>,
    current: Option<Session>,
    previous: Option<Session>,
    /// As responder: new keys, unused until the peer has used them.
    next: Option<Session>,
    last_timestamp: [u8; 12],
    /// The wall clock in our last handshake.
    sent_unix_ms: u64,
    queue: Vec<Vec<u8>>,
    rng: Rng,
}

impl Tunnel {
    pub fn new(keys: &Keys, peer: Key, rng: Rng) -> Self {
        let peer = PublicKey::from(peer);
        Self {
            static_secret: keys.private.diffie_hellman(&peer).to_bytes(),
            peer,
            psk: [0; 32],
            handshake: None,
            current: None,
            previous: None,
            next: None,
            last_timestamp: [0; 12],
            sent_unix_ms: 0,
            queue: Vec::new(),
            rng,
        }
    }

    pub fn is_up(&self, now: u64) -> bool {
        self.current.as_ref().is_some_and(|s| s.alive(now))
    }

    fn random<const N: usize>(&self) -> [u8; N] {
        let mut bytes = [0; N];
        (self.rng)(&mut bytes);
        bytes
    }

    /// Starts a handshake unless one is running. `unix_ms` is the wall clock.
    pub fn connect(&mut self, keys: &Keys, now: u64, unix_ms: u64, out: &mut Vec<Vec<u8>>) {
        if self
            .handshake
            .as_ref()
            .is_some_and(|h| now - h.last_try < RETRY_MS)
        {
            return;
        }
        let first_try = self.handshake.as_ref().map_or(now, |h| h.first_try);
        let ephemeral = StaticSecret::from(self.random::<32>());
        let public = PublicKey::from(&ephemeral);
        let index = u32::from_le_bytes(self.random());

        let mut noise = Noise::new(&self.peer);
        noise.mix_key(public.as_bytes());
        noise.mix_hash(public.as_bytes());
        let key = noise.mix_secret(ephemeral.diffie_hellman(&self.peer).as_bytes());
        let sealed_static = noise.seal(&key, keys.public.as_bytes());
        let key = noise.mix_secret(&self.static_secret);
        // Peers ignore a handshake that is not newer than the last one, but a clock can be set back.
        let unix_ms = unix_ms.max(self.sent_unix_ms + 1);
        self.sent_unix_ms = unix_ms;
        // TAI64N
        let mut timestamp = [0; 12];
        timestamp[..8].copy_from_slice(&((1 << 62) + 10 + unix_ms / 1000).to_be_bytes());
        timestamp[8..].copy_from_slice(&((unix_ms % 1000) as u32 * 1_000_000).to_be_bytes());
        let sealed_timestamp = noise.seal(&key, &timestamp);

        let mut message = Vec::with_capacity(148);
        message.extend([INITIATION, 0, 0, 0]);
        message.extend(index.to_le_bytes());
        message.extend(public.as_bytes());
        message.extend(sealed_static);
        message.extend(sealed_timestamp);
        finish(&mut message, &self.peer);
        out.push(message);
        self.handshake = Some(Handshake {
            index,
            ephemeral,
            noise,
            first_try,
            last_try: now,
        });
    }

    /// Encrypts a packet, or starts a handshake and keeps the packet for later.
    pub fn send(&mut self, keys: &Keys, now: u64, unix_ms: u64, packet: &[u8], out: &mut Vec<Vec<u8>>) {
        match &mut self.current {
            Some(session) if session.alive(now) => {
                out.push(session.seal(now, packet));
                if session.initiator && now - session.created > REKEY_AFTER_MS {
                    self.connect(keys, now, unix_ms, out);
                }
            }
            _ => {
                if self.queue.len() == QUEUE {
                    self.queue.remove(0);
                }
                self.queue.push(packet.to_vec());
                self.connect(keys, now, unix_ms, out);
            }
        }
    }

    /// Handles a message from the peer. Returns the packet of a data message.
    pub fn receive(
        &mut self,
        keys: &Keys,
        now: u64,
        message: &[u8],
        out: &mut Vec<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        match (*message.first()?, message.len()) {
            (INITIATION, 148) => self.respond(keys, now, message, out).and(None),
            (RESPONSE, 92) => self.complete(keys, now, message, out).and(None),
            (DATA, OVERHEAD..) => self.open(now, message, out),
            // ponytail: cookie replies are ignored, they only matter when a peer is under attack.
            _ => None,
        }
    }

    fn respond(&mut self, keys: &Keys, now: u64, message: &[u8], out: &mut Vec<Vec<u8>>) -> Option<()> {
        if message[116..132] != mac1(&keys.public, &message[..116]) {
            return None;
        }
        let their_ephemeral = PublicKey::from(<Key>::try_from(&message[8..40]).unwrap());
        let mut noise = Noise::new(&keys.public);
        noise.mix_key(their_ephemeral.as_bytes());
        noise.mix_hash(their_ephemeral.as_bytes());
        let key = noise.mix_secret(keys.private.diffie_hellman(&their_ephemeral).as_bytes());
        if noise.open(&key, &message[40..88])? != self.peer.as_bytes() {
            return None;
        }
        let key = noise.mix_secret(&self.static_secret);
        let timestamp: [u8; 12] = noise.open(&key, &message[88..116])?.try_into().ok()?;
        if timestamp <= self.last_timestamp {
            return None; // replayed
        }
        self.last_timestamp = timestamp;

        let ephemeral = StaticSecret::from(self.random::<32>());
        let public = PublicKey::from(&ephemeral);
        let secrets = [
            ephemeral.diffie_hellman(&their_ephemeral),
            ephemeral.diffie_hellman(&self.peer),
        ];
        let key = noise.response(&public, [secrets[0].as_bytes(), secrets[1].as_bytes()], &self.psk);
        let empty = noise.seal(&key, &[]);
        let index = u32::from_le_bytes(self.random());

        let mut response = Vec::with_capacity(92);
        response.extend([RESPONSE, 0, 0, 0]);
        response.extend(index.to_le_bytes());
        response.extend(&message[4..8]);
        response.extend(public.as_bytes());
        response.extend(empty);
        finish(&mut response, &self.peer);
        out.push(response);
        let remote = u32::from_le_bytes(message[4..8].try_into().unwrap());
        self.next = Some(Session::new(&noise.chain, index, remote, false, now));
        Some(())
    }

    fn complete(&mut self, keys: &Keys, now: u64, message: &[u8], out: &mut Vec<Vec<u8>>) -> Option<()> {
        let handshake = self.handshake.as_ref()?;
        if message[60..76] != mac1(&keys.public, &message[..60])
            || message[8..12] != handshake.index.to_le_bytes()
        {
            return None;
        }
        let ephemeral = PublicKey::from(<Key>::try_from(&message[12..44]).unwrap());
        let mut noise = handshake.noise.clone();
        let secrets = [
            handshake.ephemeral.diffie_hellman(&ephemeral),
            keys.private.diffie_hellman(&ephemeral),
        ];
        let key = noise.response(
            &ephemeral,
            [secrets[0].as_bytes(), secrets[1].as_bytes()],
            &self.psk,
        );
        noise.open(&key, &message[44..60])?;
        let remote = u32::from_le_bytes(message[4..8].try_into().unwrap());
        let session = Session::new(&noise.chain, handshake.index, remote, true, now);
        self.handshake = None;
        self.activate(session, now, out);
        Some(())
    }

    /// Uses new keys and sends what waited for them, or an empty packet to confirm them.
    fn activate(&mut self, session: Session, now: u64, out: &mut Vec<Vec<u8>>) {
        self.previous = self.current.replace(session);
        let session = self.current.as_mut().unwrap();
        let queue = core::mem::take(&mut self.queue);
        if session.initiator && queue.is_empty() {
            out.push(session.seal(now, &[]));
        }
        out.extend(queue.iter().map(|packet| session.seal(now, packet)));
    }

    fn open(&mut self, now: u64, message: &[u8], out: &mut Vec<Vec<u8>>) -> Option<Vec<u8>> {
        let index = u32::from_le_bytes(message[4..8].try_into().unwrap());
        let counter = u64::from_le_bytes(message[8..16].try_into().unwrap());
        let sessions = [&mut self.current, &mut self.previous, &mut self.next];
        let session = sessions
            .into_iter()
            .flatten()
            .find(|s| s.local == index && s.alive(now))?;
        let (data, tag) = message[16..].split_at(message.len() - OVERHEAD);
        let mut packet = data.to_vec();
        session
            .receive
            .decrypt_in_place_detached(&nonce(counter).into(), &[], &mut packet, Tag::from_slice(tag))
            .ok()?;
        if !session.fresh(counter) {
            return None;
        }
        if !packet.is_empty() {
            session.unanswered.get_or_insert(now);
        }
        if self.next.as_ref().is_some_and(|s| s.local == index) {
            let session = self.next.take()?;
            self.activate(session, now, out);
        }
        // Cut the padding off.
        let word = |at: usize| {
            packet
                .get(at..at + 2)
                .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
        };
        let len = match packet.first()? >> 4 {
            4 => word(2).filter(|&len| len >= 20)?,
            6 => 40 + word(4)?,
            _ => return None,
        };
        (len <= packet.len()).then(|| {
            packet.truncate(len);
            packet
        })
    }

    /// Call it about once a second.
    pub fn tick(&mut self, keys: &Keys, now: u64, unix_ms: u64, out: &mut Vec<Vec<u8>>) {
        for session in [&mut self.current, &mut self.previous, &mut self.next] {
            session.take_if(|s| !s.alive(now));
        }
        if let Some(session) = &mut self.current
            && session
                .unanswered
                .is_some_and(|since| now - since >= KEEPALIVE_MS)
        {
            out.push(session.seal(now, &[]));
        }
        if let Some(handshake) = &self.handshake {
            if now - handshake.first_try > GIVE_UP_MS {
                self.handshake = None;
                self.queue.clear();
            } else {
                self.connect(keys, now, unix_ms, out);
            }
        }
    }
}

/// Appends both MACs, the second one is only used under load.
fn finish(message: &mut Vec<u8>, receiver: &PublicKey) {
    let mac = mac1(receiver, message);
    message.extend(mac);
    message.extend([0; 16]);
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn rng(out: &mut [u8]) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static STATE: AtomicU64 = AtomicU64::new(1);
        for byte in out {
            let s = STATE.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
            *byte = (s ^ s >> 29).wrapping_mul(0xBF58_476D_1CE4_E5B9).to_be_bytes()[1];
        }
    }

    pub fn packet(len: usize) -> Vec<u8> {
        let mut p = std::vec![0x45, 0];
        p.extend((len as u16).to_be_bytes());
        p.extend((4..len).map(|i| i as u8));
        p
    }

    #[test]
    fn two_tunnels_talk() {
        let (a_keys, b_keys) = (Keys::new([1; 32]), Keys::new([2; 32]));
        let mut a = Tunnel::new(&a_keys, b_keys.public.to_bytes(), rng);
        let mut b = Tunnel::new(&b_keys, a_keys.public.to_bytes(), rng);
        let (mut to_a, mut to_b) = (Vec::new(), Vec::new());
        a.send(&a_keys, 0, 5000, &packet(100), &mut to_b);
        let initiation = to_b.remove(0);
        assert!(b.receive(&b_keys, 0, &initiation, &mut to_a).is_none());
        // A replayed initiation gets no answer.
        let mut nothing = Vec::new();
        b.receive(&b_keys, 0, &initiation, &mut nothing);
        assert!(nothing.is_empty());
        assert!(!b.is_up(0));

        assert!(a.receive(&a_keys, 0, &to_a.remove(0), &mut to_b).is_none());
        assert!(a.is_up(0));
        let data = to_b.remove(0);
        assert_eq!(b.receive(&b_keys, 0, &data, &mut to_a), Some(packet(100)));
        assert!(b.is_up(0));
        // Replayed, and damaged.
        assert!(b.receive(&b_keys, 0, &data, &mut to_a).is_none());
        b.send(&b_keys, 0, 0, &packet(33), &mut to_a);
        let mut answer = to_a.remove(0);
        answer[20] ^= 1;
        assert!(a.receive(&a_keys, 0, &answer, &mut to_b).is_none());
        answer[20] ^= 1;
        assert_eq!(a.receive(&a_keys, 0, &answer, &mut to_b), Some(packet(33)));

        // Received data gets an answer after 10 seconds, old keys die after 3 minutes.
        to_a.clear();
        to_b.clear();
        a.tick(&a_keys, KEEPALIVE_MS, 0, &mut to_b);
        assert_eq!(to_b.len(), 1);
        a.tick(&a_keys, REJECT_AFTER_MS, 0, &mut to_b);
        assert!(!a.is_up(REJECT_AFTER_MS));
    }

    #[test]
    fn connects_after_the_clock_was_set_back() {
        let (a_keys, b_keys) = (Keys::new([1; 32]), Keys::new([2; 32]));
        let mut a = Tunnel::new(&a_keys, b_keys.public.to_bytes(), rng);
        let mut b = Tunnel::new(&b_keys, a_keys.public.to_bytes(), rng);
        for (now, unix_ms) in [(0, 1_000_000), (RETRY_MS, 910_000), (2 * RETRY_MS, 915_000)] {
            let (mut to_a, mut to_b) = (Vec::new(), Vec::new());
            a.connect(&a_keys, now, unix_ms, &mut to_b);
            b.receive(&b_keys, now, &to_b[0], &mut to_a);
            assert_eq!(to_a.len(), 1, "no answer at {now}");
        }
    }

    #[test]
    fn replay_window() {
        let mut s = Session::new(&[0; 32], 1, 2, true, 0);
        assert!(s.fresh(0) && s.fresh(5) && s.fresh(3) && !s.fresh(3) && !s.fresh(5));
        assert!(s.fresh(500) && !s.fresh(5) && s.fresh(400) && !s.fresh(372));
    }
}
