//! The NetBird client: login, network map, signaling, relay, and the way of every packet.
//!
//! It needs two TLS connections to the server, one with ALPN "h2" for management and signal and one
//! with HTTP/1.1 for the relay. Received bytes go in, bytes to send come out of `mgmt_out` and
//! `relay_out`, packets for the internet out of `wan_out`.
//!
//! Limits: IPv4 only, all traffic goes through the relay, and signal has to run on the same address
//! as management, which is the default of self-hosted servers.

use alloc::{
    collections::VecDeque,
    format,
    string::{String, ToString},
    vec::Vec,
};

use crypto_box::{SalsaBox, Tag, aead::AeadInPlace};
use log::{debug, info, warn};
use sha2::{Digest, Sha256};

use crate::{
    base64, h2,
    ip::{self, ICMP, Ip, Prefix, Rule, TCP, UDP},
    nat::Nat,
    proto::{Fields, find, put_bytes, put_number},
    update::{self, Updater},
    wg::{Key, Keys, Tunnel},
    ws,
};

/// The server switches features by this version. Newer ones would promise things that are missing
/// here, like waiting for connections on demand. The part behind the plus is ignored.
const VERSION: &str = "0.44.0+esp32c6-exit-node";
const MANAGEMENT: &str = "/management.ManagementService/";
const SIGNAL: &str = "/signalexchange.SignalExchange/";
const PERMISSION_DENIED: u32 = 7;

const OFFER_MS: u64 = 60_000;
const SIGNAL_RETRY_MS: u64 = 5_000;
/// The relay sends a health check every 25 seconds.
const RELAY_SILENCE_MS: u64 = 40_000;
/// More waiting data than this means that the relay connection is too slow: drop, like any router.
/// The buffer has this size from the start, growing one would need memory in one large piece.
const RELAY_QUEUE: usize = 24 * 1024;
const RELAY_BUFFER: usize = RELAY_QUEUE + 2 * 1024;
const WAN_QUEUE: usize = 24;
const MAX_PEERS: usize = 64;
/// Larger packets from the internet would not fit through the tunnel.
const MTU: usize = 1420;

const RELAY_DATA: u8 = 3;
const RELAY_CLOSE: u8 = 4;
const RELAY_HEALTH: u8 = 5;
const RELAY_AUTH: u8 = 6;
const RELAY_AUTH_RESPONSE: u8 = 7;
type RelayId = [u8; 36];

pub struct Config {
    /// Host name of the server, everything is on port 443.
    pub host: String,
    pub setup_key: Option<String>,
    /// Name of this peer in the dashboard.
    pub name: String,
    pub private_key: Key,
}

/// The connection has to be opened again.
#[derive(Debug)]
pub struct Lost(pub String);

impl From<h2::Broken> for Lost {
    fn from(e: h2::Broken) -> Self {
        Self(format!("management: {}", e.0))
    }
}

impl From<ws::Broken> for Lost {
    fn from(e: ws::Broken) -> Self {
        Self(format!("relay: {}", e.0))
    }
}

struct Peer {
    key: Key,
    name: String,
    secret: SalsaBox,
    relay_id: RelayId,
    allowed: Vec<Prefix>,
    tunnel: Tunnel,
    wants_answer: bool,
    last_offer: Option<u64>,
}

#[derive(Default)]
struct Relay {
    /// Token from the management server.
    payload: String,
    signature: Vec<u8>,
    socket: Option<ws::WebSocket>,
    /// Address of the relay instance, once we are logged in there.
    instance: Option<String>,
    last_heard: u64,
}

#[derive(Default)]
struct Management {
    http: Option<h2::Connection>,
    server: Option<SalsaBox>,
    key_call: u32,
    login_call: u32,
    sent_setup_key: bool,
    sync_call: u32,
    signal_call: u32,
    signal_retry: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Status {
    pub synced: bool,
    pub relay: bool,
    pub address: Option<Prefix>,
    pub peers: usize,
    pub peers_up: usize,
    /// Networks that this node routes for others, 0.0.0.0/0 makes it an exit node.
    pub routes: Vec<Prefix>,
    pub connections: usize,
    /// Bytes from peers to the internet and back.
    pub sent: u64,
    pub received: u64,
    pub refused: u64,
}

pub struct Node {
    config: Config,
    keys: Keys,
    name: String,
    rng: fn(&mut [u8]),
    /// Difference between the wall clock and `now`, both in milliseconds.
    clock: u64,
    management: Management,
    relay: Relay,
    peers: Vec<Peer>,
    peer_rules: Vec<Rule>,
    route_rules: Vec<Rule>,
    nat: Nat,
    /// Our address in the Wi-Fi.
    pub wan: Option<Ip>,
    relay_out: Vec<u8>,
    pub wan_out: VecDeque<Vec<u8>>,
    status: Status,
    /// Takes firmware updates from peers, if there is one.
    pub updater: Option<Updater>,
}

impl Node {
    pub fn new(config: Config, rng: fn(&mut [u8])) -> Self {
        let keys = Keys::new(config.private_key);
        Self {
            name: base64::encode(keys.public.as_bytes()),
            keys,
            config,
            rng,
            clock: 0,
            management: Management::default(),
            relay: Relay::default(),
            peers: Vec::new(),
            peer_rules: Vec::new(),
            route_rules: Vec::new(),
            nat: Nat::default(),
            wan: None,
            relay_out: Vec::with_capacity(RELAY_BUFFER),
            wan_out: VecDeque::new(),
            status: Status::default(),
            updater: None,
        }
    }

    pub fn host(&self) -> &str {
        &self.config.host
    }

    pub fn public_key(&self) -> &str {
        &self.name
    }

    /// Handshakes carry the time.
    pub fn set_clock(&mut self, now: u64, unix_ms: u64) {
        self.clock = unix_ms.saturating_sub(now);
    }

    /// The wall clock.
    pub fn unix_ms(&self, now: u64) -> u64 {
        now + self.clock
    }

    pub fn status(&self, now: u64) -> Status {
        Status {
            relay: self.relay.instance.is_some(),
            peers: self.peers.len(),
            peers_up: self.peers.iter().filter(|p| p.tunnel.is_up(now)).count(),
            connections: self.nat.len(),
            ..self.status.clone()
        }
    }

    fn random<const N: usize>(&self) -> [u8; N] {
        let mut bytes = [0; N];
        (self.rng)(&mut bytes);
        bytes
    }

    /// Nonce, tag, encrypted data.
    fn seal(&self, secret: &SalsaBox, plain: &[u8]) -> Vec<u8> {
        let nonce: [u8; 24] = self.random();
        let mut data = plain.to_vec();
        let tag = secret
            .encrypt_in_place_detached(&nonce.into(), &[], &mut data)
            .unwrap();
        [&nonce[..], &tag, &data].concat()
    }

    // ---- Management and signal ----

    pub fn mgmt_connected(&mut self) {
        let mut http = h2::Connection::new(&self.config.host);
        let key_call = http.call(&format!("{MANAGEMENT}GetServerKey"), None, &[]);
        self.management = Management {
            http: Some(http),
            key_call,
            ..Management::default()
        };
    }

    pub fn mgmt_lost(&mut self) {
        self.management = Management::default();
        self.status.synced = false;
    }

    /// Bytes to send to the management server.
    pub fn mgmt_out(&mut self) -> Vec<u8> {
        self.management
            .http
            .as_mut()
            .map(|h| core::mem::take(&mut h.out))
            .unwrap_or_default()
    }

    pub fn mgmt_receive(&mut self, now: u64, data: &[u8]) -> Result<(), Lost> {
        let Some(http) = &mut self.management.http else {
            return Ok(());
        };
        let mut events = Vec::new();
        http.receive(data, &mut events)?;
        for event in events {
            match event {
                h2::Event::Message { stream, data } => self.mgmt_message(now, stream, data)?,
                h2::Event::End {
                    stream,
                    status,
                    message,
                } => self.call_ended(now, stream, status, &message)?,
                h2::Event::Header { stream, name, value } => {
                    if name == "x-wiretrustee-peer-registered" && stream == self.management.signal_call {
                        info!("signal connected");
                    } else if name == ":status" && value != "200" {
                        return Err(Lost(format!("HTTP status {value}")));
                    }
                }
            }
        }
        Ok(())
    }

    fn mgmt_message(&mut self, now: u64, stream: u32, data: Vec<u8>) -> Result<(), Lost> {
        let m = &mut self.management;
        if stream == m.key_call {
            let key = find(&data, 1)
                .and_then(|v| parse_key(v.str()))
                .ok_or(Lost("no server key".into()))?;
            m.server = Some(SalsaBox::new(&key.into(), &self.config.private_key.into()));
            self.login(false);
        } else if stream == m.login_call || stream == m.sync_call {
            let sealed = find(&data, 2).map(|v| v.bytes()).unwrap_or_default();
            let message = m.server.as_ref().and_then(|s| open(s, sealed));
            drop(data);
            let message = message.ok_or(Lost("unreadable answer of the management server".into()))?;
            if stream == m.login_call {
                info!("logged in");
                self.start_sync();
            } else {
                self.apply_sync(now, &message);
            }
        } else if stream == m.signal_call {
            self.signal_message(now, &data);
        }
        Ok(())
    }

    fn call_ended(&mut self, now: u64, stream: u32, status: Option<u32>, message: &str) -> Result<(), Lost> {
        let m = &mut self.management;
        let ok = status == Some(0);
        if stream == m.login_call && status == Some(PERMISSION_DENIED) && !m.sent_setup_key {
            // Not registered yet.
            if self.config.setup_key.is_none() {
                return Err(Lost("this device is not registered and has no setup key".into()));
            }
            info!("registering with the setup key");
            self.login(true);
        } else if stream == m.sync_call || !ok && (stream == m.login_call || stream == m.key_call) {
            return Err(Lost(format!("management server: {message} ({status:?})")));
        } else if stream == m.signal_call {
            m.signal_call = 0;
            m.signal_retry = now + SIGNAL_RETRY_MS;
        } else if !ok {
            debug!("call failed: {message} ({status:?})");
        }
        Ok(())
    }

    fn meta(&self) -> Vec<u8> {
        let mut meta = Vec::new();
        for (field, value) in [
            (1, self.config.name.as_str()),
            (2, "embedded"),
            (3, "esp-hal"),
            (4, "1.3"),
            (5, "esp32c6"),
            (6, "bare-metal Rust"),
            (7, VERSION),
            (9, "1.3"),
            (10, "1.3"),
        ] {
            put_bytes(&mut meta, field, value.as_bytes());
        }
        meta
    }

    /// Calls a method of the management server with an encrypted message.
    fn mgmt_call(&mut self, method: &str, message: &[u8]) -> u32 {
        let Some(server) = &self.management.server else {
            return 0;
        };
        let mut envelope = Vec::new();
        put_bytes(&mut envelope, 1, self.name.as_bytes());
        put_bytes(&mut envelope, 2, &self.seal(server, message));
        let http = self.management.http.as_mut();
        http.map_or(0, |h| h.call(&format!("{MANAGEMENT}{method}"), None, &envelope))
    }

    fn login(&mut self, with_setup_key: bool) {
        let mut request = Vec::new();
        if with_setup_key && let Some(key) = &self.config.setup_key {
            put_bytes(&mut request, 1, key.as_bytes());
        }
        put_bytes(&mut request, 2, &self.meta());
        self.management.sent_setup_key = with_setup_key;
        self.management.login_call = self.mgmt_call("Login", &request);
    }

    fn start_sync(&mut self) {
        let mut request = Vec::new();
        put_bytes(&mut request, 1, &self.meta());
        self.management.sync_call = self.mgmt_call("Sync", &request);
        self.open_signal();
    }

    /// The stream on which messages of other peers arrive.
    fn open_signal(&mut self) {
        let header = Some(("x-wiretrustee-peer-id", self.name.as_str()));
        if let Some(http) = &mut self.management.http {
            self.management.signal_call = http.call(&format!("{SIGNAL}ConnectStream"), header, &[]);
        }
    }

    fn apply_sync(&mut self, now: u64, message: &[u8]) {
        if let Some(relay) = find(message, 1).and_then(|config| find(config.bytes(), 4)) {
            let field = |n| find(relay.bytes(), n).map(|v| v.str()).unwrap_or_default();
            self.relay.payload = field(2).to_string();
            self.relay.signature = base64::decode(field(3)).unwrap_or_default();
        }
        let Some(map) = find(message, 5).map(|m| m.bytes()) else {
            return;
        };

        let address = find(map, 2)
            .and_then(|config| find(config.bytes(), 1))
            .map(|a| a.str());
        self.status.address = address.and_then(Prefix::parse).or(self.status.address);

        let mut keep = Vec::new();
        let (mut peer_rules, mut route_rules, mut routes) = (Vec::new(), Vec::new(), Vec::new());
        for (field, value) in Fields(map) {
            let value = value.bytes();
            match field {
                3 => keep.extend(self.apply_peer(value)),
                5 if find(value, 4).is_some_and(|peer| peer.str() == self.name) => {
                    routes.extend(find(value, 2).and_then(|n| Prefix::parse(n.str())));
                }
                8 => peer_rules.extend(peer_rule(value)),
                10 => route_rules.extend(route_rule(value)),
                _ => {}
            }
        }
        self.peers.retain(|p| keep.contains(&p.key));
        info!(
            "network map: {} peers, {} rules, routes {:?} with {} rules",
            self.peers.len(),
            peer_rules.len(),
            routes,
            route_rules.len()
        );
        (self.peer_rules, self.route_rules, self.status.routes) = (peer_rules, route_rules, routes);
        self.status.synced = true;
        self.signal_peers(now);
    }

    fn apply_peer(&mut self, config: &[u8]) -> Option<Key> {
        let name = find(config, 1)?.str();
        let key = parse_key(name)?;
        let allowed = Fields(config)
            .filter(|f| f.0 == 2)
            .filter_map(|(_, v)| Prefix::parse(v.str()))
            .collect();
        if let Some(peer) = self.peers.iter_mut().find(|p| p.key == key) {
            peer.allowed = allowed;
        } else if self.peers.len() < MAX_PEERS {
            let mut relay_id = *b"sha-................................";
            relay_id[4..].copy_from_slice(&Sha256::digest(name));
            self.peers.push(Peer {
                key,
                name: name.to_string(),
                secret: SalsaBox::new(&key.into(), &self.config.private_key.into()),
                relay_id,
                allowed,
                tunnel: Tunnel::new(&self.keys, key, self.rng),
                wants_answer: false,
                last_offer: None,
            });
        } else {
            warn!("too many peers, ignoring {name}");
            return None;
        }
        Some(key)
    }

    fn signal_message(&mut self, now: u64, data: &[u8]) {
        let field = |n| find(data, n).map(|v| v.bytes()).unwrap_or_default();
        let Some(peer) = self.peers.iter_mut().find(|p| p.name.as_bytes() == field(2)) else {
            return;
        };
        let Some(body) = open(&peer.secret, field(4)) else {
            warn!("unreadable message from {}", peer.name);
            return;
        };
        let kind = find(&body, 1).map_or(0, |v| v.number());
        let relay = find(&body, 8).map(|v| v.str()).unwrap_or_default();
        debug!("signal {kind} from {} at {relay}", peer.name);
        match kind {
            0 => peer.wants_answer = true,
            1 if self.relay.instance.is_some() => {
                let mut out = Vec::new();
                peer.tunnel.connect(&self.keys, now, now + self.clock, &mut out);
                let id = peer.relay_id;
                self.relay_send(&id, out);
            }
            _ => {}
        }
        self.signal_peers(now);
    }

    /// Answers offers and makes our own, as soon as others can reach us through the relay.
    fn signal_peers(&mut self, now: u64) {
        let (Some(instance), true) = (&self.relay.instance, self.management.signal_call != 0) else {
            return;
        };
        for i in 0..self.peers.len() {
            let peer = &mut self.peers[i];
            let answer = core::mem::take(&mut peer.wants_answer);
            let due = !peer.tunnel.is_up(now) && peer.last_offer.is_none_or(|last| now - last > OFFER_MS);
            if !answer && !due {
                continue;
            }
            if !answer {
                peer.last_offer = Some(now);
            }
            let mut body = Vec::new();
            put_number(&mut body, 1, answer.into());
            put_bytes(&mut body, 2, b":"); // no ICE credentials: use the relay
            put_number(&mut body, 3, 51820);
            put_bytes(&mut body, 4, VERSION.as_bytes());
            put_bytes(&mut body, 8, instance.as_bytes());
            let mut envelope = Vec::new();
            put_bytes(&mut envelope, 2, self.name.as_bytes());
            put_bytes(&mut envelope, 3, self.peers[i].name.as_bytes());
            put_bytes(&mut envelope, 4, &self.seal(&self.peers[i].secret, &body));
            if let Some(http) = &mut self.management.http {
                http.call(&format!("{SIGNAL}Send"), None, &envelope);
            }
        }
    }

    // ---- Relay ----

    /// Whether there is a token, so that the relay connection can be opened.
    pub fn relay_wanted(&self) -> bool {
        self.relay.signature.len() == 32
    }

    pub fn relay_connected(&mut self, now: u64) {
        self.relay_out.clear();
        let socket = ws::WebSocket::new(&self.config.host, "/relay", self.random(), &mut self.relay_out);
        self.relay.socket = Some(socket);
        self.relay.last_heard = now;
    }

    pub fn relay_lost(&mut self) {
        (self.relay.socket, self.relay.instance) = (None, None);
        self.relay_out.clear();
    }

    pub fn relay_receive(&mut self, now: u64, data: &[u8]) -> Result<(), Lost> {
        let Some(socket) = &mut self.relay.socket else {
            return Ok(());
        };
        let mut events = Vec::new();
        socket.receive(data, &mut events)?;
        self.relay.last_heard = now;
        for event in events {
            match event {
                ws::Event::Open => {
                    let id = Sha256::digest(&self.name);
                    let token = [&[1], &self.relay.signature[..], self.relay.payload.as_bytes()].concat();
                    let magic = [0x21, 0x12, 0xA4, 0x42];
                    self.relay_put(&[&[1, RELAY_AUTH], &magic, b"sha-", &id, &token]);
                }
                ws::Event::Ping(data) => {
                    let mask = self.random();
                    ws::put_pong(&mut self.relay_out, mask, &data);
                }
                ws::Event::Message(message) => match message.split_at_checked(2) {
                    Some(([1, RELAY_DATA], data)) => self.relay_data(now, data),
                    Some(([1, RELAY_HEALTH], _)) => self.relay_put(&[&[1, RELAY_HEALTH]]),
                    Some(([1, RELAY_AUTH_RESPONSE], url)) => {
                        let url = String::from_utf8_lossy(url).into_owned();
                        info!("relay connected: {url}");
                        self.relay.instance = Some(url);
                        self.peers.iter_mut().for_each(|p| p.last_offer = None);
                        self.signal_peers(now);
                    }
                    Some(([1, RELAY_CLOSE], _)) => return Err(Lost("closed by the relay".into())),
                    _ => {}
                },
            }
        }
        Ok(())
    }

    /// Moves bytes for the relay to `to`. Returns how many.
    pub fn relay_out(&mut self, to: &mut [u8]) -> usize {
        let len = self.relay_out.len().min(to.len());
        to[..len].copy_from_slice(&self.relay_out[..len]);
        self.relay_out.drain(..len);
        len
    }

    fn relay_put(&mut self, parts: &[&[u8]]) {
        let mask = self.random();
        ws::put_message(&mut self.relay_out, mask, parts);
    }

    fn relay_send(&mut self, to: &RelayId, messages: Vec<Vec<u8>>) {
        if self.relay.instance.is_none() {
            return;
        }
        for message in messages {
            if self.relay_out.len() < RELAY_QUEUE {
                self.relay_put(&[&[1, RELAY_DATA], to, &message]);
            }
        }
    }

    fn relay_data(&mut self, now: u64, data: &[u8]) {
        let Some((id, message)) = data.split_first_chunk::<36>() else {
            return;
        };
        let Some(i) = self.peers.iter().position(|p| p.relay_id == *id) else {
            return;
        };
        let mut out = Vec::new();
        let packet = self.peers[i].tunnel.receive(&self.keys, now, message, &mut out);
        self.relay_send(id, out);
        if let Some(packet) = packet {
            self.handle_packet(now, i, packet);
        }
    }

    // ---- Packets ----

    fn handle_packet(&mut self, now: u64, i: usize, mut packet: Vec<u8>) {
        if packet[0] >> 4 == 6 {
            if let Some(answer) = ip::refuse_ipv6(&packet) {
                self.send_packet(now, i, &answer);
            }
            return;
        }
        let Some(header) = ip::header_len(&packet) else {
            return;
        };
        let (source, destination) = (ip::source(&packet), ip::destination(&packet));
        let Some(own) = self.status.address else { return };
        let genuine = self.peers[i].allowed.iter().any(|a| a.contains(source));
        if genuine && destination == own.ip {
            if ip::allowed(&self.peer_rules, &packet) && !ip::is_fragment(&packet) {
                self.local(now, i, header, packet);
            }
            return;
        }
        let forward = genuine
            && !own.contains(destination)
            && !matches!(destination[0], 0 | 127 | 224..)
            && ip::allowed(&self.route_rules, &packet);
        match self.wan {
            Some(wan) if forward && self.nat.outbound(now, wan, &mut packet) => {
                self.status.sent += packet.len() as u64;
                if self.wan_out.len() < WAN_QUEUE {
                    self.wan_out.push_back(packet);
                }
            }
            _ => self.status.refused += 1,
        }
    }

    /// A packet for this node itself: it answers pings and takes updates.
    fn local(&mut self, now: u64, i: usize, header: usize, mut packet: Vec<u8>) {
        let (source, own) = (ip::source(&packet), ip::destination(&packet));
        let Some((_, body)) = packet.split_at_checked(header + 8) else {
            return;
        };
        match packet[9] {
            ICMP if packet[header] == 8 => {
                packet[12..16].copy_from_slice(&own);
                packet[16..20].copy_from_slice(&source);
                packet[header] = 0;
                let checksum = ip::fold(u32::from(ip::port(&packet, header + 2)) + 0x0800);
                packet[header + 2..header + 4].copy_from_slice(&checksum.to_be_bytes());
                self.send_packet(now, i, &packet);
            }
            UDP if ip::port(&packet, header + 2) == update::PORT => {
                let client = (source, ip::port(&packet, header));
                let answer = self.updater.as_mut().and_then(|u| u.receive(now, client, body));
                if let Some(answer) = answer {
                    self.send_packet(now, i, &ip::udp((own, update::PORT), client, &answer));
                }
            }
            _ => {}
        }
    }

    fn send_packet(&mut self, now: u64, i: usize, packet: &[u8]) {
        let mut out = Vec::new();
        let peer = &mut self.peers[i];
        peer.tunnel
            .send(&self.keys, now, now + self.clock, packet, &mut out);
        let id = peer.relay_id;
        self.relay_send(&id, out);
    }

    /// Whether a packet from the Wi-Fi can be an answer for a peer.
    pub fn is_for_nat(packet: &[u8]) -> bool {
        let Some(header) = ip::header_len(packet) else {
            return false;
        };
        match packet[9] {
            TCP | UDP => crate::nat::PORTS.contains(&ip::port(packet, header + 2)),
            ICMP => packet.get(header).is_some_and(|kind| matches!(kind, 0 | 3 | 11)),
            _ => false,
        }
    }

    /// Handles a packet from the Wi-Fi. Returns whether it was for a peer.
    pub fn wan_receive(&mut self, now: u64, packet: &mut [u8]) -> bool {
        // ponytail: too large packets are dropped without a message to the sender. TCP adapts to the
        // tunnel by itself, because peers announce their own small packet size.
        if self.wan != Some(ip::destination(packet)) || packet.len() > MTU {
            return false;
        }
        let Some(inside) = self.nat.inbound(now, packet) else {
            return false;
        };
        let to = |p: &Peer| p.allowed.iter().any(|a| a.bits == 32 && a.contains(inside));
        if let Some(i) = self.peers.iter().position(to) {
            self.status.received += packet.len() as u64;
            self.send_packet(now, i, packet);
        }
        true
    }

    /// Call it about once a second.
    pub fn tick(&mut self, now: u64) {
        self.nat.tick(now);
        for i in 0..self.peers.len() {
            let mut out = Vec::new();
            let peer = &mut self.peers[i];
            peer.tunnel.tick(&self.keys, now, now + self.clock, &mut out);
            let id = peer.relay_id;
            self.relay_send(&id, out);
        }
        if self.management.sync_call != 0
            && self.management.signal_call == 0
            && now >= self.management.signal_retry
        {
            self.open_signal();
        }
        self.signal_peers(now);
    }

    /// Whether the relay connection is dead without having been closed.
    pub fn relay_silent(&self, now: u64) -> bool {
        self.relay.socket.is_some() && now - self.relay.last_heard > RELAY_SILENCE_MS
    }
}

fn parse_key(text: &str) -> Option<Key> {
    base64::decode(text)?.try_into().ok()
}

/// Opens nonce, tag, encrypted data.
fn open(secret: &SalsaBox, sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, rest) = sealed.split_first_chunk::<24>()?;
    let (tag, data) = rest.split_first_chunk::<16>()?;
    let mut data = data.to_vec();
    secret
        .decrypt_in_place_detached(nonce.into(), &[], &mut data, Tag::from_slice(tag))
        .ok()?;
    Some(data)
}

/// Protocol and ports of a rule. The outer `None` means that the rule is not understood.
#[allow(clippy::type_complexity)]
fn service(protocol: u64, custom: u64, info: Option<&[u8]>) -> Option<(Option<u8>, Option<(u16, u16)>)> {
    let protocol = match protocol {
        1 => None,
        2 => Some(TCP),
        3 => Some(UDP),
        4 => Some(ICMP),
        5 => Some(u8::try_from(custom).ok()?),
        _ => return None,
    };
    let port = |message: &[u8], field| u16::try_from(find(message, field).map_or(0, |v| v.number())).ok();
    let ports = match info.and_then(|info| Fields(info).last().map(|(field, _)| (field, info))) {
        Some((1, info)) => Some((port(info, 1)?, port(info, 1)?)).filter(|p| p.0 != 0),
        Some((2, info)) => {
            let range = find(info, 2)?.bytes();
            Some((port(range, 1)?, port(range, 2)?))
        }
        _ => None,
    };
    Some((protocol, ports))
}

const ANYWHERE: Prefix = Prefix { ip: [0; 4], bits: 0 };

/// A rule for traffic to this node.
fn peer_rule(rule: &[u8]) -> Option<Rule> {
    let number = |n| find(rule, n).map_or(0, |v| v.number());
    if number(2) != 0 {
        return None; // outgoing
    }
    let mut sources: Vec<Prefix> = Fields(rule)
        .filter(|f| f.0 == 9)
        .filter_map(|(_, v)| Prefix::from_bytes(v.bytes()))
        .collect();
    if sources.is_empty() {
        let ip = Prefix::parse(find(rule, 1)?.str())?;
        sources.push(if ip.ip == [0; 4] { ANYWHERE } else { ip });
    }
    let (protocol, mut ports) = service(number(4), number(8), find(rule, 6).map(|v| v.bytes()))?;
    if let Some(port) = find(rule, 5)
        .map(|v| v.str())
        .filter(|p| !p.is_empty() && ports.is_none())
    {
        ports = port.parse().ok().filter(|&p| p != 0).map(|p| (p, p));
    }
    Some(Rule {
        sources,
        destination: ANYWHERE,
        accept: number(3) == 0,
        protocol,
        ports,
    })
}

/// A rule for traffic through this node.
fn route_rule(rule: &[u8]) -> Option<Rule> {
    let number = |n| find(rule, n).map_or(0, |v| v.number());
    let sources = Fields(rule)
        .filter(|f| f.0 == 1)
        .filter_map(|(_, v)| Prefix::parse(v.str()))
        .collect();
    let destination = Prefix::parse(find(rule, 3)?.str())?;
    let (protocol, ports) = service(number(4), number(8), find(rule, 5).map(|v| v.bytes()))?;
    Some(Rule {
        sources,
        destination,
        accept: number(2) == 0,
        protocol,
        ports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ip::tests::{build, checksums_ok},
        wg::tests::rng,
    };

    const OWN: Ip = [100, 64, 0, 1];
    const LAPTOP: Ip = [100, 64, 0, 2];

    /// A node with one peer, whose side of the tunnel is returned.
    fn node() -> (Node, Keys, Tunnel) {
        let config = Config {
            host: "h".into(),
            setup_key: None,
            name: "n".into(),
            private_key: [1; 32],
        };
        let mut node = Node::new(config, rng);
        let laptop = Keys::new([2; 32]);
        let mut peer = Vec::new();
        put_bytes(&mut peer, 1, base64::encode(laptop.public.as_bytes()).as_bytes());
        put_bytes(&mut peer, 2, b"100.64.0.2/32");
        let mut own = Vec::new();
        put_bytes(&mut own, 1, b"100.64.0.1/10");
        let mut route = Vec::new();
        put_bytes(&mut route, 2, b"0.0.0.0/0");
        put_bytes(&mut route, 4, node.name.as_bytes());
        let mut ping = Vec::new();
        put_bytes(&mut ping, 1, b"100.64.0.2");
        put_number(&mut ping, 4, 4);
        let mut exit = Vec::new();
        put_bytes(&mut exit, 1, b"100.64.0.2/32");
        put_bytes(&mut exit, 3, b"0.0.0.0/0");
        put_number(&mut exit, 4, 1);
        let mut map = Vec::new();
        for (field, value) in [(2, own), (3, peer), (5, route), (8, ping), (10, exit)] {
            put_bytes(&mut map, field, &value);
        }
        let mut sync = Vec::new();
        put_bytes(&mut sync, 5, &map);
        node.apply_sync(0, &sync);
        node.relay.instance = Some("rels://h".into());
        node.wan = Some([192, 168, 8, 7]);
        let tunnel = Tunnel::new(&laptop, node.keys.public.to_bytes(), rng);
        (node, laptop, tunnel)
    }

    /// The WireGuard messages that the node sent through the relay.
    fn sent(node: &mut Node) -> Vec<Vec<u8>> {
        let (wire, mut at, mut messages) = (core::mem::take(&mut node.relay_out), 0, Vec::new());
        while at < wire.len() {
            let short = usize::from(wire[at + 1] & 127);
            let (len, start) = if short == 126 {
                (ip::port(&wire, at + 2).into(), at + 4)
            } else {
                (short, at + 2)
            };
            let (mask, data) = (&wire[start..start + 4], &wire[start + 4..start + 4 + len]);
            let data: Vec<u8> = data.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m).collect();
            messages.push(data[38..].to_vec());
            at = start + 4 + len;
        }
        messages
    }

    /// Sends a packet from the laptop, returns what comes back to it.
    fn exchange(node: &mut Node, keys: &Keys, laptop: &mut Tunnel, packet: &[u8]) -> Vec<Vec<u8>> {
        let (mut out, mut back) = (Vec::new(), Vec::new());
        laptop.send(keys, 0, 1000, packet, &mut out);
        while !out.is_empty() {
            for message in core::mem::take(&mut out) {
                let id = node.peers[0].relay_id;
                node.relay_data(0, &[&id[..], &message].concat());
                for answer in sent(node) {
                    back.extend(laptop.receive(keys, 0, &answer, &mut out));
                }
            }
        }
        back
    }

    #[test]
    fn exit_node_forwards_and_answers() {
        let (mut node, keys, mut laptop) = node();
        assert_eq!(node.status.routes, [ANYWHERE]);
        let request = build(TCP, LAPTOP, [1, 1, 1, 1], (5555, 443), b"hi");
        assert!(exchange(&mut node, &keys, &mut laptop, &request).is_empty());
        let forwarded = node.wan_out.pop_front().unwrap();
        assert!(checksums_ok(&forwarded));
        assert_eq!(ip::source(&forwarded), [192, 168, 8, 7]);

        let port = ip::port(&forwarded, 20);
        let mut answer = build(TCP, [1, 1, 1, 1], [192, 168, 8, 7], (443, port), b"hello");
        assert!(Node::is_for_nat(&answer) && node.wan_receive(0, &mut answer));
        let mut out = Vec::new();
        let packet = laptop.receive(&keys, 0, &sent(&mut node)[0], &mut out).unwrap();
        assert!(checksums_ok(&packet));
        assert_eq!((ip::destination(&packet), ip::port(&packet, 22)), (LAPTOP, 5555));
    }

    #[test]
    fn ping_yes_everything_else_no() {
        let (mut node, keys, mut laptop) = node();
        let pong = exchange(
            &mut node,
            &keys,
            &mut laptop,
            &build(ICMP, LAPTOP, OWN, (1, 1), b"x"),
        );
        assert!(pong.len() == 1 && checksums_ok(&pong[0]) && pong[0][20] == 0);
        for refused in [
            build(TCP, LAPTOP, OWN, (1, 80), &[]), // no service here
            build(TCP, [100, 64, 0, 3], [1, 1, 1, 1], (1, 80), &[]), // stolen address
            build(TCP, LAPTOP, [100, 64, 0, 3], (1, 80), &[]), // other peers are not our business
            build(UDP, LAPTOP, [224, 0, 0, 251], (1, 5353), &[]),
        ] {
            assert!(exchange(&mut node, &keys, &mut laptop, &refused).is_empty());
            assert!(node.wan_out.is_empty());
        }
        node.route_rules.clear();
        exchange(
            &mut node,
            &keys,
            &mut laptop,
            &build(TCP, LAPTOP, [1, 1, 1, 1], (1, 80), &[]),
        );
        assert!(node.wan_out.is_empty());
    }
}
