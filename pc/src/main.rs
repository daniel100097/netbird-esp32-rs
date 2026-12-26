//! Runs the exit node on Linux, to test the protocol without the chip. Needs root for the network
//! interface that takes the place of the Wi-Fi.
//!
//!     exit-node-pc HOST STATE-DIR WAN-ADDRESS [CA.der]
//!
//! STATE-DIR holds `setup-key` and gets `private-key`. With `update-key` in it, the public half of a
//! signing key, the node takes updates and stores them there.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use embedded_io_adapters::tokio_1::FromTokio;
use netbird_core::{
    node::{Config, Node},
    update::{Storage, Updater},
};
use netbird_net::{
    Kind, Shared,
    certificate::{LETS_ENCRYPT, Rng, Roots, set_time},
    now,
};
use tokio::net::TcpStream;

fn random(out: &mut [u8]) {
    getrandom::fill(out).unwrap();
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// Stores an update as a file.
struct Files(PathBuf);

impl Storage for Files {
    fn begin(&mut self, _len: usize) -> bool {
        fs::write(self.0.join("update.part"), []).is_ok()
    }

    fn write(&mut self, _offset: usize, data: &[u8]) -> bool {
        use std::io::Write;
        let file = fs::File::options().append(true).open(self.0.join("update.part"));
        file.and_then(|mut f| f.write_all(data)).is_ok()
    }

    fn activate(&mut self) -> bool {
        fs::rename(self.0.join("update.part"), self.0.join("update")).is_ok()
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [host, state, wan, rest @ ..] = args.as_slice() else {
        eprintln!("usage: exit-node-pc HOST STATE-DIR WAN-ADDRESS [CA.der]");
        std::process::exit(2);
    };
    let wan: std::net::Ipv4Addr = wan.parse().expect("WAN-ADDRESS");
    let roots: &'static Roots = match rest.first() {
        Some(file) => vec![&*fs::read(file).expect("CA.der").leak()].leak(),
        None => LETS_ENCRYPT,
    };
    let state = Path::new(state);
    let key_file = state.join("private-key");
    let private_key = fs::read(&key_file)
        .ok()
        .and_then(|k| k.try_into().ok())
        .unwrap_or_else(|| {
            let mut key = [0; 32];
            random(&mut key);
            fs::write(&key_file, key).expect("private-key");
            key
        });
    let setup_key = fs::read_to_string(state.join("setup-key"))
        .ok()
        .map(|k| k.trim().to_string());
    let config = Config {
        host: host.clone(),
        setup_key,
        name: "exit-node-pc".into(),
        private_key,
    };
    let shared = Shared::new(Node::new(config, random));
    let update_key = fs::read(state.join("update-key"))
        .ok()
        .and_then(|k| k.try_into().ok());
    let updater = update_key.and_then(|key| Updater::new(&key, 100, Box::new(Files(state.into()))));
    shared.with(|node| {
        node.updater = updater;
        node.set_clock(now(), unix_ms());
        node.wan = Some(wan.octets());
    });
    set_time((unix_ms() / 1000) as u32);

    let connect = async |kind| {
        loop {
            if kind == Kind::Management || shared.node.borrow().relay_wanted() {
                let reason = match TcpStream::connect((host.as_str(), 443)).await {
                    Ok(socket) => {
                        let (r, w) = socket.into_split();
                        shared
                            .connection(kind, FromTokio::new(r), FromTokio::new(w), roots, Rng(random))
                            .await
                    }
                    Err(e) => e.to_string(),
                };
                println!("connection lost: {reason}");
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let tun = tokio_tun::Tun::builder()
        .name("wan%d")
        .up()
        .build()
        .expect("TUN interface")
        .remove(0);
    let packets = async {
        let mut buf = [0; 2000];
        loop {
            while let Some(packet) = { shared.node.borrow_mut().wan_out.pop_front() } {
                let _ = tun.send(&packet).await;
            }
            tokio::select! {
                _ = shared.wan.wait() => {}
                Ok(packet) = tun.recv(&mut buf) => {
                    let mut packet = packet.to_vec();
                    shared.with(|node| node.wan_receive(now(), &mut packet));
                }
            }
        }
    };
    let tick = async {
        let mut last = None;
        loop {
            shared.with(|node| node.tick(now()));
            let status = shared.node.borrow().status(now());
            if last.as_ref() != Some(&status) {
                println!("{status:?}");
                last = Some(status);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    tokio::join!(connect(Kind::Management), connect(Kind::Relay), packets, tick);
}
