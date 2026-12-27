//! A NetBird exit node on an ESP32-C6 or ESP32-C3.
//!
//! Lines on the serial port:
//! - `!set KEY VALUE`   changes a setting: wifi_ssid, wifi_password, host, name, setup_key
//! - `!save`            stores the settings and restarts
//! - `!forget`          deletes the identity, the device then registers as a new peer
//! - `!status`          shows what is going on
//! - `!portal`          opens the setup network, like holding the BOOT button for 3 seconds
//! - `!password`        shows name and password of the setup network
//! - `!crash [hang]`    tests that the device comes back by itself
#![no_std]
#![no_main]

extern crate alloc;

mod board;
mod ota;
mod portal;
mod power;
mod router;
mod settings;

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};
use core::cell::RefCell;

use embassy_executor::Spawner;
use embassy_futures::{
    join::{join, join5},
    select::{Either, select},
};
use embassy_net::{
    IpAddress, IpEndpoint, Runner, Stack, StackResources,
    dns::DnsQueryType,
    tcp::TcpSocket,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Timer, with_timeout};
use esp_backtrace as _;
use esp_hal::{
    Blocking,
    clock::CpuClock,
    flash::Flash,
    gpio::{Input, InputConfig, Pull},
    rng::Rng as HardwareRng,
    rtc_cntl::{Rtc, RwdtStage},
    system::software_reset,
    timer::timg::TimerGroup,
};
use esp_println::println;
use esp_radio::wifi::{
    AuthenticationMethodConfig, Config as WifiConfig, ConnectionError, DisconnectReason, Interface,
    WifiController, sta::StationConfig,
};
use netbird_core::{
    base64,
    node::{Config, Node},
    update::{self, Updater},
};
use netbird_net::{
    Kind, Shared,
    certificate::{Rng, Roots, set_time},
    now,
};
use ota::{SharedFlash, Slot};
use portal::Reason;
use router::{Link, Router};
use settings::Settings;
use static_cell::StaticCell;

esp_bootloader_esp_idf::esp_app_desc!();

/// Address of the private test network, instead of the server from the settings.
#[cfg(feature = "testnet")]
const TESTNET: Option<&str> = Some(env!("TESTNET_ADDRESS"));
#[cfg(not(feature = "testnet"))]
const TESTNET: Option<&str> = None;
#[cfg(feature = "testnet")]
const ROOTS: &Roots = &[include_bytes!(env!("TESTNET_CA"))];
#[cfg(not(feature = "testnet"))]
const ROOTS: &Roots = netbird_net::certificate::LETS_ENCRYPT;

const NEEDED: [&str; 2] = ["wifi_ssid", "host"];
/// The public half of the key that signs updates, see tools/exit-node.sh.
const UPDATE_KEY: &[u8; 32] = include_bytes!("../../update-key.pub");
/// An update has this long to connect to NetBird, or the old firmware comes back.
const TRIAL_MS: u64 = 5 * 60 * 1000;
/// Without Wi-Fi for this long the setup network opens.
const OUTAGE_MS: u64 = 3 * 60 * 1000;

/// Real randomness while the radio is on.
fn random(out: &mut [u8]) {
    HardwareRng::new().read(out);
}

/// Runs after the message of a panic. Nobody is there to press a button, so start again.
#[unsafe(no_mangle)]
fn custom_halt() -> ! {
    software_reset()
}

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    esp_println::logger::init_logger_from_env();
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: esp_bootloader_esp_idf::RECLAIMED_MEMORY_SIZE);
    esp_alloc::heap_allocator!(size: board::HEAP);
    let timer = TimerGroup::new(p.TIMG0).timer0;
    #[cfg(feature = "esp32c6")]
    let (serial, button) = {
        let sleep = esp_rtos::sleep::configure(p.LPWR);
        esp_rtos::start_with_idle_hook(timer, sleep.light_sleep_hook);
        let serial = board::Serial::new(p.USB_DEVICE, p.GPIO13, p.GPIO12, Default::default());
        (serial.unwrap(), p.GPIO9)
    };
    // ponytail: only the radio saves power here, sleep of the whole chip is not tested on the C3.
    #[cfg(feature = "esp32c3")]
    let (serial, button) = {
        esp_rtos::start(timer);
        let serial = board::Serial::new(p.UART0, Default::default()).unwrap();
        (serial.with_rx(p.GPIO20).with_tx(p.GPIO21), p.GPIO9)
    };

    println!(
        "exit-node-fw {}, build {}, started by {:?}",
        env!("CARGO_PKG_VERSION"),
        env!("BUILD"),
        esp_hal::system::reset_reason()
    );
    static FLASH: StaticCell<RefCell<Flash<'static, Blocking>>> = StaticCell::new();
    let flash: SharedFlash = FLASH.init(Flash::new(p.FLASH, Default::default()).unwrap().into());
    let mut trial = ota::begin(flash);
    let mut settings = Settings::load(&mut flash.borrow_mut());

    // Restarts the chip if the main loop hangs.
    let mut watchdog = Rtc::new(p.RTC_TIMER).rwdt;
    watchdog.set_timeout(RwdtStage::Stage0, esp_hal::time::Duration::from_secs(30));
    watchdog.enable();
    #[cfg(feature = "esp32c6")]
    power::watch_sleep_too();

    let incomplete = NEEDED.iter().any(|key| settings.get(key).is_none());
    if let Some(reason) = portal::requested().or(incomplete.then_some(Reason::NotSetUp)) {
        portal::run(p.WIFI, Console::new(serial, flash, settings), watchdog, reason).await;
    }

    // The radio also feeds the random numbers, so it comes before the key.
    let mut wifi = WifiController::new(p.WIFI, Default::default()).unwrap();
    let authentication = match settings.get("wifi_password") {
        Some(password) => {
            AuthenticationMethodConfig::Wpa2Personal(password.try_into().expect("wifi_password"))
        }
        None => AuthenticationMethodConfig::Open,
    };
    let station = StationConfig::default()
        .with_ssid(settings.get("wifi_ssid").unwrap().try_into().expect("wifi_ssid"))
        .with_authentication(authentication);
    wifi.set_config(&WifiConfig::Station(station)).unwrap();
    let interface = Interface::station();
    let private_key = settings
        .get("private_key")
        .and_then(base64::decode)
        .and_then(|k| k.try_into().ok());
    let private_key: [u8; 32] = private_key.unwrap_or_else(|| {
        let mut key = [0; 32];
        random(&mut key);
        settings.set("private_key", &base64::encode(&key));
        println!("new identity, saved: {}", settings.save(&mut flash.borrow_mut()));
        key
    });
    if portal::ensure_password(&mut settings) {
        settings.save(&mut flash.borrow_mut());
    }

    let text = |key: &str| settings.get(key).map(ToString::to_string);
    #[cfg_attr(not(feature = "testnet"), allow(unused_mut))]
    let mut config = Config {
        host: text("host").unwrap(),
        setup_key: text("setup_key"),
        name: settings.name().into(),
        private_key,
    };
    #[cfg(feature = "testnet")]
    {
        // Another identity, the real one stays private.
        (config.host, config.setup_key) = ("nb.test".into(), Some(env!("TESTNET_KEY").into()));
        config.private_key = [0x42; 32];
    }
    static SHARED: StaticCell<Shared> = StaticCell::new();
    static LINK: StaticCell<Link> = StaticCell::new();
    let shared: &'static Shared = SHARED.init(Shared::new(Node::new(config, random)));
    let link: &'static Link = LINK.init(Link::default());
    println!("public key {}", shared.node.borrow().public_key());
    let mut updater = Updater::new(
        UPDATE_KEY,
        env!("BUILD").parse().unwrap_or(0),
        Box::new(Slot::new(flash)),
    );
    // During the trial the other slot holds the firmware to go back to, so it must not be overwritten.
    if !trial {
        shared.node.borrow_mut().updater = updater.take();
    }
    let button = Input::new(button, InputConfig::default().with_pull(Pull::Up));

    // Some networks have a second DHCP server that refuses what the first one has granted.
    let mut dhcp = embassy_net::DhcpConfig::default();
    dhcp.ignore_naks = true;
    static RESOURCES: StaticCell<StackResources<9>> = StaticCell::new();
    let mut seed = [0; 8];
    random(&mut seed);
    let (stack, runner) = embassy_net::new(
        Router {
            wifi: interface,
            shared,
            link,
        },
        embassy_net::Config::dhcpv4(dhcp),
        RESOURCES.init(StackResources::new()),
        u64::from_le_bytes(seed),
    );
    spawner.spawn(network(runner).unwrap());
    spawner.spawn(stay_connected(wifi, shared).unwrap());
    spawner.spawn(serve_updates(stack, shared).unwrap());
    spawner.spawn(portal::serve_page(stack, shared, flash).unwrap());
    spawner.spawn(serve_console(Console::new(serial, flash, settings), button, shared).unwrap());

    // Without the time no certificate is valid.
    let start = async {
        stack.wait_config_up().await;
        learn_lan(stack, shared, link);
        while !set_clock(stack, shared).await {
            Timer::after_secs(2).await;
        }
    };
    let feed = async {
        loop {
            watchdog.feed();
            restart_if_due(shared, trial).await;
            Timer::after_secs(1).await;
        }
    };
    select(start, feed).await;

    let wan = async {
        loop {
            shared.wan.wait().await;
            if !shared.node.borrow().wan_out.is_empty() {
                link.wake();
            }
        }
    };
    let mut meter = power::Meter::new(TimerGroup::new(p.TIMG1).timer0);
    let tick = async {
        loop {
            shared.with(|node| node.tick(now()));
            watchdog.feed();
            meter.tick();
            let status = shared.node.borrow().status(now());
            // It must also still be connected after it has slept for a while.
            if trial && status.synced && status.relay && power::is_proven() {
                ota::confirm(flash);
                trial = false;
                shared.node.borrow_mut().updater = updater.take();
            }
            let time = shared.node.borrow().unix_ms(now()) / 1000;
            let text = alloc::format!("{}{}, time {time}", describe(shared), meter.describe());
            if let Some(updater) = &mut shared.node.borrow_mut().updater {
                updater.status = text;
            }
            restart_if_due(shared, trial).await;
            Timer::after_secs(1).await;
        }
    };
    let lan = async {
        let mut last = stack.config_v4();
        loop {
            Timer::after_secs(1).await;
            let config = stack.config_v4();
            if config != last {
                link.reset();
                shared.with(|node| node.wan = None);
                learn_lan(stack, shared, link);
                last = config;
            }
        }
    };
    let clock = async {
        loop {
            // While the chip sleeps, its clock is 2 to 3 % too fast.
            Timer::after_secs(600).await;
            set_clock(stack, shared).await;
        }
    };
    let connections = join(
        connect(stack, shared, Kind::Management),
        connect(stack, shared, Kind::Relay),
    );
    join5(connections, wan, tick, lan, clock).await;
    unreachable!()
}

/// Starts a new firmware that has arrived, or the old one when the trial of this one took too long.
async fn restart_if_due(shared: &Shared, trial: bool) {
    let updated = shared
        .node
        .borrow()
        .updater
        .as_ref()
        .is_some_and(Updater::is_done);
    if updated || trial && now() > TRIAL_MS {
        println!(
            "restarting for {}",
            if updated { "the update" } else { "the old firmware" }
        );
        Timer::after_secs(2).await; // let the last answer out
        software_reset();
    }
}

fn learn_lan(stack: Stack<'static>, shared: &Shared, link: &Link) {
    if let Some(config) = stack.config_v4() {
        let ip = config.address.address().octets();
        println!("Wi-Fi address {}", config.address);
        link.gateway.set(config.gateway.map(|gateway| gateway.octets()));
        shared.with(|node| node.wan = Some(ip));
    }
}

#[embassy_executor::task]
async fn network(mut runner: Runner<'static, Router>) {
    runner.run().await;
}

/// Takes signed updates from the Wi-Fi, also when NetBird cannot be reached. Those from peers go through
/// the node.
#[embassy_executor::task]
async fn serve_updates(stack: Stack<'static>, shared: &'static Shared) {
    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 2], [PacketMetadata::EMPTY; 2]);
    let (mut rx, mut tx) = (alloc::vec![0; 2600], alloc::vec![0; 256]);
    let mut message = alloc::vec![0; 1300];
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    socket.bind(update::PORT).unwrap();
    loop {
        let Ok((len, from)) = socket.recv_from(&mut message).await else {
            continue; // too long
        };
        let IpAddress::Ipv4(address) = from.endpoint.addr;
        let client = (address.octets(), from.endpoint.port);
        let answer = shared
            .node
            .borrow_mut()
            .updater
            .as_mut()
            .and_then(|u| u.receive(now(), client, &message[..len]));
        if let Some(answer) = answer {
            socket.send_to(&answer, from).await.ok();
        }
    }
}

#[embassy_executor::task]
async fn stay_connected(mut wifi: WifiController<'static>, shared: &'static Shared) {
    let (mut worked, mut refused, mut lost) = (false, 0, now());
    loop {
        match with_timeout(Duration::from_secs(30), wifi.connect_async()).await {
            Ok(Ok(info)) => {
                println!("Wi-Fi connected on channel {}", info.channel);
                worked = true;
                let mut saver = power::Saver::new(&mut wifi);
                let reason = loop {
                    let second = Timer::after_secs(1);
                    match select(wifi.wait_for_disconnect_async(), second).await {
                        Either::First(reason) => break reason,
                        Either::Second(()) => saver.tick(&mut wifi, shared),
                    }
                };
                println!("Wi-Fi lost: {:?}", reason.map(|r| r.reason));
                lost = now();
            }
            Ok(Err(ConnectionError::Failed(info))) => {
                println!("Wi-Fi failed: {:?}", info.reason);
                refused += u32::from(matches!(
                    info.reason,
                    DisconnectReason::AuthenticationFailed
                        | DisconnectReason::AuthenticationExpired
                        | DisconnectReason::FourWayHandshakeTimeout
                        | DisconnectReason::HandshakeTimeout
                        | DisconnectReason::MicFailure
                ));
            }
            Ok(Err(e)) => println!("Wi-Fi: {e:?}"),
            Err(_) => println!("Wi-Fi: no answer"),
        }
        // A password that worked before is not wrong, then it is just a bad moment.
        if !worked && refused >= 5 {
            portal::open(Reason::Refused);
        }
        if now() - lost > OUTAGE_MS {
            portal::open(Reason::Unreachable);
        }
        Timer::after_secs(3).await;
    }
}

/// Keeps one of the connections to the server open.
async fn connect(stack: Stack<'static>, shared: &Shared, kind: Kind) {
    // The relay carries all the traffic. Its window decides about the speed.
    let (rx, tx) = if kind == Kind::Relay {
        board::RELAY_BUFFERS
    } else {
        (4096, 4096)
    };
    let (mut rx, mut tx) = (alloc::vec![0; rx], alloc::vec![0; tx]);
    let mut pause = 1;
    loop {
        Timer::after_secs(pause).await;
        stack.wait_config_up().await;
        if kind == Kind::Relay && !shared.node.borrow().relay_wanted() {
            continue;
        }
        let started = now();
        let host = shared.node.borrow().host().to_string();
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        socket.set_timeout(Some(Duration::from_secs(60)));
        socket.set_keep_alive(Some(Duration::from_secs(20)));
        socket.set_nagle_enabled(false);
        let reason = match find_server(stack, &host).await {
            Some(server) => match socket.connect(server).await {
                Ok(()) => {
                    let (reader, writer) = socket.split();
                    shared.connection(kind, reader, writer, ROOTS, Rng(random)).await
                }
                Err(e) => alloc::format!("{e:?}"),
            },
            None => "cannot find the address of the server".into(),
        };
        socket.abort();
        println!(
            "{} lost: {reason}",
            if kind == Kind::Relay {
                "relay"
            } else {
                "management"
            }
        );
        // Do not hurry when it fails again and again.
        pause = if now() - started > 60_000 {
            1
        } else {
            (pause * 2).min(60)
        };
    }
}

async fn find_server(stack: Stack<'static>, host: &str) -> Option<IpEndpoint> {
    if let Some(address) = TESTNET {
        let address: core::net::SocketAddrV4 = address.parse().ok()?;
        return Some((*address.ip(), address.port()).into());
    }
    let query = stack.dns_query(host, DnsQueryType::A);
    let addresses = with_timeout(Duration::from_secs(10), query).await.ok()?.ok()?;
    Some((*addresses.first()?, 443).into())
}

/// Asks a time server (SNTP).
async fn set_clock(stack: Stack<'static>, shared: &Shared) -> bool {
    const TIME_SERVER: &str = "pool.ntp.org";
    /// Seconds from 1900 to 1970.
    const EPOCH: u64 = 2_208_988_800;
    let Ok(Ok(addresses)) = with_timeout(
        Duration::from_secs(10),
        stack.dns_query(TIME_SERVER, DnsQueryType::A),
    )
    .await
    else {
        return false;
    };
    let Some(&address) = addresses.first() else {
        return false;
    };
    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 2], [PacketMetadata::EMPTY; 2]);
    let (mut rx, mut tx) = ([0; 128], [0; 128]);
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    let mut request = [0; 48];
    request[0] = 0x23; // version 4, client
    random(&mut request[40..48]);
    let mut answer = [0; 64];
    if socket.bind(0).is_err() || socket.send_to(&request, (address, 123)).await.is_err() {
        return false;
    }
    let received = with_timeout(Duration::from_secs(5), socket.recv_from(&mut answer)).await;
    // The answer must quote our random number.
    if !matches!(received, Ok(Ok((48.., _)))) || answer[24..32] != request[40..48] || answer[1] == 0 {
        return false;
    }
    let part = |at: usize| u64::from(u32::from_be_bytes(answer[at..at + 4].try_into().unwrap()));
    let Some(seconds) = part(40).checked_sub(EPOCH) else {
        return false;
    };
    let unix_ms = seconds * 1000 + ((part(44) * 1000) >> 32);
    set_time(seconds as u32);
    shared.with(|node| node.set_clock(now(), unix_ms));
    true
}

#[embassy_executor::task]
async fn serve_console(console: Console, button: Input<'static>, shared: &'static Shared) {
    let (mut last, mut released) = (None, now());
    let mut console = Some(console);
    loop {
        if let Some(console) = &mut console {
            console.poll(Some(shared));
            let mut status = shared.node.borrow().status(now());
            // Traffic alone is no news.
            (status.sent, status.received, status.refused, status.connections) = (0, 0, 0, 0);
            if last.as_ref() != Some(&status) {
                show_status(shared);
                last = Some(status);
            }
        }
        // The console keeps the chip awake, because USB does not work while it sleeps. A computer shows
        // up within seconds, and connecting one later means new power and with it a new start.
        if now() > 10_000 && !power::has_console() {
            console = None;
        }
        if button.is_high() {
            released = now();
        } else if now() - released > 3000 {
            portal::open(Reason::Asked);
        }
        Timer::after_millis(if console.is_some() { 50 } else { 1000 }).await;
    }
}

fn show_status(shared: &Shared) {
    println!("status: {}", describe(shared));
}

fn address(ip: Option<[u8; 4]>) -> String {
    ip.map_or("-".into(), |ip| core::net::Ipv4Addr::from(ip).to_string())
}

fn describe(shared: &Shared) -> String {
    let s = shared.node.borrow().status(now());
    let (address, wifi) = (
        address(s.address.map(|a| a.ip)),
        address(shared.node.borrow().wan),
    );
    let exit = s.routes.iter().any(|r| r.bits == 0);
    alloc::format!(
        "server {}, relay {}, address {address}, Wi-Fi address {wifi}, peers {}/{}, exit node {}, connections {}, \
         out {} KB, in {} KB, refused {}, free memory {} KB, up {} s",
        if s.synced { "ok" } else { "-" },
        if s.relay { "ok" } else { "-" },
        s.peers_up,
        s.peers,
        if exit { "yes" } else { "no" },
        s.connections,
        s.sent / 1024,
        s.received / 1024,
        s.refused,
        esp_alloc::HEAP.free() / 1024,
        now() / 1000,
    )
}

struct Console {
    serial: board::Serial,
    flash: SharedFlash,
    settings: Settings,
    line: String,
}

impl Console {
    fn new(serial: board::Serial, flash: SharedFlash, settings: Settings) -> Self {
        Self {
            serial,
            flash,
            settings,
            line: String::new(),
        }
    }

    fn show_portal(&self) {
        println!("{}", portal::describe(&self.settings));
    }

    /// Saves the settings.
    fn store(&self) -> bool {
        self.settings.save(&mut self.flash.borrow_mut())
    }

    /// Changes and saves settings.
    fn change(&mut self, settings: Vec<(&str, String)>) -> bool {
        for (key, value) in settings {
            self.settings.set(key, &value);
        }
        self.store()
    }

    fn poll(&mut self, shared: Option<&Shared>) {
        let mut byte = [0];
        while matches!(self.serial.read_buffered(&mut byte), Ok(1)) {
            match byte[0] {
                b'\r' | b'\n' => {
                    let line = core::mem::take(&mut self.line);
                    self.command(&line, shared);
                }
                b if self.line.len() < 200 => self.line.push(b.into()),
                _ => {}
            }
        }
    }

    fn command(&mut self, line: &str, shared: Option<&Shared>) {
        // Values can contain spaces. They are never shown again.
        let mut words = line.splitn(3, ' ');
        match (words.next(), words.next(), words.next()) {
            (Some("!set"), Some(key), value) => {
                self.settings.set(key, value.unwrap_or(""));
                println!("set {key}");
            }
            (Some("!save"), ..) => self.save(),
            (Some("!portal"), ..) => portal::open(Reason::Asked),
            (Some("!password"), ..) => self.show_portal(),
            (Some("!forget"), ..) => {
                self.settings.set("private_key", "");
                self.save();
            }
            (Some("!crash"), Some("hang"), _) => loop {
                core::hint::spin_loop();
            },
            (Some("!crash"), ..) => panic!("as you wish"),
            (Some("!status"), ..) => match shared {
                Some(shared) => show_status(shared),
                None => println!("status: setup network is open"),
            },
            _ => {}
        }
    }

    fn save(&mut self) {
        println!("saved: {}", self.store());
        software_reset();
    }
}
