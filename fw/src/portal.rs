//! The setup network: an own Wi-Fi with a page to choose another one, see `netbird_core::portal`.

use alloc::{format, string::String, vec::Vec};
use core::cell::{Cell, RefCell};

use embassy_futures::join::{join3, join5};
use embassy_net::{
    IpListenEndpoint, Ipv4Address, Ipv4Cidr, Stack, StackResources, StaticConfigV4,
    tcp::TcpSocket,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Timer, with_timeout};
use esp_hal::{peripherals::WIFI, rtc_cntl::Rwdt, system::software_reset};
use esp_println::println;
use esp_radio::wifi::{
    AuthenticationMethod, AuthenticationMethodConfig, Config as WifiConfig, Interface, WifiController,
    ap::AccessPointConfig, scan::ScanConfig, sta::StationConfig,
};
use netbird_core::portal::{self, Leases, Network, Page, Reply};
use netbird_net::now;
use static_cell::StaticCell;

use crate::{Console, random, settings::Settings};

/// Without a visitor for this long the device tries its Wi-Fi again.
const IDLE_MS: u64 = 5 * 60 * 1000;

#[derive(Clone, Copy, PartialEq)]
pub enum Reason {
    Asked = 1,
    Unreachable,
    Refused,
    NotSetUp,
}

impl Reason {
    fn text(self) -> &'static str {
        match self {
            Self::Asked => "Choose the Wi-Fi for this device.",
            Self::Unreachable => "The Wi-Fi in the settings cannot be reached.",
            Self::Refused => "The Wi-Fi in the settings refused the password.",
            Self::NotSetUp => "This device has not been set up yet.",
        }
    }
}

const MAGIC: u32 = 0x504F_5254;
/// Survives a restart, but not a power cut: `MAGIC` and the reason, or anything.
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut REQUEST: [u32; 2] = [0; 2];

/// Restarts into the portal. That way it has all the memory for itself.
pub fn open(reason: Reason) -> ! {
    println!("opening the setup network: {}", reason.text());
    // SAFETY: there is one core, and no interrupt uses it.
    unsafe { (&raw mut REQUEST).write_volatile([MAGIC, reason as u32]) };
    software_reset()
}

/// Whether the last run asked for the portal.
pub fn requested() -> Option<Reason> {
    // SAFETY: as above.
    let request = unsafe { (&raw const REQUEST).read_volatile() };
    unsafe { (&raw mut REQUEST).write_volatile([0; 2]) };
    match request {
        [MAGIC, 1] => Some(Reason::Asked),
        [MAGIC, 2] => Some(Reason::Unreachable),
        [MAGIC, 3] => Some(Reason::Refused),
        _ => None,
    }
}

/// Name of the setup network.
pub fn ssid(settings: &Settings) -> String {
    let mut name: String = settings
        .get("name")
        .unwrap_or("exit-node")
        .chars()
        .filter(char::is_ascii)
        .collect();
    name.truncate(26);
    name + "-setup"
}

/// Password of the setup network. It is made once and then stays. Call it while the radio is on, that
/// makes the random numbers good. Returns whether it is new.
pub fn ensure_password(settings: &mut Settings) -> bool {
    if settings.get("portal_password").is_some() {
        return false;
    }
    // Without characters that look alike.
    const LETTERS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut bytes = [0; 10];
    random(&mut bytes);
    let password: String = bytes
        .iter()
        .map(|b| char::from(LETTERS[usize::from(b % 32)]))
        .collect();
    settings.set("portal_password", &password);
    true
}

pub async fn run(wifi: WIFI<'static>, mut console: Console, mut watchdog: Rwdt, reason: Reason) -> ! {
    let mut wifi = WifiController::new(wifi, Default::default()).unwrap();
    wifi.set_config(&WifiConfig::Station(StationConfig::default()))
        .unwrap();
    let networks = scan(&mut wifi).await;
    watchdog.feed();
    if ensure_password(&mut console.settings) {
        console.store();
    }
    let password = console
        .settings
        .get("portal_password")
        .unwrap_or("")
        .try_into()
        .unwrap();
    let ssid = ssid(&console.settings);
    let access_point = AccessPointConfig::default()
        .with_ssid(ssid.as_str().try_into().unwrap())
        .with_authentication(AuthenticationMethodConfig::Wpa2Personal(password));
    wifi.set_config(&WifiConfig::AccessPoint(access_point)).unwrap();
    println!(
        "setup network \"{ssid}\" is open, {} networks around",
        networks.len()
    );
    console.show_portal();

    let own = Ipv4Address::from(portal::ADDRESS);
    static RESOURCES: StaticCell<StackResources<8>> = StaticCell::new();
    let mut seed = [0; 8];
    random(&mut seed);
    let (stack, mut runner) = embassy_net::new(
        Interface::access_point(),
        embassy_net::Config::ipv4_static(StaticConfigV4 {
            address: Ipv4Cidr::new(own, 24),
            gateway: None,
            dns_servers: Default::default(),
        }),
        RESOURCES.init(StackResources::new()),
        u64::from_le_bytes(seed),
    );
    let page = Page {
        device: console.settings.get("name").unwrap_or("exit-node").into(),
        reason: reason.text(),
        networks,
        current: console.settings.get("wifi_ssid").unwrap_or("").into(),
        first_time: console.settings.get("host").is_none(),
    };
    let first_time = page.first_time;
    let (console, visited) = (RefCell::new(console), Cell::new(now()));

    let house_keeping = async {
        loop {
            Timer::after_millis(50).await;
            watchdog.feed();
            console.borrow_mut().poll(None);
            if !first_time && now() - visited.get() > IDLE_MS {
                println!("nobody came, trying the Wi-Fi again");
                software_reset();
            }
        }
    };
    let http = || serve_http(stack, &page, &console, &visited);
    // Phones open several connections at once.
    let pages = join3(http(), http(), http());
    join5(
        runner.run(),
        house_keeping,
        pages,
        serve_dhcp(stack, &visited),
        serve_dns(stack),
    )
    .await;
    unreachable!()
}

async fn scan(wifi: &mut WifiController<'static>) -> Vec<Network> {
    let found = with_timeout(
        Duration::from_secs(10),
        wifi.scan_async(&ScanConfig::default().with_max(40)),
    )
    .await;
    let mut networks: Vec<Network> = Vec::new();
    let mut found = found.ok().and_then(Result::ok).unwrap_or_default();
    found.sort_by_key(|n| core::cmp::Reverse(n.signal_strength));
    for n in found {
        let ssid = n.ssid.as_str();
        if !ssid.is_empty() && networks.len() < 15 && networks.iter().all(|known| known.ssid != ssid) {
            let open = n.auth_method == Some(AuthenticationMethod::None);
            networks.push(Network {
                ssid: ssid.into(),
                signal: n.signal_strength,
                open,
            });
        }
    }
    networks
}

async fn serve_http(stack: Stack<'static>, page: &Page, console: &RefCell<Console>, visited: &Cell<u64>) {
    let (mut rx, mut tx) = (alloc::vec![0; 1024], alloc::vec![0; 2048]);
    loop {
        let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
        socket.set_timeout(Some(Duration::from_secs(10)));
        if socket
            .accept(IpListenEndpoint { addr: None, port: 80 })
            .await
            .is_err()
        {
            continue;
        }
        visited.set(now());
        let (mut request, mut buffer) = (Vec::new(), [0; 512]);
        let (answer, settings) = loop {
            match portal::http(&request, page) {
                Reply::Wait => match socket.read(&mut buffer).await {
                    Ok(len @ 1..) => request.extend_from_slice(&buffer[..len]),
                    _ => break (Vec::new(), None),
                },
                Reply::Send(answer) => break (answer, None),
                Reply::Save(answer, settings) => break (answer, Some(settings)),
            }
        };
        let mut rest = &answer[..];
        while !rest.is_empty() {
            match socket.write(rest).await {
                Ok(len @ 1..) => rest = &rest[len..],
                _ => break,
            }
        }
        socket.close();
        let _ = with_timeout(Duration::from_secs(2), socket.flush()).await;
        if let Some(settings) = settings {
            let mut console = console.borrow_mut();
            for (key, value) in settings {
                console.settings.set(key, &value);
            }
            let saved = console.store();
            println!("new settings from the setup page, saved: {saved}");
            software_reset();
        }
    }
}

async fn serve_dhcp(stack: Stack<'static>, visited: &Cell<u64>) {
    let mut leases = Leases::default();
    serve_udp(stack, 67, |request| {
        visited.set(now());
        // The client has no address yet, so the answer goes to everybody.
        portal::dhcp(request, &mut leases).map(|answer| (answer, true))
    })
    .await;
}

async fn serve_dns(stack: Stack<'static>) {
    serve_udp(stack, 53, |query| {
        portal::dns(query).map(|answer| (answer, false))
    })
    .await;
}

/// Answers every packet with the result of `answer`, on request as a DHCP broadcast.
async fn serve_udp(
    stack: Stack<'static>,
    port: u16,
    mut answer: impl FnMut(&[u8]) -> Option<(Vec<u8>, bool)>,
) {
    let (mut rx_meta, mut tx_meta) = ([PacketMetadata::EMPTY; 4], [PacketMetadata::EMPTY; 4]);
    let (mut rx, mut tx) = (alloc::vec![0; 1536], alloc::vec![0; 1536]);
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    socket.bind(port).unwrap();
    let mut buffer = alloc::vec![0; 768];
    loop {
        let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
            continue;
        };
        if let Some((answer, broadcast)) = answer(&buffer[..len]) {
            let to = if broadcast {
                (Ipv4Address::BROADCAST, 68).into()
            } else {
                from.endpoint
            };
            let _ = socket.send_to(&answer, to).await;
        }
    }
}

/// How to join the setup network, for the console.
pub fn describe(settings: &Settings) -> String {
    let password = settings.get("portal_password").unwrap_or("not made yet");
    format!(
        "setup network: \"{}\", password: {password}, page: http://192.168.4.1/",
        ssid(settings)
    )
}
