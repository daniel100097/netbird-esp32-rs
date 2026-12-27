//! Runs the setup portal on Linux, to try it with real clients: portal INTERFACE|none HTTP-PORT
//! [first-time|home]

use netbird_core::portal::{self, Guard, Network, Page, Reply};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let network = |ssid: &str, signal, open| Network {
        ssid: ssid.into(),
        signal,
        open,
    };
    let kind = args.get(2).map_or("", String::as_str);
    let known = |text: &str| if kind == "first-time" { "" } else { text }.to_string();
    let mut page = Page {
        device: "esp32c6-exit-node".into(),
        reason: "The Wi-Fi \"Home\" cannot be reached.",
        networks: vec![
            network("Home", -48, false),
            network("Holiday Flat 2nd floor", -66, false),
            network("Café <Guest>", -71, true),
            network("FRITZ!Box 7590", -83, false),
        ],
        current: known("Home"),
        host: known("netbird.example.com"),
        guard: None,
    };
    if kind == "home" {
        page.reason = "Settings of this NetBird exit node.";
        page.networks.truncate(1);
        page.guard = Some(Guard {
            status: vec![
                ("NetBird", "connected".into()),
                ("NetBird address", "100.64.0.7".into()),
                ("Exit node", "yes".into()),
                ("Devices", "17 of 26 connected".into()),
                ("Running for", "3 h 12 min".into()),
                ("Firmware", "1798374849".into()),
            ],
            password: "test1234".into(),
        });
    }
    let udp = async |port: u16| {
        let socket = UdpSocket::bind(("0.0.0.0", port)).await.expect("port 53 and 67");
        socket.set_broadcast(true).unwrap();
        socket.bind_device(Some(args[0].as_bytes())).unwrap();
        socket
    };
    let dhcp = async {
        let (socket, mut leases, mut buf) = (udp(67).await, portal::Leases::default(), [0; 1500]);
        loop {
            let (len, _) = socket.recv_from(&mut buf).await.unwrap();
            if let Some(answer) = portal::dhcp(&buf[..len], &mut leases) {
                println!("dhcp {:?}", &answer[16..20]);
                socket.send_to(&answer, "255.255.255.255:68").await.unwrap();
            }
        }
    };
    let dns = async {
        let (socket, mut buf) = (udp(53).await, [0; 1500]);
        loop {
            let (len, from) = socket.recv_from(&mut buf).await.unwrap();
            if let Some(answer) = portal::dns(&buf[..len]) {
                socket.send_to(&answer, from).await.unwrap();
            }
        }
    };
    let http = async {
        let listener = TcpListener::bind(("0.0.0.0", args[1].parse().unwrap()))
            .await
            .unwrap();
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (mut request, mut buf) = (Vec::new(), [0; 1024]);
            let answer = loop {
                match portal::http(&request, &page) {
                    Reply::Wait => match socket.read(&mut buf).await {
                        Ok(len @ 1..) => request.extend(&buf[..len]),
                        _ => break Vec::new(),
                    },
                    Reply::Send(answer) => break answer,
                    Reply::Save(answer, settings) => {
                        println!("save {settings:?}");
                        break answer;
                    }
                }
            };
            let _ = socket.write_all(&answer).await;
        }
    };
    if args[0] == "none" {
        http.await
    } else {
        tokio::join!(dhcp, dns, http);
    }
}
