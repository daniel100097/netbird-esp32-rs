//! The page with the settings, in the Wi-Fi that the device itself opens for the setup (with answers for DHCP
//! and DNS) and later in the network that it is in.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use crate::ip::Ip;

/// Our address in the setup network. Clients get the following ones.
pub const ADDRESS: Ip = [192, 168, 4, 1];
const LEASE_SECONDS: u32 = 600;
/// Largest HTTP request that is accepted.
pub const REQUEST_MAX: usize = 4096;

/// Hardware addresses of the clients, in the order of their IP addresses.
#[derive(Default)]
pub struct Leases(Vec<[u8; 6]>);

impl Leases {
    fn address(&mut self, mac: [u8; 6]) -> Ip {
        const MAX: usize = 16;
        let i = self.0.iter().position(|m| *m == mac).unwrap_or_else(|| {
            if self.0.len() == MAX {
                self.0.remove(0);
            }
            self.0.push(mac);
            self.0.len() - 1
        });
        [ADDRESS[0], ADDRESS[1], ADDRESS[2], ADDRESS[3] + 1 + i as u8]
    }
}

/// Answers a DHCP request. The answer goes to the broadcast address, port 68.
pub fn dhcp(request: &[u8], leases: &mut Leases) -> Option<Vec<u8>> {
    const FIXED: usize = 236;
    const COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
    const DISCOVER: u8 = 1;
    const OFFER: u8 = 2;
    const REQUEST: u8 = 3;
    const ACK: u8 = 5;
    const NAK: u8 = 6;
    let mut options = request.get(FIXED..)?.strip_prefix(&COOKIE)?;
    if request[..3] != [1, 1, 6] {
        return None;
    }
    let (mut kind, mut wanted, mut server) = (0, request.get(12..16)?, None);
    while let [code, len, rest @ ..] = options {
        if *code == 0 {
            options = &options[1..];
            continue;
        }
        if *code == 255 {
            break;
        }
        let (value, rest) = rest.split_at_checked(usize::from(*len))?;
        match (code, value) {
            (53, [k]) => kind = *k,
            (50, value) if value.len() == 4 => wanted = value,
            (54, value) => server = Some(value),
            _ => {}
        }
        options = rest;
    }
    let address = leases.address(request[28..34].try_into().unwrap());
    let answer = match kind {
        DISCOVER => OFFER,
        REQUEST if server.is_some_and(|s| s != ADDRESS) => return None,
        REQUEST if wanted == address => ACK,
        REQUEST => NAK,
        _ => return None,
    };
    let mut out = request[..FIXED].to_vec();
    out[0] = 2; // reply
    out[12..28].fill(0);
    out[44..].fill(0); // server name and boot file
    if answer != NAK {
        out[16..20].copy_from_slice(&address);
        out[20..24].copy_from_slice(&ADDRESS);
    }
    out.extend(COOKIE);
    out.extend([53, 1, answer]);
    let mut option = |code: u8, value: &[u8]| {
        out.extend([code, value.len() as u8]);
        out.extend_from_slice(value);
    };
    option(54, &ADDRESS);
    if answer != NAK {
        option(51, &LEASE_SECONDS.to_be_bytes());
        option(1, &[255, 255, 255, 0]);
        option(3, &ADDRESS);
        option(6, &ADDRESS);
    }
    out.push(255);
    Some(out)
}

/// Answers every DNS question with our own address, so that phones open the setup page.
pub fn dns(query: &[u8]) -> Option<Vec<u8>> {
    const HEADER: usize = 12;
    // A standard query with one question.
    if query.len() < HEADER || query[2] & 0xF8 != 0 || query[4..6] != [0, 1] {
        return None;
    }
    let mut end = HEADER;
    loop {
        let len = usize::from(*query.get(end)?);
        end += 1 + len;
        match len {
            0 => break,
            1..64 => {}
            _ => return None,
        }
    }
    let question = query.get(HEADER..end + 4)?;
    let is_a = question.ends_with(&[0, 1, 0, 1]);
    let mut out = query[..2].to_vec();
    out.extend([0x84 | query[2] & 1, 0, 0, 1, 0, is_a.into(), 0, 0, 0, 0]);
    out.extend_from_slice(question);
    if is_a {
        out.extend([0xC0, HEADER as u8, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4]);
        out.extend(ADDRESS);
    }
    Some(out)
}

pub struct Network {
    pub ssid: String,
    /// Signal in dBm.
    pub signal: i8,
    pub open: bool,
}

/// What the setup page shows.
pub struct Page {
    pub device: String,
    /// Why the portal is open.
    pub reason: &'static str,
    /// Strongest first, without duplicates.
    pub networks: Vec<Network>,
    /// The network in the settings, empty when the device has never been set up.
    pub current: String,
    /// The NetBird server in the settings.
    pub host: String,
    /// Outside of the setup network, which has a password itself.
    pub guard: Option<Guard>,
}

pub struct Guard {
    /// Everybody can see this: names and values.
    pub status: Vec<(&'static str, String)>,
    /// Needed to change something.
    pub password: String,
}

#[derive(Debug, PartialEq)]
pub enum Reply {
    /// More of the request has to arrive.
    Wait,
    Send(Vec<u8>),
    /// Send the answer, then store these settings.
    Save(Vec<u8>, Vec<(&'static str, String)>),
}

/// Answers an HTTP request, as far as it has arrived.
pub fn http(request: &[u8], page: &Page) -> Reply {
    let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if request.len() < REQUEST_MAX {
            Reply::Wait
        } else {
            Reply::Send(answer("413 Too Large", "", ""))
        };
    };
    let head = String::from_utf8_lossy(&request[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut words = lines.next().unwrap_or("").split(' ');
    let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let header = |name: &str| {
        let line = head.split("\r\n").skip(1).filter_map(|l| l.split_once(':'));
        line.into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value.trim())
    };
    let own = core::net::Ipv4Addr::from(ADDRESS).to_string();
    // Phones ask a known page of their maker. Sending them here makes them show the setup page.
    if page.guard.is_none() && header("host") != own {
        return Reply::Send(answer("302 Found", &format!("Location: http://{own}/\r\n"), ""));
    }
    match (method, path) {
        ("GET", "/") => Reply::Send(answer("200 OK", "", &form(page, ""))),
        ("POST", "/") => {
            let len = header("content-length").parse().unwrap_or(usize::MAX);
            if len > REQUEST_MAX - end.min(REQUEST_MAX) {
                return Reply::Send(answer("413 Too Large", "", ""));
            }
            let Some(body) = request.get(end + 4..end + 4 + len) else {
                return Reply::Wait;
            };
            match settings(body, page) {
                Ok(settings) => Reply::Save(answer("200 OK", "", &done(page, &settings[0].1)), settings),
                Err(problem) => Reply::Send(answer("200 OK", "", &form(page, problem))),
            }
        }
        _ => Reply::Send(answer("404 Not Found", "", "")),
    }
}

/// Checks the submitted form. The first setting is the name of the network.
fn settings(body: &[u8], page: &Page) -> Result<Vec<(&'static str, String)>, &'static str> {
    let field = |name: &str| {
        let pairs = body.split(|&b| b == b'&').filter_map(|pair| {
            let at = pair.iter().position(|&b| b == b'=')?;
            Some((&pair[..at], &pair[at + 1..]))
        });
        let value = pairs
            .into_iter()
            .find(|(n, _)| *n == name.as_bytes())
            .map_or(&[][..], |(_, value)| value);
        decode(value)
    };
    if let Some(guard) = &page.guard
        && field("device_password")? != guard.password
    {
        return Err("This is not the password of the device.");
    }
    let chosen = field("ssid")?;
    let ssid = if chosen.is_empty() {
        field("other")?
    } else {
        chosen
    };
    let password = field("password")?;
    if !(1..=32).contains(&ssid.len()) {
        return Err("Please choose a network.");
    }
    if !password.is_empty() && !(8..=63).contains(&password.len()) {
        return Err("A Wi-Fi password has 8 to 63 characters.");
    }
    let keep = password.is_empty() && ssid == page.current;
    if password.is_empty() && !keep && page.networks.iter().any(|n| n.ssid == ssid && !n.open) {
        return Err("This network needs a password.");
    }
    let host = field("host")?;
    let host = host.trim().trim_start_matches("https://").trim_end_matches('/');
    let key = field("setup_key")?.trim().to_string();
    let name = field("name")?.trim().to_string();
    let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-');
    if !host.contains('.') || !host.chars().all(valid) {
        return Err("Please enter the address of your NetBird server.");
    }
    if key.is_empty() && host != page.host {
        return Err("Please enter a setup key of this NetBird server.");
    }
    if !(1..=32).contains(&name.len()) || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("The name can have up to 32 letters, digits and hyphens.");
    }
    let mut settings = Vec::from([("wifi_ssid", ssid), ("host", host.to_string()), ("name", name)]);
    if !keep {
        settings.push(("wifi_password", password));
    }
    if !key.is_empty() {
        settings.push(("setup_key", key));
    }
    Ok(settings)
}

/// Decodes a form value. Control characters are refused, a line break would add a setting.
fn decode(value: &[u8]) -> Result<String, &'static str> {
    const BAD: &str = "Something you entered contains characters that are not allowed.";
    let (mut out, mut bytes) = (Vec::new(), value.iter());
    while let Some(&byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => {
                let mut digit = || char::from(*bytes.next()?).to_digit(16);
                let (high, low) = (digit().ok_or(BAD)?, digit().ok_or(BAD)?);
                (high << 4 | low) as u8
            }
            byte => byte,
        });
    }
    String::from_utf8(out)
        .ok()
        .filter(|s| !s.chars().any(char::is_control))
        .ok_or(BAD)
}

fn answer(status: &str, headers: &str, body: &str) -> Vec<u8> {
    let len = body.len();
    format!(
        "HTTP/1.1 {status}\r\n{headers}Content-Type: text/html; charset=utf-8\r\nContent-Length: {len}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}"
    )
    .into_bytes()
}

/// Network names come from strangers, so nothing in them may be understood as HTML.
fn escape(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

const STYLE: &str = "<style>:root{color-scheme:light dark;--line:#8884;--soft:#8882;--accent:#e8590c}\
*{box-sizing:border-box}body{font:17px/1.45 system-ui,sans-serif;max-width:26rem;margin:0 auto;padding:1.5rem 1rem 3rem}\
h1{font-size:1.45rem;margin:0}h1+p{margin:.2rem 0 1.4rem;opacity:.75}\
fieldset{border:0;padding:0;margin:0 0 1.2rem}legend,.l{font-weight:600;margin-bottom:.4rem;display:block}\
.n{display:flex;align-items:center;gap:.7rem;padding:.7rem .8rem;border:1px solid var(--line);border-bottom:0}\
.n:first-of-type{border-radius:.6rem .6rem 0 0}.n:last-of-type{border-radius:0 0 .6rem .6rem;border-bottom:1px solid var(--line)}\
.n b{flex:1;font-weight:500;overflow-wrap:anywhere}.n small{opacity:.6;white-space:nowrap}.n:has(:checked){background:var(--soft)}\
input[type=radio]{width:1.2rem;height:1.2rem;accent-color:var(--accent);margin:0}\
input:not([type=radio]){font:inherit;width:100%;padding:.7rem .8rem;border:1px solid var(--line);border-radius:.6rem;background:none;color:inherit}\
.n input:not([type=radio]){padding:.4rem .6rem}button{font:inherit;font-weight:600;width:100%;padding:.85rem;border:0;border-radius:.6rem;background:var(--accent);color:#fff}\
dl{display:grid;grid-template-columns:auto 1fr;gap:.35rem 1rem;margin:0 0 1.6rem;padding:.8rem;border-radius:.6rem;background:var(--soft)}\
dt{opacity:.7}dd{margin:0;overflow-wrap:anywhere}.h{font-size:.9rem;opacity:.7;margin:.35rem 0 0}\
.e{background:#e0313122;border:1px solid #e03131;border-radius:.6rem;padding:.7rem .8rem;margin-bottom:1.2rem}</style>";

fn page_head(page: &Page) -> String {
    let device = escape(&page.device);
    format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width\">\
         <title>{device}</title>{STYLE}<h1>{device}</h1>"
    )
}

fn form(page: &Page, problem: &str) -> String {
    let mut out = page_head(page);
    out += &format!("<p>{}</p>", page.reason);
    if !problem.is_empty() {
        out += &format!("<p class=e role=alert>{problem}</p>");
    }
    if let Some(guard) = &page.guard {
        out += "<dl>";
        for (name, value) in &guard.status {
            out += &format!("<dt>{name}</dt><dd>{}</dd>", escape(value));
        }
        out += "</dl>";
    }
    out += "<form method=post action=\"/\" autocomplete=off><fieldset><legend>Wi-Fi network</legend>";
    for network in &page.networks {
        let ssid = escape(&network.ssid);
        let signal = match network.signal {
            _ if page.guard.is_some() => "connected",
            -60.. => "strong",
            -75.. => "good",
            _ => "weak",
        };
        let checked = if network.ssid == page.current {
            " checked"
        } else {
            ""
        };
        let open = if network.open { "open, " } else { "" };
        out += &format!(
            "<label class=n><input type=radio name=ssid value=\"{ssid}\"{checked}><b>{ssid}</b><small>{open}{signal}</small></label>"
        );
    }
    out += "<label class=n><input type=radio name=ssid value=\"\"><b><input name=other maxlength=32 \
            placeholder=\"Other network\" aria-label=\"Name of another network\" autocapitalize=none \
            oninput=\"this.closest('label').querySelector('[type=radio]').checked=true\"></b></label></fieldset>";
    let old = !page.current.is_empty();
    let hint = |text: &str| {
        if old {
            format!("<p class=h>{text}</p>")
        } else {
            String::new()
        }
    };
    out += &format!(
        "<fieldset><label class=l for=p>Wi-Fi password</label><input id=p name=password type=password minlength=8 maxlength=63 \
         autocomplete=off>{}</fieldset>\
         <fieldset><label class=l for=h>NetBird server</label><input id=h name=host value=\"{}\" \
         placeholder=netbird.example.com autocapitalize=none inputmode=url required></fieldset>\
         <fieldset><label class=l for=k>NetBird setup key</label><input id=k name=setup_key \
         autocapitalize=none{}>{}</fieldset>\
         <fieldset><label class=l for=n>Name of the device</label><input id=n name=name value=\"{}\" maxlength=32 \
         pattern=\"[A-Za-z0-9\\-]+\" autocapitalize=none required></fieldset>",
        hint("Leave it empty to keep the current one."),
        escape(&page.host),
        if old { "" } else { " required" },
        hint("Only needed for another server."),
        escape(&page.device),
    );
    if page.guard.is_some() {
        out += "<fieldset><label class=l for=d>Device password</label><input id=d name=device_password \
                type=password autocomplete=off required><p class=h>The one of its setup network.</p></fieldset>";
    }
    out + "<button>Save and connect</button></form>"
}

fn done(page: &Page, ssid: &str) -> String {
    let next = if page.guard.is_some() && ssid == page.current {
        "<p>The device restarts. <a href=\"/\">Look again</a> in about 20 seconds.</p>".into()
    } else {
        format!(
            "<p>The device now connects to <b>{}</b>.</p>\
             <p>If that does not work, its setup network opens after a few minutes.</p>",
            escape(ssid)
        )
    };
    format!("{}<p>Saved</p>{next}", page_head(page))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(set_up: bool) -> Page {
        let network = |ssid: &str, open| Network {
            ssid: ssid.into(),
            signal: -50,
            open,
        };
        let known = |text: &str| if set_up { text.into() } else { String::new() };
        Page {
            device: "node".into(),
            reason: "Why",
            networks: std::vec![
                network("Home & \"Garden\"", false),
                network("<script>x</script>", true)
            ],
            current: known("Home & \"Garden\""),
            host: known("nb.example.com"),
            guard: None,
        }
    }

    fn post_to(page: &Page, body: &str) -> Reply {
        let head = format!(
            "POST / HTTP/1.1\r\nHOST: 192.168.4.1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        http((head + body).as_bytes(), page)
    }

    fn saved(page: &Page, body: &str) -> Vec<(&'static str, String)> {
        match post_to(page, body) {
            Reply::Save(_, settings) => settings,
            other => panic!("{}", text(other)),
        }
    }

    fn text(reply: Reply) -> String {
        let (Reply::Send(data) | Reply::Save(data, _)) = reply else {
            panic!("waiting")
        };
        String::from_utf8(data).unwrap()
    }

    #[test]
    fn saves_what_was_entered() {
        // The first setup.
        assert_eq!(
            saved(
                &page(false),
                "ssid=&other=Hidden&password=p%C3%A4ss+w%3Drd&host=https%3A%2F%2Fnb.example.com%2F&setup_key=+K+&name=c3"
            ),
            [
                ("wifi_ssid", "Hidden".into()),
                ("host", "nb.example.com".into()),
                ("name", "c3".into()),
                ("wifi_password", "päss w=rd".into()),
                ("setup_key", "K".into()),
            ]
        );
        // What stays empty stays as it is.
        assert_eq!(
            saved(
                &page(true),
                "ssid=Home+%26+%22Garden%22&other=&password=&host=nb.example.com&setup_key=&name=new"
            ),
            [
                ("wifi_ssid", "Home & \"Garden\"".into()),
                ("host", "nb.example.com".into()),
                ("name", "new".into()),
            ]
        );
        // An open network, so the old password has to go.
        let settings = saved(
            &page(true),
            "ssid=%3Cscript%3Ex%3C%2Fscript%3E&password=&host=nb.example.com&name=n",
        );
        assert_eq!(settings[3], ("wifi_password", String::new()));
    }

    #[test]
    fn refuses_nonsense() {
        const REST: &str = "&host=nb.example.com&setup_key=K&name=n";
        for body in [
            "",
            "ssid=&other=&password=12345678",
            "ssid=A&password=short",
            "ssid=A&password=12345678%0Ahost%3Devil.example", // would add a setting
            "ssid=A%0",
            "ssid=A%FF&password=12345678",
            // This one is locked, and its password is not known yet.
            "ssid=Home+%26+%22Garden%22&password=",
        ] {
            let reply = text(post_to(&page(false), &format!("{body}{REST}")));
            assert!(reply.contains("class=e role=alert"), "{body}");
        }
        for rest in [
            "&host=evil%2Fx.y&setup_key=K&name=n",
            "&host=&setup_key=K&name=n",
            "&host=other.example.com&setup_key=&name=n",
            "&host=nb.example.com&setup_key=K&name=",
            "&host=nb.example.com&setup_key=K&name=a.b",
            "&host=nb.example.com&setup_key=K&name=a%0Ahost%3Dx.y",
        ] {
            let reply = text(post_to(&page(true), &format!("ssid=A&password=12345678{rest}")));
            assert!(reply.contains("class=e role=alert"), "{rest}");
        }
    }

    #[test]
    fn needs_the_password_outside_of_the_setup_network() {
        let mut page = page(true);
        page.guard = Some(Guard {
            status: std::vec![("NetBird", "<b>".into())],
            password: "secret77".into(),
        });
        let html = text(http(b"GET / HTTP/1.1\r\nHost: 10.0.0.9\r\n\r\n", &page));
        assert!(html.starts_with("HTTP/1.1 200") && html.contains("<dt>NetBird</dt><dd>&lt;b&gt;</dd>"));
        assert!(!html.contains("secret77"));
        let body = "ssid=A&password=12345678&host=nb.example.com&name=n";
        for wrong in [
            "",
            "&device_password=",
            "&device_password=secret7",
            "&device_password=Secret77",
        ] {
            assert!(text(post_to(&page, &format!("{body}{wrong}"))).contains("role=alert"));
        }
        assert_eq!(saved(&page, &format!("{body}&device_password=secret77")).len(), 4);
    }

    #[test]
    fn page_is_safe_and_found_by_phones() {
        let html = text(http(b"GET / HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n", &page(true)));
        assert!(html.contains("Home &amp; &quot;Garden&quot;") && !html.contains("<script>"));
        let phone = text(http(
            b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n",
            &page(false),
        ));
        assert!(phone.starts_with("HTTP/1.1 302") && phone.contains("Location: http://192.168.4.1/\r\n"));
        assert_eq!(
            http(
                b"POST / HTTP/1.1\r\nHost: 192.168.4.1\r\nContent-Length: 9\r\n\r\nssid",
                &page(false)
            ),
            Reply::Wait
        );
        assert!(text(http(&[b'a'; REQUEST_MAX], &page(false))).contains("413"));
        assert!(
            text(http(
                b"POST / HTTP/1.1\r\nHost: 192.168.4.1\r\nContent-Length: 99999999\r\n\r\n",
                &page(false)
            ))
            .contains("413")
        );
    }

    #[test]
    fn dhcp_and_dns() {
        let request = |kind: u8, mac: u8, extra: &[u8]| {
            let mut r = std::vec![0; 236];
            r[..3].copy_from_slice(&[1, 1, 6]);
            r[4..8].copy_from_slice(b"xid!");
            r[28..34].fill(mac);
            r.extend([0x63, 0x82, 0x53, 0x63, 53, 1, kind]);
            r.extend(extra);
            r.push(255);
            r
        };
        let mut leases = Leases::default();
        let offer = dhcp(&request(1, 7, &[]), &mut leases).unwrap();
        assert_eq!(
            (&offer[4..8], &offer[16..20], offer[242]),
            (&b"xid!"[..], &[192, 168, 4, 2][..], 2)
        );
        let ask = [50, 4, 192, 168, 4, 2, 54, 4, 192, 168, 4, 1];
        assert_eq!(dhcp(&request(3, 7, &ask), &mut leases).unwrap()[242], 5);
        assert_eq!(dhcp(&request(3, 8, &ask), &mut leases).unwrap()[242], 6); // somebody else's
        assert!(dhcp(&request(3, 7, &[54, 4, 1, 1, 1, 1]), &mut leases).is_none());
        assert!(
            dhcp(&[1; 100], &mut leases).is_none() && dhcp(&request(1, 7, &[50, 200]), &mut leases).is_none()
        );

        let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x05apple\x03com\0\0\x01\0\x01";
        let reply = dns(query).unwrap();
        assert!(reply.starts_with(b"\x12\x34\x85\0\0\x01\0\x01") && reply.ends_with(&ADDRESS));
        let mut v6 = query.to_vec();
        v6[26] = 28;
        assert_eq!(dns(&v6).unwrap()[6..8], [0, 0]);
        assert!(dns(&query[..20]).is_none() && dns(&[0xFF; 40]).is_none());
    }
}
