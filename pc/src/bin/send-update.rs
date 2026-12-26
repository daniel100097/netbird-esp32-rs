//! Sends an update file (TFTP, RFC 1350) and waits until the device runs it.
//!
//!     send-update ADDRESS FILE
//!
//! `curl` can do that too, but it waits 5 seconds after each lost packet, and the Wi-Fi of the chip loses
//! about one in 50 of the large ones.

use std::{
    error::Error,
    fs,
    net::UdpSocket,
    thread::sleep,
    time::{Duration, Instant},
};

use netbird_core::update;

const BLOCK: usize = 1200;
const RESEND: Duration = Duration::from_millis(300);
const GIVE_UP: Duration = Duration::from_secs(15);
/// The device returns to the old firmware after 5 minutes without NetBird.
const TRIAL: Duration = Duration::from_secs(6 * 60);

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [address, file] = &args[..] else {
        return Err("usage: send-update ADDRESS FILE".into());
    };
    let file = fs::read(file)?;
    let build = u32::from_le_bytes(
        *file
            .get(4..)
            .and_then(|f| f.first_chunk())
            .ok_or("not an update file")?,
    );
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect((address.as_str(), update::PORT))?;
    let started = Instant::now();
    let lost = send(&socket, &file)?;
    let sent = started.elapsed().as_secs_f32();
    println!("sent in {sent:.0} s, {lost} packets again. Waiting until it runs and has reached NetBird");
    let started = Instant::now();
    while started.elapsed() < TRIAL {
        sleep(Duration::from_secs(1));
        // During the trial it does not answer. At first the old firmware still does.
        match running(&socket) {
            Some(answer) if answer == format!("build {build}") => {
                println!(
                    "{answer} is running, after {:.0} s",
                    started.elapsed().as_secs_f32()
                );
                return Ok(());
            }
            Some(answer) if started.elapsed() > GIVE_UP => {
                return Err(format!("the new firmware did not work, {answer} is back").into());
            }
            _ => {}
        }
    }
    Err("no answer, look at its log".into())
}

/// Returns how many packets had to be sent again.
fn send(socket: &UdpSocket, file: &[u8]) -> Result<usize, Box<dyn Error>> {
    let mut lost = 0;
    let hello = format!("\0\x02firmware\0octet\0blksize\0{BLOCK}\0");
    exchange(socket, hello.as_bytes(), [0, 6], &mut lost)?;
    // A block that is not full marks the end, it can be empty.
    for i in 0..=file.len() / BLOCK {
        let [high, low] = (i as u16).wrapping_add(1).to_be_bytes();
        let data = &file[i * BLOCK..file.len().min((i + 1) * BLOCK)];
        let message = [&[0, 3, high, low], data].concat();
        exchange(socket, &message, [0, 4, high, low], &mut lost)?;
    }
    Ok(lost)
}

/// Sends a message until the right answer comes.
fn exchange<const N: usize>(
    socket: &UdpSocket,
    message: &[u8],
    expected: [u8; N],
    lost: &mut usize,
) -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    while started.elapsed() < GIVE_UP {
        socket.send(message)?;
        let sent = Instant::now();
        while let Some(left) = RESEND.checked_sub(sent.elapsed()).filter(|t| !t.is_zero()) {
            socket.set_read_timeout(Some(left))?;
            let mut answer = [0; 600];
            match socket.recv(&mut answer).map(|len| &answer[..len]) {
                Ok([0, 5, _, _, text @ ..]) => {
                    let text = String::from_utf8_lossy(text);
                    return Err(format!("refused: {}", text.trim_end_matches('\0')).into());
                }
                Ok(answer) if answer.starts_with(&expected) => return Ok(()),
                _ => {} // late or nothing
            }
        }
        *lost += 1;
    }
    Err("no answer".into())
}

/// Asks which firmware is running.
fn running(socket: &UdpSocket) -> Option<String> {
    socket.send(b"\0\x01version\0octet\0").ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    let mut answer = [0; 600];
    let len = socket.recv(&mut answer).ok()?;
    let text = answer[..len].strip_prefix(&[0, 3, 0, 1])?;
    Some(String::from_utf8_lossy(text).trim().into())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Memory(Arc<Mutex<Vec<u8>>>);

    impl update::Storage for Memory {
        fn begin(&mut self, _: usize) -> bool {
            true
        }

        fn write(&mut self, _: usize, data: &[u8]) -> bool {
            self.0.lock().unwrap().extend(data);
            true
        }

        fn activate(&mut self) -> bool {
            true
        }
    }

    /// A device that loses every 7th packet and every 11th answer, the last one arrives.
    fn device(memory: Memory) -> UdpSocket {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(server.local_addr().unwrap()).unwrap();
        std::thread::spawn(move || {
            let mut updater =
                update::Updater::new(&update::public_key(&[7; 32]), 5, Box::new(memory)).unwrap();
            let mut buffer = [0; 1500];
            for i in 1..=u32::MAX {
                let (len, from) = server.recv_from(&mut buffer).unwrap();
                if i % 7 == 0 {
                    continue;
                }
                let answer = updater.receive(0, ([127, 0, 0, 1], from.port()), &buffer[..len]);
                if let Some(answer) = answer.filter(|_| i % 11 != 0 || updater.is_done()) {
                    server.send_to(&answer, from).unwrap();
                }
            }
        });
        client
    }

    #[test]
    fn arrives_in_spite_of_losses() {
        // The second one fills its last block.
        for len in [50_000, 20 * BLOCK - 108] {
            let image: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let memory = Memory::default();
            let lost = send(&device(memory.clone()), &update::sign(&[7; 32], 5, &image)).unwrap();
            assert!(lost > 0 && *memory.0.lock().unwrap() == image);
        }
    }

    #[test]
    fn says_why_it_was_refused() {
        let file = update::sign(&[7; 32], 4, &[1; 5000]);
        let problem = send(&device(Memory::default()), &file).unwrap_err();
        assert_eq!(problem.to_string(), "refused: older than the running firmware");
    }
}
