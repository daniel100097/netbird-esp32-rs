//! Runs the two connections of a `netbird_core` node over any kind of TCP socket.
#![no_std]

extern crate alloc;

pub mod certificate;

use alloc::{boxed::Box, format, string::String, vec};
use core::cell::RefCell;

use certificate::{Provider, Rng, Roots};
use embassy_futures::select::{Either, select};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Duration, Instant, with_timeout};
use embedded_io_async::{ErrorType, Read, Write};
use embedded_tls::{Aes128GcmSha256, FlushPolicy, TlsConfig, TlsConnection, TlsContext};
use netbird_core::node::Node;

/// The largest record that a server may send, with its header and tag.
const READ_BUFFER: usize = 16_640;
const WRITE_BUFFER: usize = 4_096;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    /// Management and signal.
    Management,
    Relay,
}

/// The node together with the wake-up calls for whoever sends its output.
pub struct Shared {
    pub node: RefCell<Node>,
    management: Signal<NoopRawMutex, ()>,
    relay: Signal<NoopRawMutex, ()>,
    pub wan: Signal<NoopRawMutex, ()>,
}

pub fn now() -> u64 {
    Instant::now().as_millis()
}

impl Shared {
    pub fn new(node: Node) -> Self {
        Self {
            node: node.into(),
            management: Signal::new(),
            relay: Signal::new(),
            wan: Signal::new(),
        }
    }

    /// Does something with the node and sends what comes out of it.
    pub fn with<T>(&self, f: impl FnOnce(&mut Node) -> T) -> T {
        let result = f(&mut self.node.borrow_mut());
        for signal in [&self.management, &self.relay, &self.wan] {
            signal.signal(());
        }
        result
    }

    /// Runs one connection until it breaks. Returns why.
    pub async fn connection<R: Read, W: Write>(
        &self,
        kind: Kind,
        reader: R,
        writer: W,
        roots: &Roots,
        rng: Rng,
    ) -> String {
        let reason = match self.run(kind, reader, writer, roots, rng).await {
            Ok(()) => "closed".into(),
            Err(e) => e,
        };
        self.with(|node| match kind {
            Kind::Management => node.mgmt_lost(),
            Kind::Relay => node.relay_lost(),
        });
        reason
    }

    async fn run<R: Read, W: Write>(
        &self,
        kind: Kind,
        reader: R,
        writer: W,
        roots: &Roots,
        rng: Rng,
    ) -> Result<(), String> {
        let started = now();
        let halves = (RefCell::new(reader), RefCell::new(writer));
        let (mut read_buffer, mut write_buffer) = (vec![0; READ_BUFFER], vec![0; WRITE_BUFFER]);
        let mut tls: TlsConnection<_, Aes128GcmSha256> =
            TlsConnection::new(Halves(&halves), &mut read_buffer, &mut write_buffer);
        // Flushing the socket would wait until the server has acknowledged everything.
        tls.set_flush_policy(FlushPolicy::Relaxed);
        let host = String::from(self.node.borrow().host());
        let protocols: &[&[u8]] = if kind == Kind::Management {
            &[b"h2"]
        } else {
            &[b"http/1.1"]
        };
        let config = TlsConfig::new()
            .with_server_name(&host)
            .with_alpn(protocols)
            .enable_rsa_signatures();
        {
            // On the heap, and gone after the handshake: it holds the whole certificate chain.
            let mut provider = Box::new(Provider::new(roots, rng));
            let open = Box::pin(tls.open(TlsContext::new(&config, &mut *provider)));
            let opened = with_timeout(Duration::from_secs(30), open).await;
            opened
                .map_err(|_| "TLS: timeout")?
                .map_err(|e| format!("TLS: {e:?}"))?;
        }
        log::info!("TLS handshake took {} ms", now() - started);
        self.with(|node| match kind {
            Kind::Management => node.mgmt_connected(),
            Kind::Relay => node.relay_connected(now()),
        });

        let (mut tls_reader, mut tls_writer) = tls.split();
        let receive = async {
            loop {
                let mut data = tls_reader.read_buffered().await.map_err(|e| format!("{e:?}"))?;
                let data = data.pop_all();
                self.with(|node| match kind {
                    Kind::Management => node.mgmt_receive(now(), data),
                    Kind::Relay => node.relay_receive(now(), data),
                })
                .map_err(|e| e.0)?;
            }
        };
        let send = async {
            let signal = if kind == Kind::Management {
                &self.management
            } else {
                &self.relay
            };
            // Small enough for the record of a packet, large enough for several small ones.
            let mut buffer = vec![0; WRITE_BUFFER - 256];
            loop {
                let mut node = self.node.borrow_mut();
                let out: &[u8] = match kind {
                    Kind::Management => &node.mgmt_out(),
                    Kind::Relay => {
                        let len = node.relay_out(&mut buffer);
                        &buffer[..len]
                    }
                };
                drop(node);
                if out.is_empty() {
                    signal.wait().await;
                    if kind == Kind::Relay && self.node.borrow().relay_silent(now()) {
                        return Err("the relay is silent".into());
                    }
                    continue;
                }
                tls_writer.write_all(out).await.map_err(|e| format!("{e:?}"))?;
                tls_writer.flush().await.map_err(|e| format!("{e:?}"))?;
            }
        };
        match select(receive, send).await {
            Either::First(result) | Either::Second(result) => result,
        }
    }
}

/// Lets the TLS library read and write at the same time.
struct Halves<'a, R, W>(&'a (RefCell<R>, RefCell<W>));

impl<R, W> Clone for Halves<'_, R, W> {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl<R: Read, W> ErrorType for Halves<'_, R, W> {
    type Error = embedded_io_async::ErrorKind;
}

// There is one reader and one writer, so nobody finds the halves borrowed.
#[allow(clippy::await_holding_refcell_ref)]
impl<R: Read, W> Read for Halves<'_, R, W> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        self.0
            .0
            .borrow_mut()
            .read(buf)
            .await
            .map_err(|e| embedded_io_async::Error::kind(&e))
    }
}

#[allow(clippy::await_holding_refcell_ref)]
impl<R: Read, W: Write> Write for Halves<'_, R, W> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.0
            .1
            .borrow_mut()
            .write(buf)
            .await
            .map_err(|e| embedded_io_async::Error::kind(&e))
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.0
            .1
            .borrow_mut()
            .flush()
            .await
            .map_err(|e| embedded_io_async::Error::kind(&e))
    }
}
