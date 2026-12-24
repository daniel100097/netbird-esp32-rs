//! Sits between the Wi-Fi and the network stack: packets for NetBird peers leave the way here,
//! packets from them join it.

use alloc::vec::Vec;
use core::{
    cell::{Cell, RefCell},
    task::{Context, Waker},
};

use embassy_net_driver::{Capabilities, Driver, HardwareAddress, LinkState, RxToken, TxToken};
use esp_radio::wifi::Interface;
use netbird_core::node::Node;
use netbird_net::{Shared, now};

const HEADER: usize = 14;
const IPV4: [u8; 2] = [0x08, 0x00];
const ARP: [u8; 2] = [0x08, 0x06];

#[derive(Default)]
pub struct Link {
    /// IP and hardware address of the gateway to the internet.
    pub gateway: Cell<Option<[u8; 4]>>,
    gateway_mac: Cell<Option<[u8; 6]>>,
    waker: RefCell<Option<Waker>>,
}

impl Link {
    /// The Wi-Fi was lost, the next one can have another gateway.
    pub fn reset(&self) {
        self.gateway.set(None);
        self.gateway_mac.set(None);
    }

    /// Makes the network stack run, and with it the sending of packets from peers.
    pub fn wake(&self) {
        if let Some(waker) = &*self.waker.borrow() {
            waker.wake_by_ref();
        }
    }

    /// Learns the hardware address of the gateway from its ARP messages.
    fn learn(&self, frame: &[u8]) {
        if let (Some(gateway), Some(arp)) = (self.gateway.get(), frame.get(HEADER..HEADER + 28))
            && frame[12..14] == ARP
            && arp[14..18] == gateway
        {
            self.gateway_mac.set(arp[8..14].try_into().ok());
        }
    }
}

pub struct Router {
    pub wifi: Interface,
    pub shared: &'static Shared,
    pub link: &'static Link,
}

impl Router {
    /// Sends packets of peers to the internet.
    fn send_waiting(&mut self, cx: &mut Context) {
        let Some(gateway) = self.link.gateway_mac.get() else {
            return;
        };
        let mac = self.wifi.mac_address();
        while !self.shared.node.borrow().wan_out.is_empty() {
            let Some(token) = Driver::transmit(&mut self.wifi, cx) else {
                return;
            };
            let Some(packet) = self.shared.node.borrow_mut().wan_out.pop_front() else {
                return;
            };
            token.consume(HEADER + packet.len(), |frame| {
                frame[..6].copy_from_slice(&gateway);
                frame[6..12].copy_from_slice(&mac);
                frame[12..14].copy_from_slice(&IPV4);
                frame[14..].copy_from_slice(&packet);
            });
        }
    }

    /// Whether the frame was an answer for a peer.
    fn take(&mut self, frame: &mut [u8]) -> bool {
        if frame.len() < HEADER + 20 || frame[12..14] != IPV4 {
            return false;
        }
        let packet = &mut frame[HEADER..];
        let len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        match packet.get_mut(..len) {
            Some(packet) if Node::is_for_nat(packet) => {
                self.shared.with(|node| node.wan_receive(now(), packet))
            }
            _ => false,
        }
    }
}

pub struct Frame(Vec<u8>);

impl RxToken for Frame {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}

impl Driver for Router {
    type RxToken<'a> = Frame;
    type TxToken<'a> = <Interface as Driver>::TxToken<'a>;

    fn receive(&mut self, cx: &mut Context) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.link.waker.replace(Some(cx.waker().clone()));
        self.send_waiting(cx);
        loop {
            let (token, _) = Driver::receive(&mut self.wifi, cx)?;
            let mut frame = token.consume(|frame| frame.to_vec());
            if self.take(&mut frame) {
                self.send_waiting(cx);
                continue;
            }
            self.link.learn(&frame);
            // The token from above would borrow the Wi-Fi during the loop. There is room for one
            // more frame, nothing was sent since.
            let token = Driver::transmit(&mut self.wifi, cx)?;
            return Some((Frame(frame), token));
        }
    }

    fn transmit(&mut self, cx: &mut Context) -> Option<Self::TxToken<'_>> {
        Driver::transmit(&mut self.wifi, cx)
    }

    fn link_state(&mut self, cx: &mut Context) -> LinkState {
        Driver::link_state(&mut self.wifi, cx)
    }

    fn capabilities(&self) -> Capabilities {
        Driver::capabilities(&self.wifi)
    }

    fn hardware_address(&self) -> HardwareAddress {
        Driver::hardware_address(&self.wifi)
    }
}
