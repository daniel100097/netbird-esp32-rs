//! Saves power while nobody uses the exit node.
//!
//! In power save the access point keeps packets back, and the Wi-Fi only wakes up for its beacons, about ten
//! times a second. The chip then sleeps in between, see `esp_rtos::sleep`. Every packet takes a little longer
//! that way, so this ends as soon as there is traffic.

use alloc::{format, string::String};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};

use esp_hal::{rtc_cntl::SocResetReason, system::reset_reason, timer::Timer};
use esp_println::println;
use esp_radio::wifi::{PowerSaveMode, WifiController};
use netbird_net::{Shared, now};

/// Without traffic for this long the saving begins.
const IDLE_MS: u64 = 30_000;
/// New firmware has to save power for this long and still be connected.
const PROOF_S: u32 = 30;
/// But with traffic all the time that never comes.
const PROOF_WITHOUT_S: u32 = 3 * 60;

/// Since when power is saved, in seconds since the start. 0 when it is not.
static SAVING_SINCE: AtomicU32 = AtomicU32::new(0);
/// Whether it was tried since the start.
static TRIED: AtomicBool = AtomicBool::new(false);

fn seconds() -> u32 {
    (now() / 1000) as u32
}

/// Whether this firmware has shown that it stays connected while it saves power.
pub fn is_proven() -> bool {
    if TRIED.load(Relaxed) {
        let since = SAVING_SINCE.load(Relaxed);
        since != 0 && seconds() - since >= PROOF_S
    } else {
        seconds() >= PROOF_WITHOUT_S
    }
}

/// Whether a computer is connected, not only a charger. It sends a USB frame every millisecond.
#[cfg(feature = "esp32c6")]
pub fn has_console() -> bool {
    esp_hal::peripherals::USB_DEVICE::regs()
        .int_raw()
        .read()
        .sof()
        .bit_is_set()
}

/// Here the console does not hinder anything.
#[cfg(feature = "esp32c3")]
pub fn has_console() -> bool {
    true
}

/// The watchdog normally pauses during sleep. Then nothing would help if the chip did not wake up.
#[cfg(feature = "esp32c6")]
pub fn watch_sleep_too() {
    const UNLOCK: u32 = 0x50D8_3AA1;
    let watchdog = esp_hal::peripherals::LP_WDT::regs();
    // SAFETY: these are the documented values that open and close the write protection.
    watchdog.wdtwprotect().write(|w| unsafe { w.bits(UNLOCK) });
    watchdog
        .wdtconfig0()
        .modify(|_, w| w.wdt_pause_in_slp().clear_bit());
    watchdog.wdtwprotect().write(|w| unsafe { w.bits(0) });
}

/// Switches the power saving. One for each Wi-Fi connection.
pub struct Saver {
    traffic: u64,
    changed: u64,
    saving: bool,
}

impl Saver {
    pub fn new(wifi: &mut WifiController) -> Self {
        // The last connection may have ended while saving.
        wifi.set_power_saving(PowerSaveMode::None).ok();
        SAVING_SINCE.store(0, Relaxed);
        Self {
            traffic: 0,
            changed: now(),
            saving: false,
        }
    }

    /// Call it once a second.
    pub fn tick(&mut self, wifi: &mut WifiController, shared: &Shared) {
        let (traffic, updating) = {
            let node = shared.node.borrow();
            let status = node.status(now());
            let updating = node.updater.as_ref().is_some_and(|u| u.is_busy(now()));
            (status.sent + status.received, updating)
        };
        if traffic != self.traffic || updating {
            (self.traffic, self.changed) = (traffic, now());
        }
        // After a hang it stays awake until the next start, sleeping could have been the reason.
        let hung = matches!(
            reset_reason(),
            Some(SocResetReason::CoreRtcWdt | SocResetReason::SysRtcWdt)
        );
        let save = !hung && now() - self.changed >= IDLE_MS;
        if save == self.saving {
            return;
        }
        let mode = if save {
            PowerSaveMode::Minimum
        } else {
            PowerSaveMode::None
        };
        if let Err(e) = wifi.set_power_saving(mode) {
            println!("power saving: {e:?}");
            return;
        }
        self.saving = save;
        if save {
            TRIED.store(true, Relaxed);
        }
        SAVING_SINCE.store(if save { seconds().max(1) } else { 0 }, Relaxed);
        println!("power saving: {}", if save { "on" } else { "off" });
    }
}

/// Measures how much of the time the chip sleeps, with a timer that stands still meanwhile.
pub struct Meter<T> {
    timer: T,
    /// Time and timer in microseconds at the last measurement.
    last: (u64, u64),
    asleep: u64,
}

impl<T: Timer> Meter<T> {
    pub fn new(timer: T) -> Self {
        timer.start();
        Self {
            timer,
            last: (0, 0),
            asleep: 0,
        }
    }

    /// Call it about once a second.
    pub fn tick(&mut self) {
        let time = now() * 1000;
        let awake = self.timer.now().duration_since_epoch().as_micros();
        let passed = time - self.last.0;
        if passed >= 10_000_000 {
            let awake_for = awake.saturating_sub(self.last.1).min(passed);
            self.asleep = 100 - 100 * awake_for / passed;
            self.last = (time, awake);
        }
    }

    pub fn describe(&self) -> String {
        let since = SAVING_SINCE.load(Relaxed);
        if since == 0 {
            return ", power saving off".into();
        }
        let since = seconds() - since;
        format!(", power saving for {since} s, asleep {} %", self.asleep)
    }
}
