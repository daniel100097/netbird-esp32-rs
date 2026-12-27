//! Two firmware slots: an update goes to the unused one and has to prove itself.
//!
//! The prebuilt bootloader starts a new firmware again and again, even if it crashes. So the firmware
//! itself goes back to the old one when the first start did not end with a working connection.

use alloc::vec::Vec;
use core::cell::RefCell;

use esp_bootloader_esp_idf::{
    ota::OtaImageState,
    ota_updater::OtaUpdater,
    partitions::{AppPartitionSubType, Error, PARTITION_TABLE_MAX_LEN, PartitionType, read_partition_table},
};
use esp_hal::{Blocking, flash::Flash, system::software_reset};
use esp_println::println;
use netbird_core::update::{SECTOR, Storage};

pub type SharedFlash = &'static RefCell<Flash<'static, Blocking>>;

fn with_updater<T>(
    flash: SharedFlash,
    f: impl FnOnce(&mut OtaUpdater) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut buffer = alloc::boxed::Box::new([0; PARTITION_TABLE_MAX_LEN]);
    f(&mut OtaUpdater::new(&mut flash.borrow_mut(), &mut buffer)?)
}

/// Offset and size of a slot.
fn slot(flash: SharedFlash, slot: AppPartitionSubType) -> Result<(u32, u32), Error> {
    let mut buffer = alloc::boxed::Box::new([0; PARTITION_TABLE_MAX_LEN]);
    let table = read_partition_table(&mut flash.borrow_mut(), &mut buffer[..])?;
    let entry = table
        .find_partition(PartitionType::App(slot))?
        .ok_or(Error::Invalid)?;
    Ok((entry.offset(), entry.len()))
}

/// Call it first thing. Returns whether this is the first start of an update, which then needs
/// `confirm`. If the last start was one and nobody confirmed it, this returns to the old firmware.
pub fn begin(flash: SharedFlash) -> bool {
    match with_updater(flash, |u| u.current_ota_state()) {
        Ok(OtaImageState::New) => {
            println!("first start of an update");
            with_updater(flash, |u| u.set_current_ota_state(OtaImageState::PendingVerify)).is_ok()
        }
        Ok(OtaImageState::PendingVerify) => {
            println!("the update did not work, going back");
            let back = with_updater(flash, |u| {
                // With two slots the next one is the other one.
                u.activate_next_partition()?;
                u.set_current_ota_state(OtaImageState::Valid)
            });
            if back.is_ok() {
                software_reset();
            }
            false
        }
        _ => false,
    }
}

/// The update works, keep it.
pub fn confirm(flash: SharedFlash) {
    let result = with_updater(flash, |u| u.set_current_ota_state(OtaImageState::Valid));
    println!("update confirmed: {}", result.is_ok());
}

/// The unused slot.
pub struct Slot {
    flash: SharedFlash,
    offset: u32,
}

impl Slot {
    pub fn new(flash: SharedFlash) -> Self {
        Self { flash, offset: 0 }
    }
}

impl Storage for Slot {
    fn begin(&mut self, len: usize) -> bool {
        let next = with_updater(self.flash, |u| u.next_partition().map(|(_, slot)| slot));
        let Ok((offset, size)) = next.and_then(|next| slot(self.flash, next)) else {
            return false;
        };
        self.offset = offset;
        len <= size as usize
    }

    fn write(&mut self, offset: usize, data: &[u8]) -> bool {
        // The header of an image tells for which chip it is.
        if offset == 0 && data.get(12) != Some(&crate::board::IMAGE_ID) {
            println!("this update is for another chip");
            return false;
        }
        let at = self.offset + offset as u32;
        let mut bytes = data.to_vec();
        bytes.resize(data.len().next_multiple_of(4), 0xFF);
        let words: Vec<u32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        let mut check = alloc::vec![0; words.len()];
        let mut flash = self.flash.borrow_mut();
        // SAFETY: this slot does not hold the running firmware, `next_partition` makes sure of that.
        let written =
            unsafe { flash.erase(at, at + SECTOR as u32).is_ok() && flash.write(at, &words).is_ok() };
        written && flash.read(at, &mut check).is_ok() && check == words
    }

    fn activate(&mut self) -> bool {
        with_updater(self.flash, |u| {
            u.activate_next_partition()?;
            u.set_current_ota_state(OtaImageState::New)
        })
        .is_ok()
    }
}
