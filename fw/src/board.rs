//! What differs between the chips.

#[cfg(feature = "esp32c6")]
mod chip {
    /// Name of the device until it gets another one.
    pub const NAME: &str = "esp32c6-exit-node";
    /// Number of the chip in the header of an image.
    pub const IMAGE_ID: u8 = 13;
    pub const HEAP: usize = 270 * 1024;
    /// For receiving and sending through the relay.
    pub const RELAY_BUFFERS: (usize, usize) = (24 * 1024, 16 * 1024);
}

#[cfg(feature = "esp32c3")]
mod chip {
    pub const NAME: &str = "esp32c3-exit-node";
    pub const IMAGE_ID: u8 = 5;
    pub const HEAP: usize = 200 * 1024;
    pub const RELAY_BUFFERS: (usize, usize) = (12 * 1024, 8 * 1024);
}

pub use chip::*;
