//! Settings in flash, as lines of `key=value` with a checksum in the first sector of "nvs".

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

use esp_hal::flash::Flash;

const OFFSET: u32 = 0x9000;
const SECTOR: usize = 4096;
const MAGIC: u32 = 0x4E42_0001;

#[derive(Default)]
pub struct Settings(BTreeMap<String, String>);

fn checksum(data: &[u8]) -> u32 {
    esp_hal::rom::crc::crc32_le(0, data)
}

impl Settings {
    pub fn load(flash: &mut Flash<'_, esp_hal::Blocking>) -> Self {
        let mut words = alloc::vec![0u32; SECTOR / 4];
        let mut settings = Self::default();
        if flash.read(OFFSET, &mut words).is_err() || words[0] != MAGIC {
            return settings;
        }
        let bytes: Vec<u8> = words[3..].iter().flat_map(|w| w.to_le_bytes()).collect();
        if let Some(text) = bytes
            .get(..words[1] as usize)
            .filter(|text| checksum(text) == words[2])
        {
            for (key, value) in core::str::from_utf8(text)
                .unwrap_or("")
                .lines()
                .filter_map(|l| l.split_once('='))
            {
                settings.set(key, value);
            }
        }
        settings
    }

    pub fn save(&self, flash: &mut Flash<'_, esp_hal::Blocking>) -> bool {
        let mut text: Vec<u8> = Vec::new();
        for (key, value) in &self.0 {
            text.extend(key.bytes().chain(*b"=").chain(value.bytes()).chain(*b"\n"));
        }
        let (len, sum) = (text.len(), checksum(&text));
        if len > SECTOR - 12 {
            return false;
        }
        text.resize(len.next_multiple_of(4), 0);
        let mut words = alloc::vec![MAGIC, len as u32, sum];
        words.extend(text.as_chunks::<4>().0.iter().map(|w| u32::from_le_bytes(*w)));
        // SAFETY: the "nvs" partition holds neither code nor constants.
        unsafe { flash.erase(OFFSET, OFFSET + SECTOR as u32).is_ok() && flash.write(OFFSET, &words).is_ok() }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str).filter(|v| !v.is_empty())
    }

    /// Name of the device.
    pub fn name(&self) -> &str {
        self.get("name").unwrap_or(crate::board::NAME)
    }

    pub fn set(&mut self, key: &str, value: &str) {
        self.0.insert(key.to_string(), value.to_string());
    }
}
