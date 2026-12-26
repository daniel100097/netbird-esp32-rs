//! Signs firmware for updates over the network.
//!
//!     sign-update KEY public OUT            writes the public key, and makes a new key if there is none
//!     sign-update KEY BUILD IMAGE OUT       writes the update file

use std::{fs, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

use netbird_core::update;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        [key, "public", out] => {
            if !Path::new(key).exists() {
                let mut secret = [0; 32];
                getrandom::fill(&mut secret).map_err(|e| e.to_string())?;
                fs::create_dir_all(Path::new(key).parent().ok_or("no directory")?)?;
                fs::File::options()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(key)?
                    .write_all(&secret)?;
                eprintln!("new signing key in {key}, keep a copy: without it only USB updates work");
            }
            Ok(fs::write(out, update::public_key(&load(key)?))?)
        }
        [key, build, image, out] => Ok(fs::write(
            out,
            update::sign(&load(key)?, build.parse()?, &fs::read(image)?),
        )?),
        _ => Err("usage: sign-update KEY public OUT | sign-update KEY BUILD IMAGE OUT".into()),
    }
}

fn load(key: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    fs::read(key)?
        .try_into()
        .map_err(|_| "a signing key has 32 bytes".into())
}
