//! A small NetBird client that can act as an exit node.
//!
//! Everything here is plain logic without input or output, so that it runs on a microcontroller and
//! can be tested on a PC.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod base64;
pub mod h2;
mod huffman;
pub mod ip;
pub mod nat;
pub mod node;
pub mod portal;
pub mod proto;
pub mod update;
pub mod wg;
pub mod ws;
