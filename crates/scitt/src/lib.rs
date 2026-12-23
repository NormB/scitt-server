// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
// The crate's page on docs.rs is its README, so the example there runs as
// a doc test.
#![doc = include_str!("../README.md")]

pub mod cbor;
#[cfg(feature = "ccf")]
pub mod ccf;
pub mod checkpoint;
pub mod client;
mod cose;
mod crypto;
mod error;
mod http_date;
pub mod key;
pub mod log_proof;
pub mod policy;
pub mod post_quantum;
pub mod receipt;
mod rsa;
#[cfg(feature = "signer")]
pub mod signer;
pub mod signing;
pub mod statement;
pub mod tile;
pub mod tree;
mod url;
pub mod witness;

pub use error::{Category, Error};
