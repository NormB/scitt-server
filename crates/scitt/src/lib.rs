// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
// The crate's page on docs.rs is its README, so the example there runs as
// a doc test.
#![doc = include_str!("../README.md")]

pub mod cbor;
mod cose;
mod crypto;
mod error;
pub mod key;
pub mod receipt;
pub mod statement;
pub mod tree;

pub use error::{Category, Error};
