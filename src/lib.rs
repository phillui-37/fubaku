//! Storage core for M1.
//!
//! No accounts, no HTTP, no plugins. The host password unwraps a root key.
//! That key opens SQLCipher. Object bytes live in chunked AEAD blobs.

mod accounts;
mod caldav_query;
mod caldav_sync;
mod caldav_propfind;
mod crypto;
mod dav;
mod files;
mod files_api;
mod header;
mod http;
mod share_api;
mod shares;
mod store;
pub mod totp;
mod vault;
mod vault_api;

pub use header::KdfParams;
pub use http::{router, serve_tcp, serve_unix, AppState, Peer};
pub use store::{InitResult, ObjectId, Store, StoreError};

/// Production Argon2id memory cost, in KiB. 64 MiB.
pub const ARGON2_M_KIB: u32 = 64 * 1024;
pub const ARGON2_T: u32 = 3;
pub const ARGON2_P: u32 = 1;

/// Plaintext chunk size. Ciphertext is this plus the 16-byte tag, except the tail.
pub const CHUNK_SIZE: usize = 64 * 1024;
