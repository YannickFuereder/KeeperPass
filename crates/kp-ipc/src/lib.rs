//! Core ↔ engine IPC: JSON-RPC 2.0 over the engine's stdio, with secret payloads
//! encrypted by [`SecureChannel`]. See docs/SPEC.md §4.7 and §8.

mod channel;
mod client;

pub use channel::SecureChannel;
pub use client::{EngineClient, Notification, RpcError};
pub use zeroize::Zeroizing;
