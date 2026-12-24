// SPDX-License-Identifier: Apache-2.0

//! Host-side MCP service and bounded guest transport.
//!
//! Start the host binary with the authority socket path and decimal peer UID.
//! Give its dedicated user a private runtime directory at `/run/ne-mcp`.
//! Start the guest shim with the loopback port and host port `5200`.
//!
//! Authority requests and replies use one newline-terminated JSON object.
//! The gateway opens a channel with the supervisor's grant and reuses it for lists and calls.
//! Only the gateway retains the issued handle and generation.
mod control;
#[allow(clippy::redundant_pub_crate)] // Keep internal helpers out of the public API.
mod http;
#[allow(clippy::redundant_pub_crate)] // Keep internal helpers out of the public API.
mod rpc;
#[cfg(test)]
mod tests;
pub use rpc::{Authority, LocalAuthority};
/// Maximum guest JSON body.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// Maximum authority frame.
pub const MAX_LOCAL_IPC_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub use control::Gateway;
pub use http::{forward, refuse};
