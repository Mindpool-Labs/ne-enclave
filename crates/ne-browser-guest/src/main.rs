// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! `ne-browser-guest` binary entry point.
//!
//! Runs inside the `enclave-browser` Firecracker microVM (Linux-only for vsock
//! serving; cross-platform library compiles and tests on macOS and Linux).

#![forbid(unsafe_code)]

use clap::Parser;

/// Command-line flags for `ne-browser-guest`.
#[derive(Debug, Parser)]
#[command(name = "ne-browser-guest", version, about)]
struct Cli {
    /// Guest vsock port for typed browser tool RPCs (default: 54).
    #[arg(long, default_value_t = ne_protocol::browser_tool::BROWSER_TOOL_VSOCK_PORT)]
    tool_vsock_port: u32,
    /// Guest vsock port for V2 viewport/input relay frames (default: 53).
    #[arg(long, default_value_t = ne_protocol::browser_workspace::BROWSER_VIEWPORT_VSOCK_PORT)]
    viewport_vsock_port: u32,
    /// Host egress proxy URL (required; all Chromium traffic is forced through it).
    #[arg(long, env = "NE_BROWSER_EGRESS_PROXY")]
    egress_proxy_url: String,
    /// Path to the pinned Chromium binary inside the guest rootfs.
    #[arg(long, default_value = "/usr/bin/chromium")]
    chromium_bin: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg = ne_browser_guest::chromium::HardenedChromiumConfig {
        binary_path: cli.chromium_bin,
        profile_dir: ne_browser_guest::chromium::EPHEMERAL_PROFILE_DIR.to_owned(),
        egress_proxy_url: cli.egress_proxy_url,
        viewport_width: 1280,
        viewport_height: 720,
    };
    let _args = cfg.build_args()?;

    #[cfg(not(target_os = "linux"))]
    {
        anyhow::bail!(
            "ne-browser-guest vsock daemon (ports {}/{}) is Linux-only; it runs inside the Firecracker guest microVM",
            cli.tool_vsock_port,
            cli.viewport_vsock_port
        );
    }

    #[cfg(target_os = "linux")]
    {
        tracing_subscriber::fmt().json().init();
        tracing::info!(
            tool_port = cli.tool_vsock_port,
            viewport_port = cli.viewport_vsock_port,
            "ne-browser-guest initialized"
        );
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}
