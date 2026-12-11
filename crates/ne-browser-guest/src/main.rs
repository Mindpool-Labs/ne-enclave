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
    /// Disable spawning Chromium (testing/diagnostic mode only).
    #[arg(long, default_value_t = false)]
    no_chromium: bool,
}

#[cfg(target_os = "linux")]
struct NoopLinuxExecutor;

#[cfg(target_os = "linux")]
impl ne_browser_guest::runtime::BrowserToolExecutor for NoopLinuxExecutor {
    fn resolve_fill_element(
        &self,
        _ref_id: &str,
    ) -> Option<ne_browser_guest::ResolvedFillElement> {
        None
    }

    fn execute(
        &self,
        _req: &ne_protocol::browser_tool::BrowserToolRequest,
        _verified_fill_element: Option<&ne_browser_guest::ResolvedFillElement>,
    ) -> ne_protocol::browser_tool::BrowserToolResponse {
        ne_protocol::browser_tool::BrowserToolResponse {
            ok: false,
            error_code: Some("CDP_NOT_ATTACHED".to_owned()),
            message: Some(
                "Chromium --remote-debugging-pipe backend not yet attached".to_owned(),
            ),
            untrusted_page_content: None,
            screenshot_png_b64: None,
            held_capture_id: None,
        }
    }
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
        use std::sync::{Arc, Mutex};
        use tokio_vsock::{VMADDR_CID_ANY, VsockAddr, VsockListener};

        tracing_subscriber::fmt().json().init();
        let allowed_origins: Vec<String> = std::env::var("NE_BROWSER_ALLOWED_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let state = Arc::new(Mutex::new(
            ne_browser_guest::runtime::SharedGuestState::new(
                ne_browser_guest::GuestBrowserSession::new(allowed_origins),
            ),
        ));

        let mut tool_listener =
            VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, cli.tool_vsock_port))?;
        let mut viewport_listener =
            VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, cli.viewport_vsock_port))?;
        tracing::info!(
            tool_port = cli.tool_vsock_port,
            viewport_port = cli.viewport_vsock_port,
            "ne-browser-guest listening on vsock ports"
        );
        let executor: Arc<dyn ne_browser_guest::runtime::BrowserToolExecutor> = if cli.no_chromium {
            Arc::new(NoopLinuxExecutor)
        } else {
            Arc::new(ne_browser_guest::executor::ChromiumPipeExecutor::spawn(
                &cfg,
            )?)
        };
        let tool_state = Arc::clone(&state);
        let tool_task = tokio::spawn(async move {
            while let Ok((stream, _)) = tool_listener.accept().await {
                let s = Arc::clone(&tool_state);
                let e = Arc::clone(&executor);
                tokio::spawn(async move {
                    let _ = ne_browser_guest::runtime::serve_tool_stream(stream, s, e).await;
                });
            }
        });
        let vp_state = Arc::clone(&state);
        let viewport_task = tokio::spawn(async move {
            while let Ok((stream, _)) = viewport_listener.accept().await {
                let s = Arc::clone(&vp_state);
                tokio::spawn(async move {
                    let _ = ne_browser_guest::runtime::serve_viewport_stream(stream, s).await;
                });
            }
        });
        tokio::signal::ctrl_c().await?;
        tool_task.abort();
        viewport_task.abort();
        Ok(())
    }
}
