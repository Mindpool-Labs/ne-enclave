// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Hardened Chromium launch profile for `ne-browser-guest`.
//!
//! Chromium runs strictly with `--remote-debugging-pipe` (private inherited FDs,
//! zero TCP `DevTools` listener), native Chromium sandboxing enabled (never
//! `--no-sandbox`), ephemeral `tmpfs` profile directory, downloads disabled,
//! and mandatory host egress proxy routing.

use thiserror::Error;

/// Default ephemeral `tmpfs` profile directory inside the microVM.
pub const EPHEMERAL_PROFILE_DIR: &str = "/run/ne-browser/profile";

/// Errors returned when constructing Chromium launch arguments.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ChromiumConfigError {
    /// Egress proxy URL was empty or malformed.
    #[error("invalid egress proxy address")]
    InvalidProxyAddress,
    /// Profile directory must be rooted under `/run/ne-browser/`.
    #[error("profile directory must reside on ephemeral /run/ne-browser tmpfs")]
    NonEphemeralProfileDir,
}

/// Hardened launch configuration for guest headless Chromium.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardenedChromiumConfig {
    /// Path to the pinned Debian Chromium binary inside the rootfs.
    pub binary_path: String,
    /// Ephemeral `tmpfs` user-data-dir (must start with `/run/ne-browser/`).
    pub profile_dir: String,
    /// Host egress proxy endpoint (e.g., `http://172.16.0.1:8080`).
    pub egress_proxy_url: String,
    /// Viewport width in pixels.
    pub viewport_width: u16,
    /// Viewport height in pixels.
    pub viewport_height: u16,
}

impl HardenedChromiumConfig {
    /// Build the exact hardened Chromium CLI argument vector.
    ///
    /// Guarantees:
    /// - `--remote-debugging-pipe` is always present; `--remote-debugging-port` is never emitted.
    /// - `--no-sandbox` is never emitted.
    /// - QUIC and non-proxied `WebRTC` UDP are unconditionally disabled.
    /// - All traffic is forced through `egress_proxy_url` with `<-loopback>` bypass exclusion.
    ///
    /// # Errors
    /// Returns [`ChromiumConfigError`] if proxy URL or ephemeral profile path is invalid.
    pub fn build_args(&self) -> Result<Vec<String>, ChromiumConfigError> {
        if !self.profile_dir.starts_with("/run/ne-browser/") {
            return Err(ChromiumConfigError::NonEphemeralProfileDir);
        }
        if self.egress_proxy_url.is_empty()
            || (!self.egress_proxy_url.starts_with("http://")
                && !self.egress_proxy_url.starts_with("https://"))
        {
            return Err(ChromiumConfigError::InvalidProxyAddress);
        }
        Ok(vec![
            "--headless=new".to_owned(),
            "--remote-debugging-pipe".to_owned(),
            format!("--user-data-dir={}", self.profile_dir),
            format!(
                "--window-size={},{}",
                self.viewport_width, self.viewport_height
            ),
            "--disable-extensions".to_owned(),
            "--disable-sync".to_owned(),
            "--disable-background-networking".to_owned(),
            "--disable-default-apps".to_owned(),
            "--disable-component-update".to_owned(),
            "--disable-translate".to_owned(),
            "--no-first-run".to_owned(),
            "--metrics-recording-only".to_owned(),
            "--mute-audio".to_owned(),
            "--disable-print-preview".to_owned(),
            "--disable-quic".to_owned(),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_owned(),
            format!("--proxy-server={}", self.egress_proxy_url),
            "--proxy-bypass-list=<-loopback>".to_owned(),
            "--disable-dev-shm-usage".to_owned(),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_args_never_expose_tcp_cdp_or_disable_sandbox() {
        let cfg = HardenedChromiumConfig {
            binary_path: "/usr/bin/chromium".to_owned(),
            profile_dir: EPHEMERAL_PROFILE_DIR.to_owned(),
            egress_proxy_url: "http://172.16.0.1:8080".to_owned(),
            viewport_width: 1280,
            viewport_height: 720,
        };
        let args = cfg.build_args().expect("args");
        assert!(args.iter().any(|a| a == "--remote-debugging-pipe"));
        assert!(
            !args
                .iter()
                .any(|a| a.starts_with("--remote-debugging-port"))
        );
        assert!(!args.iter().any(|a| a == "--no-sandbox"));
        assert!(args.iter().any(|a| a == "--disable-quic"));
        assert!(args.iter().any(|a| a == "--proxy-bypass-list=<-loopback>"));
    }

    #[test]
    fn non_ephemeral_profile_dir_is_rejected() {
        let cfg = HardenedChromiumConfig {
            binary_path: "/usr/bin/chromium".to_owned(),
            profile_dir: "/var/lib/persistent-profile".to_owned(),
            egress_proxy_url: "http://172.16.0.1:8080".to_owned(),
            viewport_width: 1280,
            viewport_height: 720,
        };
        assert_eq!(
            cfg.build_args(),
            Err(ChromiumConfigError::NonEphemeralProfileDir)
        );
    }
}
