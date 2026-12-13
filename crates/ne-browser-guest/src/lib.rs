// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! NeuronEdge Enclave guest browser supervisor (`ne-browser-guest`).
//!
//! Runs inside an ephemeral microVM, supervises Debian-packaged headless Chromium
//! strictly over `--remote-debugging-pipe` (zero TCP `DevTools` listener, native
//! sandbox enabled, downloads disabled), and serves:
//! - `vsock` port `54` ([`ne_protocol::browser_tool::BROWSER_TOOL_VSOCK_PORT`]):
//!   canonical typed [`ne_protocol::browser_tool::BrowserToolRequest`] /
//!   [`ne_protocol::browser_tool::BrowserToolResponse`] RPCs.
//! - `vsock` port `53` ([`ne_protocol::browser_workspace::BROWSER_VIEWPORT_VSOCK_PORT`]):
//!   versioned [`ne_protocol::browser_workspace::ViewportRelayFrameV2`] frames.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

pub mod attestation;
pub mod cdp;
pub mod chromium;
pub mod executor;
pub mod policy;
pub mod runtime;

use ne_protocol::browser_tool::{BrowserToolRequest, BrowserToolResponse};
use ne_protocol::browser_workspace::ViewportRelayFrameV2;

use crate::cdp::{ActiveGuestTakeover, CdpIntentInjector, PendingAgentIntent};
use crate::policy::{
    GuestBrowserPolicyError, validate_fill_target, validate_offline_navigation_url,
};

/// Element attributes resolved from Chromium immediately prior to `browser_fill`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFillElement {
    /// HTML `type` attribute (e.g., `"text"`, `"password"`).
    pub input_type: Option<String>,
    /// HTML `autocomplete` attribute (e.g., `"current-password"`, `"one-time-code"`).
    pub autocomplete: Option<String>,
}

/// Stateful guest browser session enforcing offline URL/scheme blocks, password-field
/// guards, single-use CDP intent injection, and supervisor-bracketed takeover state.
#[derive(Debug)]
pub struct GuestBrowserSession {
    allowed_origins: Vec<String>,
    declared_takeover_auth_routes: Vec<(String, String)>,
    active_takeover_id: Option<String>,
    takeover_exp_unix: Option<u64>,
    injector: CdpIntentInjector,
}

impl GuestBrowserSession {
    /// Construct a new guest browser session with the workspace's canonical `https://` allowlist.
    #[must_use]
    pub fn new(allowed_origins: Vec<String>) -> Self {
        Self {
            allowed_origins,
            declared_takeover_auth_routes: Vec::new(),
            active_takeover_id: None,
            takeover_exp_unix: None,
            injector: CdpIntentInjector::default(),
        }
    }

    /// Configure declared `(canonical_origin, exact_canonical_path)` takeover auth routes.
    #[must_use]
    pub fn with_takeover_auth_routes(mut self, routes: Vec<(String, String)>) -> Self {
        self.declared_takeover_auth_routes = routes;
        self
    }

    /// Borrow the CDP intent injector for `Fetch.requestPaused` mediation.
    pub fn injector_mut(&mut self) -> &mut CdpIntentInjector {
        &mut self.injector
    }

    /// Return whether a supervisor-bracketed human takeover lease is currently active at `now_unix`.
    #[must_use]
    pub fn is_takeover_active_at(&self, now_unix: u64) -> bool {
        self.takeover_exp_unix.is_some_and(|exp| now_unix < exp)
    }

    /// Clear takeover state unconditionally on port `53` disconnect or lease expiry.
    pub fn on_viewport_disconnect(&mut self) {
        self.active_takeover_id = None;
        self.takeover_exp_unix = None;
        self.injector.end_takeover();
    }

    /// Enforce offline navigation and popup policy on browser-initiated navigations or new targets.
    ///
    /// # Errors
    /// Returns [`GuestBrowserPolicyError`] if the URL or popup is blocked.
    pub fn on_browser_navigation_event(
        &self,
        url: &str,
        is_popup_or_new_target: bool,
    ) -> Result<(String, String), GuestBrowserPolicyError> {
        if is_popup_or_new_target {
            return Err(GuestBrowserPolicyError::PopupDenied);
        }
        validate_offline_navigation_url(url, &self.allowed_origins)
    }

    /// Verify a resolved DOM element immediately before executing `browser_fill`.
    ///
    /// # Errors
    /// Returns [`GuestBrowserPolicyError::PasswordFieldRefused`] on password/OTP inputs.
    pub fn verify_fill_element(
        &self,
        element: &ResolvedFillElement,
    ) -> Result<(), GuestBrowserPolicyError> {
        validate_fill_target(
            element.input_type.as_deref(),
            element.autocomplete.as_deref(),
        )
    }

    /// Apply an incoming supervisor-delivered V2 viewport frame on port `53`.
    ///
    /// # Errors
    /// Returns a static error message if input arrives outside an active non-expired lease.
    pub fn handle_viewport_frame(
        &mut self,
        frame: &ViewportRelayFrameV2,
        now_unix: u64,
    ) -> Result<(), &'static str> {
        if let Some(exp) = self.takeover_exp_unix
            && now_unix >= exp
        {
            self.on_viewport_disconnect();
        }
        match frame {
            ViewportRelayFrameV2::TakeoverStarted {
                takeover_request_id,
                exp_unix,
                human_intent_secret,
                ..
            } => {
                if now_unix >= *exp_unix {
                    self.on_viewport_disconnect();
                    return Err("TakeoverStarted lease already expired");
                }
                self.active_takeover_id = Some(takeover_request_id.clone());
                self.takeover_exp_unix = Some(*exp_unix);
                self.injector.start_takeover(ActiveGuestTakeover {
                    takeover_request_id: takeover_request_id.clone(),
                    exp_unix: *exp_unix,
                    human_intent_secret: human_intent_secret.clone(),
                    declared_auth_routes: self.declared_takeover_auth_routes.clone(),
                });
                Ok(())
            }
            ViewportRelayFrameV2::TakeoverEnded {
                takeover_request_id,
                ..
            } => {
                // Only clear the active takeover if the end frame matches its request ID,
                // preventing a late close from clearing a replacement lease's agent fence.
                if self.active_takeover_id.as_deref() == Some(takeover_request_id.as_str()) {
                    self.on_viewport_disconnect();
                }
                Ok(())
            }
            ViewportRelayFrameV2::Input { .. } => {
                if !self.is_takeover_active_at(now_unix) {
                    return Err("input rejected outside active takeover lease");
                }
                Ok(())
            }
            ViewportRelayFrameV2::Heartbeat { .. } | ViewportRelayFrameV2::ViewportChunk { .. } => {
                Ok(())
            }
        }
    }

    /// Validate and prepare a canonical [`BrowserToolRequest`] arriving on port `54`.
    ///
    /// Rejects all agent tool RPCs while a human takeover lease is active (defense-in-depth
    /// behind host-side fencing). For `BrowserFill`, requires `resolved_fill` element metadata
    /// to pass [`Self::verify_fill_element`] fail-closed.
    ///
    /// # Errors
    /// Returns a boxed [`BrowserToolResponse`] describing why the request was refused.
    pub fn validate_and_prepare_tool_request(
        &mut self,
        req: &BrowserToolRequest,
        resolved_fill: Option<&ResolvedFillElement>,
        now_unix: u64,
    ) -> Result<(), Box<BrowserToolResponse>> {
        if self.is_takeover_active_at(now_unix) {
            return Err(Box::new(BrowserToolResponse {
                ok: false,
                error_code: Some("TAKEOVER_ACTIVE".to_owned()),
                message: Some("agent tool RPC fenced during active human takeover".to_owned()),
                untrusted_page_content: None,
                screenshot_png_b64: None,
                held_capture_id: None,
            }));
        }
        if let Err(err) = req.validate() {
            return Err(Box::new(BrowserToolResponse {
                ok: false,
                error_code: Some("INVALID_TOOL_REQUEST".to_owned()),
                message: Some(err.to_string()),
                untrusted_page_content: None,
                screenshot_png_b64: None,
                held_capture_id: None,
            }));
        }

        match req {
            BrowserToolRequest::BrowserNavigate { url } => {
                if let Err(err) = validate_offline_navigation_url(url, &self.allowed_origins) {
                    return Err(Box::new(BrowserToolResponse {
                        ok: false,
                        error_code: Some("URL_BLOCKED".to_owned()),
                        message: Some(err.to_string()),
                        untrusted_page_content: None,
                        screenshot_png_b64: None,
                        held_capture_id: None,
                    }));
                }
            }
            BrowserToolRequest::BrowserFill { .. } => {
                let Some(el) = resolved_fill else {
                    return Err(Box::new(BrowserToolResponse {
                        ok: false,
                        error_code: Some("FILL_TARGET_UNRESOLVED".to_owned()),
                        message: Some(
                            "browser_fill requires verified target element attributes".to_owned(),
                        ),
                        untrusted_page_content: None,
                        screenshot_png_b64: None,
                        held_capture_id: None,
                    }));
                };
                if let Err(err) = self.verify_fill_element(el) {
                    return Err(Box::new(BrowserToolResponse {
                        ok: false,
                        error_code: Some("PASSWORD_FIELD_REFUSED".to_owned()),
                        message: Some(err.to_string()),
                        untrusted_page_content: None,
                        screenshot_png_b64: None,
                        held_capture_id: None,
                    }));
                }
            }
            BrowserToolRequest::BrowserSubmit {
                intent_id,
                intent_secret,
                expected_origin,
                expected_path,
                expected_method,
                ..
            } => {
                self.injector.arm_agent_intent(PendingAgentIntent {
                    intent_id: intent_id.clone(),
                    intent_secret: intent_secret.clone(),
                    expected_origin: expected_origin.clone(),
                    expected_path: expected_path.clone(),
                    expected_method: expected_method.clone(),
                });
            }
            BrowserToolRequest::BrowserUpload {
                intent_id,
                intent_secret,
                expected_origin,
                expected_path,
                ..
            } => {
                self.injector.arm_agent_intent(PendingAgentIntent {
                    intent_id: intent_id.clone(),
                    intent_secret: intent_secret.clone(),
                    expected_origin: expected_origin.clone(),
                    expected_path: expected_path.clone(),
                    expected_method: "POST".to_owned(),
                });
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ne_protocol::browser_workspace::{BrowserInputEventV2, VIEWPORT_RELAY_PROTOCOL_VERSION_V2};

    #[test]
    fn takeover_fences_agent_tools_enforces_expiry_and_guards_fill() {
        let now = 1_800_000_000;
        let mut session = GuestBrowserSession::new(vec!["https://tickets.example.gov".to_owned()]);
        let input_frame = ViewportRelayFrameV2::Input {
            protocol_version: VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
            seq: 1,
            event: BrowserInputEventV2::KeyPress {
                key: "Enter".to_owned(),
            },
        };
        assert!(session.handle_viewport_frame(&input_frame, now).is_err());

        let start = ViewportRelayFrameV2::TakeoverStarted {
            protocol_version: VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
            takeover_request_id: "tk-1".to_owned(),
            exp_unix: now + 60,
            human_intent_secret: "human_0123456789abcdef012345678".to_owned(),
        };
        session.handle_viewport_frame(&start, now).expect("start");
        assert!(session.is_takeover_active_at(now + 1));
        assert!(session.handle_viewport_frame(&input_frame, now + 1).is_ok());

        let nav = BrowserToolRequest::BrowserNavigate {
            url: "https://tickets.example.gov/list".to_owned(),
        };
        let fenced = session
            .validate_and_prepare_tool_request(&nav, None, now + 2)
            .expect_err("fenced during takeover");
        assert_eq!(fenced.error_code.as_deref(), Some("TAKEOVER_ACTIVE"));

        // Expiry clears takeover state fail-closed.
        assert!(
            session
                .handle_viewport_frame(&input_frame, now + 60)
                .is_err()
        );
        assert!(!session.is_takeover_active_at(now + 60));

        // Password fill refused; unresolved fill refused; popup refused.
        let fill = BrowserToolRequest::BrowserFill {
            ref_id: "pw-1".to_owned(),
            value: "abc".to_owned(),
        };
        assert!(
            session
                .validate_and_prepare_tool_request(&fill, None, now + 61)
                .is_err()
        );
        let pw_el = ResolvedFillElement {
            input_type: Some("password".to_owned()),
            autocomplete: None,
        };
        assert!(
            session
                .validate_and_prepare_tool_request(&fill, Some(&pw_el), now + 61)
                .is_err()
        );
        assert!(
            session
                .on_browser_navigation_event("https://tickets.example.gov/popup", true)
                .is_err()
        );
        assert!(
            session
                .validate_and_prepare_tool_request(&nav, None, now + 61)
                .is_ok()
        );
    }
}
