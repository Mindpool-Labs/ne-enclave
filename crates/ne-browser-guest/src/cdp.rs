// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Private CDP (`--remote-debugging-pipe`) `Fetch.requestPaused` intent-token injection.
//!
//! Ensures that `X-NE-Intent-Token` is attached ONLY inside the trusted guest supervisor
//! process over the private CDP pipe — completely invisible to page `JavaScript` — and ONLY
//! when either:
//! 1. An active single-use `BrowserSubmit` / `BrowserUpload` call matches the paused
//!    request's `(origin, canonical_path, method)` (consumed on first match), OR
//! 2. An active supervisor-bracketed takeover lease (`TakeoverStarted`..`TakeoverEnded`)
//!    is live AND Chromium reports browser-process user-gesture attribution on the paused
//!    request (`has_user_gesture == true`).

use ne_protocol::browser_tool::{INTENT_TOKEN_HEADER, normalize_canonical_path};

/// Single-use pending intent armed by `BrowserSubmit` or `BrowserUpload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAgentIntent {
    /// Pre-registered intent identifier.
    pub intent_id: String,
    /// Fresh 128-bit single-use secret injected into `X-NE-Intent-Token`.
    pub intent_secret: String,
    /// Exact canonical `https://` origin.
    pub expected_origin: String,
    /// Exact canonical URL path.
    pub expected_path: String,
    /// Expected HTTP mutation method (`POST`, `PUT`, `PATCH`, `DELETE`).
    pub expected_method: String,
}

/// Active supervisor-bracketed takeover lease state inside `ne-browser-guest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveGuestTakeover {
    /// Correlation identifier of the takeover request.
    pub takeover_request_id: String,
    /// Lease expiry Unix timestamp (seconds).
    pub exp_unix: u64,
    /// Lease-scoped 128-bit secret injected on user-gesture-attributed auth routes only.
    pub human_intent_secret: String,
    /// Explicitly declared `(canonical_origin, exact_canonical_path)` takeover auth routes.
    pub declared_auth_routes: Vec<(String, String)>,
}

/// Paused outgoing HTTP request delivered by Chromium over CDP `Fetch.requestPaused`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PausedFetchRequest {
    /// CDP `requestId`.
    pub request_id: String,
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: String,
    /// Full request URL.
    pub url: String,
    /// Whether Chromium's browser process recorded an active user gesture for this request.
    pub has_user_gesture: bool,
    /// Existing request headers.
    pub headers: Vec<(String, String)>,
}

/// Decision returned by [`CdpIntentInjector::on_request_paused`] for `Fetch.continueRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchContinueDecision {
    /// CDP `requestId`.
    pub request_id: String,
    /// Headers to forward (with any page-supplied `X-NE-Intent-Token` stripped first, and
    /// the authentic token attached ONLY when authorized).
    pub headers: Vec<(String, String)>,
    /// True if an authentic `X-NE-Intent-Token` was attached by `ne-browser-guest`.
    pub attached_intent_token: bool,
}

/// Stateful CDP `Fetch.requestPaused` injector owned by `ne-browser-guest`.
#[derive(Debug, Default)]
pub struct CdpIntentInjector {
    pending_agent: Option<PendingAgentIntent>,
    active_takeover: Option<ActiveGuestTakeover>,
}

impl CdpIntentInjector {
    /// Arm a single-use agent intent immediately before clicking/submitting via CDP.
    pub fn arm_agent_intent(&mut self, intent: PendingAgentIntent) {
        self.pending_agent = Some(intent);
    }

    /// Clear any unconsumed agent intent when the tool call ends.
    pub fn clear_agent_intent(&mut self) {
        self.pending_agent = None;
    }

    /// Activate takeover lease state strictly upon receiving supervisor-injected `TakeoverStarted`.
    pub fn start_takeover(&mut self, takeover: ActiveGuestTakeover) {
        self.pending_agent = None;
        self.active_takeover = Some(takeover);
    }

    /// End takeover lease state upon receiving supervisor-injected `TakeoverEnded`.
    pub fn end_takeover(&mut self) {
        self.active_takeover = None;
    }

    /// Process a CDP `Fetch.requestPaused` event and compute the headers for `Fetch.continueRequest`.
    ///
    /// Always strips any page-supplied `X-NE-Intent-Token` first so untrusted JS cannot inject
    /// or duplicate the header, then attaches the authentic token ONLY when authorized.
    #[must_use]
    pub fn on_request_paused(
        &mut self,
        req: &PausedFetchRequest,
        now_unix: u64,
    ) -> FetchContinueDecision {
        // Always strip any page-supplied X-NE-Intent-Token first.
        let mut headers: Vec<(String, String)> = req
            .headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case(INTENT_TOKEN_HEADER))
            .cloned()
            .collect();

        // Parse canonical (origin, path) from req.url.
        let parsed = parse_origin_and_canonical_path(&req.url);

        // 1. Check active takeover lease (requires browser-process user gesture attribution
        // AND exact match against a declared takeover auth route).
        if let Some(takeover) = &self.active_takeover {
            if now_unix >= takeover.exp_unix {
                self.active_takeover = None;
                return FetchContinueDecision {
                    request_id: req.request_id.clone(),
                    headers,
                    attached_intent_token: false,
                };
            }
            if req.has_user_gesture
                && matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                && let Some((origin, path)) = parsed
                && takeover
                    .declared_auth_routes
                    .iter()
                    .any(|(o, p)| o == &origin && p == &path)
            {
                headers.push((
                    "X-NE-Intent-Token".to_owned(),
                    takeover.human_intent_secret.clone(),
                ));
                return FetchContinueDecision {
                    request_id: req.request_id.clone(),
                    headers,
                    attached_intent_token: true,
                };
            }
            return FetchContinueDecision {
                request_id: req.request_id.clone(),
                headers,
                attached_intent_token: false,
            };
        }

        // 2. Check single-use armed agent intent (exact origin + canonical path + method match).
        if let (Some((origin, path)), Some(intent)) = (parsed, &self.pending_agent)
            && origin == intent.expected_origin
            && path == intent.expected_path
            && req.method == intent.expected_method
        {
            let secret = intent.intent_secret.clone();
            self.pending_agent = None;
            headers.push(("X-NE-Intent-Token".to_owned(), secret));
            return FetchContinueDecision {
                request_id: req.request_id.clone(),
                headers,
                attached_intent_token: true,
            };
        }

        FetchContinueDecision {
            request_id: req.request_id.clone(),
            headers,
            attached_intent_token: false,
        }
    }
}

fn parse_origin_and_canonical_path(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path_and_query) = rest
        .find('/')
        .map_or((rest, "/"), |idx| (&rest[..idx], &rest[idx..]));
    let origin = format!("https://{authority}");
    let path_only = path_and_query.split(['?', '#']).next().unwrap_or("/");
    let canonical_path = normalize_canonical_path(path_only).ok()?;
    Some((origin, canonical_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_fetch_never_receives_intent_token_and_forged_header_is_stripped() {
        let mut injector = CdpIntentInjector::default();
        let forged = PausedFetchRequest {
            request_id: "r1".to_owned(),
            method: "POST".to_owned(),
            url: "https://tickets.example.gov/api/v1/tickets/close".to_owned(),
            has_user_gesture: false,
            headers: vec![(
                "X-NE-Intent-Token".to_owned(),
                "forged-by-page-js".to_owned(),
            )],
        };
        let decision = injector.on_request_paused(&forged, 1_800_000_000);
        assert!(!decision.attached_intent_token);
        assert!(decision.headers.is_empty());
    }

    #[test]
    fn armed_agent_intent_attaches_once_and_takeover_requires_user_gesture() {
        let mut injector = CdpIntentInjector::default();
        injector.arm_agent_intent(PendingAgentIntent {
            intent_id: "int-1".to_owned(),
            intent_secret: "secret_0123456789abcdef01234567".to_owned(),
            expected_origin: "https://tickets.example.gov".to_owned(),
            expected_path: "/api/v1/tickets/close".to_owned(),
            expected_method: "POST".to_owned(),
        });

        let req = PausedFetchRequest {
            request_id: "r2".to_owned(),
            method: "POST".to_owned(),
            url: "https://tickets.example.gov/api/v1/tickets/close".to_owned(),
            has_user_gesture: false,
            headers: vec![],
        };
        let d1 = injector.on_request_paused(&req, 1_800_000_000);
        assert!(d1.attached_intent_token);
        // Second identical request does NOT receive token (consumed single-use).
        let d2 = injector.on_request_paused(&req, 1_800_000_001);
        assert!(!d2.attached_intent_token);

        // Takeover lease attaches human_intent_secret ONLY when has_user_gesture == true
        // AND destination matches a declared takeover auth route.
        injector.start_takeover(ActiveGuestTakeover {
            takeover_request_id: "tk-1".to_owned(),
            exp_unix: 1_800_000_060,
            human_intent_secret: "human_0123456789abcdef012345678".to_owned(),
            declared_auth_routes: vec![(
                "https://tickets.example.gov".to_owned(),
                "/api/v1/tickets/close".to_owned(),
            )],
        });
        let bg = injector.on_request_paused(&req, 1_800_000_010);
        assert!(!bg.attached_intent_token);

        let mut human_req = req;
        human_req.has_user_gesture = true;
        let human = injector.on_request_paused(&human_req, 1_800_000_010);
        assert!(human.attached_intent_token);

        // Undeclared route during takeover is NOT granted human_intent_secret even with user gesture.
        let mut undeclared = human_req;
        undeclared.url = "https://tickets.example.gov/admin/delete".to_owned();
        let denied = injector.on_request_paused(&undeclared, 1_800_000_011);
        assert!(!denied.attached_intent_token);
    }
}
