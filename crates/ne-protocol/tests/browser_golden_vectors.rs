// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Cross-repository golden test vectors for Wave E1 browser tool contracts,
//! canonical path normalization, versioned V1 held-request mutation commitments,
//! and V2 viewport relay framing.
//!
//! Pinned across `ne-enclave` (`ne-protocol`), `task-runtime` (`task-runtime-core`
//! + `task-runtime-adapters`), `ballast` (`ballast-proxy`), and `vpc-relay`.

#![allow(clippy::expect_used)]

use ne_protocol::browser_tool::{
    BrowserToolClass, BrowserToolRequest, MutationCommitmentInputV1,
    compute_mutation_commitment_v1_hex, normalize_canonical_path,
};
use ne_protocol::browser_workspace::{
    BrowserInputEventV2, MAX_VIEWPORT_HEIGHT, MAX_VIEWPORT_WIDTH,
    VIEWPORT_RELAY_PROTOCOL_VERSION_V2, ViewportRelayFrameV2,
};

/// Canonical V1 mutation commitment golden input shared verbatim with `task-runtime-core`.
fn golden_commitment_input() -> MutationCommitmentInputV1 {
    MutationCommitmentInputV1 {
        workspace_id: "ws-01".to_owned(),
        enclave_id: "enc-01".to_owned(),
        capture_id: "cap_0123456789abcdef0123456789abcdef".to_owned(),
        expires_at_unix: 1_800_000_060,
        method: "POST".to_owned(),
        canonical_origin: "https://tickets.example.gov".to_owned(),
        exact_canonical_path: "/api/v1/tickets/close".to_owned(),
        canonical_query_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_owned(),
        content_type: "application/json".to_owned(),
        allowlisted_headers_sha256: "11".repeat(32),
        selected_credential_id: Some("portal-oidc".to_owned()),
        body_sha256: "22".repeat(32),
        verified_upload_part_sha256: None,
    }
}

#[test]
fn golden_v1_mutation_commitment_digest_is_pinned() {
    let hex_digest = compute_mutation_commitment_v1_hex(&golden_commitment_input())
        .expect("golden commitment computes");
    assert_eq!(
        hex_digest, "269afa179fb699e5a04e6d008d93cbc74cde33882bdd64769711b3df184b82b5",
        "update cross-repo golden pin only on intentional V2 protocol bump"
    );
}

#[test]
fn golden_canonical_browser_tool_requests_and_static_classes() {
    let cases: Vec<(&str, BrowserToolClass)> = vec![
        (
            r#"{"tool":"browser_navigate","url":"https://tickets.example.gov/list"}"#,
            BrowserToolClass::Read,
        ),
        (
            r#"{"tool":"browser_snapshot","include_hidden_count":true}"#,
            BrowserToolClass::Read,
        ),
        (
            r#"{"tool":"browser_screenshot","full_page":false}"#,
            BrowserToolClass::Read,
        ),
        (
            r#"{"tool":"browser_scroll","delta_x":0,"delta_y":300}"#,
            BrowserToolClass::Read,
        ),
        (
            r#"{"tool":"browser_wait","timeout_ms":5000}"#,
            BrowserToolClass::Read,
        ),
        (
            r#"{"tool":"browser_click","ref_id":"btn-1"}"#,
            BrowserToolClass::Read,
        ),
        (
            r#"{"tool":"browser_fill","ref_id":"in-1","value":"INC-1042"}"#,
            BrowserToolClass::Read,
        ),
        (
            r#"{"tool":"browser_submit","intent_id":"intent_001","intent_secret":"0123456789abcdef0123456789abcdef","ref_id":"btn-submit","expected_origin":"https://tickets.example.gov","expected_path":"/api/v1/tickets/close","expected_method":"POST","expected_content_type":"application/json","expected_field_keys":["ticket_id","resolution"]}"#,
            BrowserToolClass::MutatingSideEffect,
        ),
        (
            r#"{"tool":"browser_upload","intent_id":"intent_002","intent_secret":"fedcba9876543210fedcba9876543210","ref_id":"file-1","expected_origin":"https://tickets.example.gov","expected_path":"/api/v1/tickets/attach","file_name":"evidence.txt","content_type":"text/plain","file_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","file_bytes_b64":"SGVsbG8="}"#,
            BrowserToolClass::MutatingSideEffect,
        ),
    ];

    assert_eq!(cases.len(), 9, "all 9 canonical browser tools pinned");
    for (json, expected_class) in cases {
        let parsed: BrowserToolRequest =
            serde_json::from_str(json).expect("canonical golden tool JSON must parse");
        parsed
            .validate()
            .expect("canonical golden tool must validate");
        assert_eq!(parsed.static_class(), expected_class);
    }
}

#[test]
fn golden_canonical_path_and_viewport_v2_vectors() {
    assert_eq!(
        normalize_canonical_path("/api/v1/tickets/close").expect("canonical"),
        "/api/v1/tickets/close"
    );
    for bad in [
        "/api/../secret",
        "/api/./secret",
        "/api/v1;jsessionid=1",
        "/api/%2fsecret",
        "/api/%252fsecret",
        "/api//double",
        "/api/%00null",
    ] {
        assert!(
            normalize_canonical_path(bad).is_err(),
            "ambiguous path {bad} must fail closed"
        );
    }

    let frame = ViewportRelayFrameV2::Input {
        protocol_version: VIEWPORT_RELAY_PROTOCOL_VERSION_V2,
        seq: 1,
        event: BrowserInputEventV2::PointerClick {
            x: 64,
            y: 128,
            button: 0,
        },
    };
    frame
        .validate(MAX_VIEWPORT_WIDTH, MAX_VIEWPORT_HEIGHT)
        .expect("golden V2 frame validates");
    let wire = serde_json::to_string(&frame).expect("serialize");
    assert_eq!(
        wire,
        r#"{"frame":"input","protocol_version":2,"seq":1,"event":{"kind":"pointer_click","x":64,"y":128,"button":0}}"#
    );
}
