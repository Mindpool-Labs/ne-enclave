// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Wire fixtures from oags-browser-guard v0.1.0, spec/vectors.
use ne_browser_guest::policy::validate_offline_navigation_url;

#[test]
fn offline_navigation_denies_unsafe_targets() {
    let allowed = ["https://example.org".into()];
    assert!(validate_offline_navigation_url("https://example.org/dashboard", &allowed).is_ok());
    for url in [
        "file:///tmp/a",
        "chrome://settings",
        "chrome-extension://id/a",
        "devtools://tools",
        "javascript:void(0)",
        "data:text/html,x",
        "view-source:https://example.org",
        "blob:https://example.org/id",
        "ws://example.org",
        "wss://example.org",
        "https://localhost/",
        "https://a.localhost/",
        "https://127.0.0.1:8080/",
        "https://127.1/",
        "https://2130706433/",
        "https://0x7f000001/",
        "https://[::1]/",
        "https://169.254.169.254/",
        "https://metadata.google.internal/",
        "https://[fe80::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:a9fe:a9fe]/",
        "https://[::ffff:8.8.8.8]/",
        " https://example.org/",
        "https://example.org/?x=\n",
        "https://example.org/#a\\b",
    ] {
        assert!(
            matches!(
                validate_offline_navigation_url(url, &allowed),
                Err(ne_browser_guest::policy::GuestBrowserPolicyError::BlockedUrl(_))
            ),
            "{url}"
        );
    }
}

use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ne_browser_guest::attestation::{
    Approval, Authority, GenesisRecordV1, Grant, GuestAttestationBinding, ReceiptEvent,
    ReceiptRecordV1, Trust, VerificationOptions, canonicalize, digest, new_session,
    verify_ledger_chain, verify_ledger_chain_with_options,
};
use ne_protocol::browser_workspace::{Signature, Signer, SigningKey};
use serde_json::{Value, json};

const LEDGER: &str = include_str!("vectors/ledger_chain_v1.json");

fn chain() -> Result<Vec<Value>> {
    Ok(serde_json::from_str::<Vec<Value>>(LEDGER)?
        .into_iter()
        .map(|mut v| v["object"].take())
        .collect())
}

#[test]
fn jcs_matches_utf16_and_string_escaping() -> Result<()> {
    for raw in [
        include_str!("vectors/jcs_utf16_sort.json"),
        include_str!("vectors/jcs_string_escaping.json"),
    ] {
        let v: Value = serde_json::from_str(raw)?;
        assert_eq!(
            canonicalize(&v["object"])?,
            v["canonical"].as_str().unwrap_or_default().as_bytes()
        );
    }
    for raw in ["-0", "1.0", "2e0", "9007199254740992", "-9007199254740992"] {
        assert!(canonicalize(&serde_json::from_str(raw)?).is_err());
    }
    let mut deep = Value::Null;
    for _ in 0..128 {
        deep = Value::Array(vec![deep]);
    }
    assert!(canonicalize(&deep).is_ok());
    assert!(canonicalize(&Value::Array(vec![deep])).is_err());
    Ok(())
}

#[derive(serde::Deserialize)]
struct IssuerVector<T> {
    seed_byte: u8,
    object: T,
    preimage_b64: String,
    canonical_b64: String,
    digest: String,
    action: Option<Value>,
}

impl<T: serde::Serialize> IssuerVector<T> {
    fn check(&self, preimage: &[u8], signature: &str) -> Result<()> {
        assert_eq!(preimage, STANDARD.decode(&self.preimage_b64)?);
        assert_eq!(
            canonicalize(&serde_json::to_value(&self.object)?)?,
            STANDARD.decode(&self.canonical_b64)?
        );
        assert_eq!(digest(&self.object)?, self.digest);
        let issuer = SigningKey::from_bytes(&[self.seed_byte; 32]).verifying_key();
        issuer.verify_strict(
            preimage,
            &Signature::from_slice(&STANDARD.decode(signature)?)?,
        )?;
        Ok(())
    }
}

#[test]
fn grant_matches_issuer_vector() -> Result<()> {
    let grant: IssuerVector<Grant> = serde_json::from_str(include_str!("vectors/grant_v1.json"))?;
    grant.check(&grant.object.preimage()?, &grant.object.signature_b64)
}

#[test]
fn approval_matches_issuer_vector_and_binds_action_and_grant() -> Result<()> {
    let approval: IssuerVector<Approval> =
        serde_json::from_str(include_str!("vectors/approval_v1.json"))?;
    let grant: IssuerVector<Grant> = serde_json::from_str(include_str!("vectors/grant_v1.json"))?;
    approval.check(&approval.object.preimage()?, &approval.object.signature_b64)?;
    assert_eq!(approval.object.grant_sha256, digest(&grant.object)?);
    let action = approval
        .action
        .ok_or_else(|| anyhow::anyhow!("missing action vector"))?;
    assert_eq!(approval.object.action_digest, digest(&action)?);
    Ok(())
}

#[test]
fn checkpoints_reject_signed_prefixes_and_wrong_sessions() -> Result<()> {
    let issuer = SigningKey::from_bytes(&[1; 32]).verifying_key();
    let trust = Trust::Issuer(&issuer);
    let records = chain()?;
    let full = serde_json::to_vec(&records)?;
    let prefix = serde_json::to_vec(&records[..2])?;
    let head = verify_ledger_chain(&full, trust, None)?;
    for options in [
        VerificationOptions {
            min_seq: Some(head.receipt_seq),
            ..Default::default()
        },
        VerificationOptions {
            expected_head_sha256: Some(head.head_digest.clone()),
            ..Default::default()
        },
    ] {
        assert_eq!(
            verify_ledger_chain_with_options(&full, trust, None, &options)?,
            head
        );
        assert!(verify_ledger_chain_with_options(&prefix, trust, None, &options).is_err());
    }
    let mut options = VerificationOptions {
        expected_ledger_id: Some(head.ledger_id.clone()),
        min_seq: Some(1),
        ..Default::default()
    };
    assert_eq!(
        verify_ledger_chain_with_options(&full, trust, None, &options)?,
        head
    );
    options.expected_ledger_id = Some("wrong-ledger".into());
    assert!(verify_ledger_chain_with_options(&full, trust, None, &options).is_err());
    let required = VerificationOptions {
        require_attestation: true,
        ..Default::default()
    };
    assert!(verify_ledger_chain_with_options(&full, trust, None, &required).is_err());
    Ok(())
}

#[test]
fn signed_records_match_every_vector_byte() -> Result<()> {
    let vectors: Vec<Value> = serde_json::from_str(LEDGER)?;
    let records = chain()?;
    let signer = SigningKey::from_bytes(&[2; 32]);
    for (i, v) in vectors.iter().enumerate() {
        let raw = &records[i];
        let (preimage, value) = if i == 0 {
            let g: GenesisRecordV1 = serde_json::from_value(raw.clone())?;
            (g.preimage()?, serde_json::to_value(g)?)
        } else {
            let r: ReceiptRecordV1 = serde_json::from_value(raw.clone())?;
            (r.preimage()?, serde_json::to_value(r)?)
        };
        assert_eq!(STANDARD.encode(&preimage), v["preimage_b64"]);
        assert_eq!(STANDARD.encode(canonicalize(&value)?), v["canonical_b64"]);
        assert_eq!(
            STANDARD.encode(signer.sign(&preimage).to_bytes()),
            raw["signature_b64"]
        );
        assert_eq!(digest(&value)?, v["digest"]);
    }
    let issuer = SigningKey::from_bytes(&[1; 32]).verifying_key();
    let trust = Trust::Issuer(&issuer);
    let head = verify_ledger_chain(&serde_json::to_vec(&records)?, trust, None)?;
    assert_eq!(head.head_digest, vectors[2]["digest"]);
    assert_eq!(head.receipt_seq, 2);
    assert!(head.uncertain.is_empty());
    let pending = verify_ledger_chain(&serde_json::to_vec(&records[..2])?, trust, None)?;
    assert!(pending.uncertain.contains("call-1"));
    Ok(())
}

#[test]
fn rejects_tampering_even_when_session_resigns_bad_links() -> Result<()> {
    let issuer = SigningKey::from_bytes(&[1; 32]).verifying_key();
    let trust = Trust::Issuer(&issuer);
    let key = SigningKey::from_bytes(&[2; 32]);
    for (i, field, value) in [
        (
            0,
            "session_pubkey_b64",
            json!(STANDARD.encode(issuer.as_bytes())),
        ),
        (0, "audience_sha256", json!(digest(&0)?)),
        (0, "attestation_ref", json!("substituted")),
        (1, "prev_receipt_sha256", json!(digest(&0)?)),
        (1, "seq", json!(2)),
        (1, "ledger_id", json!("different")),
        (1, "outcome", json!("executed")),
    ] {
        let mut records = chain()?;
        records[i][field] = value;
        assert!(
            verify_ledger_chain(&serde_json::to_vec(&records)?, trust, None).is_err(),
            "{field}"
        );
        if field != "attestation_ref" {
            let bytes = if i == 0 {
                serde_json::from_value::<GenesisRecordV1>(records[i].clone())?.preimage()?
            } else {
                serde_json::from_value::<ReceiptRecordV1>(records[i].clone())?.preimage()?
            };
            records[i]["signature_b64"] = json!(STANDARD.encode(key.sign(&bytes).to_bytes()));
            assert!(
                verify_ledger_chain(&serde_json::to_vec(&records[..=i])?, trust, None).is_err(),
                "{field}"
            );
        }
    }
    Ok(())
}

#[test]
fn strict_wire_and_trust_modes() -> Result<()> {
    let issuer = SigningKey::from_bytes(&[1; 32]).verifying_key();
    let trust = Trust::Issuer(&issuer);
    let bytes = serde_json::to_string(&chain()?)?;
    assert!(verify_ledger_chain(bytes.as_bytes(), Trust::UnanchoredReadonly, None).is_err());
    assert!(
        verify_ledger_chain(
            bytes.as_bytes(),
            Trust::Issuer(&SigningKey::from_bytes(&[3; 32]).verifying_key()),
            None
        )
        .is_err()
    );
    for malformed in [
        bytes.replace("\"seq\":0", r#""seq":0,"s\u0065q":0"#),
        bytes.replace("\"grant_id\":", r#""grant_id":"g1","grant_id":"#),
        bytes.replace("\"attestation_ref\":null,", ""),
        bytes.replace("\"seq\":0", "\"seq\":-0"),
        bytes.replace("\"seq\":0", "\"seq\":0.0"),
        bytes.replace("\"seq\":0", "\"extra\":0,\"seq\":0"),
    ] {
        assert_ne!(malformed, bytes);
        assert!(verify_ledger_chain(malformed.as_bytes(), trust, None).is_err());
    }
    Ok(())
}

#[test]
fn guest_binds_challenge_key_nonce_and_quote_and_closes_chain() -> Result<()> {
    let (key, session_nonce) = new_session();
    let binding = GuestAttestationBinding {
        session_pubkey: key.verifying_key().to_bytes(),
        session_nonce,
        challenge: b"operator challenge".to_vec(),
        quote_sha256: [9; 32],
    };
    let origins = ["https://example.org".into()];
    let prefixes = ["/".into()];
    let mut ledger = binding.start(
        key,
        Authority::Readonly {
            allowed_origins: &origins,
            allowed_read_path_prefixes: &prefixes,
        },
    )?;
    let event = |outcome: &str| ReceiptEvent {
        outcome: outcome.into(),
        ..ReceiptEvent::default()
    };
    assert!(ledger.append(event("intent")).is_err());
    let r = ledger.append(event("denied"))?;
    let end = ledger.append(event("session_terminated"))?;
    assert!(ledger.append(event("executed")).is_err());
    let bytes = serde_json::to_vec(&json!([ledger.genesis(), r, end]))?;
    let trust = Trust::UnanchoredReadonly;
    let head = verify_ledger_chain(&bytes, trust, Some(&binding))?;
    assert_eq!(head.receipt_seq, 2);
    assert_eq!(head.head_digest, digest(&end)?);
    let required = VerificationOptions {
        require_attestation: true,
        ..Default::default()
    };
    assert!(verify_ledger_chain_with_options(&bytes, trust, None, &required).is_err());
    assert_eq!(
        verify_ledger_chain_with_options(&bytes, trust, Some(&binding), &required)?,
        head
    );
    for i in 0..4 {
        let mut wrong = binding.clone();
        match i {
            0 => wrong.challenge.push(0),
            1 => wrong.session_nonce[0] ^= 1,
            2 => wrong.session_pubkey[0] ^= 1,
            _ => wrong.quote_sha256[0] ^= 1,
        }
        assert!(verify_ledger_chain(&bytes, trust, Some(&wrong)).is_err());
    }
    Ok(())
}

#[test]
fn issuer_ledger_rejects_replay_and_unmatched_completion() -> Result<()> {
    let records = chain()?;
    let issuer = SigningKey::from_bytes(&[1; 32]).verifying_key();
    let key = SigningKey::from_bytes(&[2; 32]);
    let binding = GuestAttestationBinding {
        session_pubkey: key.verifying_key().to_bytes(),
        session_nonce: [1; 16],
        challenge: vec![7; 32],
        quote_sha256: [8; 32],
    };
    let grant = serde_json::from_value(records[0]["grant"].clone())?;
    let mut ledger = binding.start(key, Authority::Issuer(Box::new(grant), &issuer))?;
    let intent: ReceiptRecordV1 = serde_json::from_value(records[1].clone())?;
    let event = |outcome: &str| ReceiptEvent {
        outcome: outcome.into(),
        tool_call_id: intent.tool_call_id.clone(),
        origin: intent.origin.clone(),
        action_digest: intent.action_digest.clone(),
        approval: if outcome == "intent" {
            intent.approval.clone()
        } else {
            None
        },
        ..ReceiptEvent::default()
    };
    assert!(ledger.append(event("executed")).is_err());
    let first = ledger.append(event("intent"))?;
    assert!(ledger.append(event("intent")).is_err());
    let last = ledger.append(event("executed"))?;
    assert!(ledger.append(event("aborted")).is_err());
    let bytes = serde_json::to_vec(&json!([ledger.genesis(), first, last]))?;
    let head = verify_ledger_chain(&bytes, Trust::Issuer(&issuer), Some(&binding))?;
    assert_eq!(head.receipt_seq, 2);
    assert!(head.uncertain.is_empty());
    Ok(())
}
