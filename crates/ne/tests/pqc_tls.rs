// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Check TLS provider selection in a fresh CLI process.
#![forbid(unsafe_code)]
#![cfg(feature = "pqc-tls")]

use std::process::Command;

#[test]
fn https_client_initializes_provider_before_connecting() -> std::io::Result<()> {
    // Start a fresh process so another test cannot install the provider.
    let output = Command::new(env!("CARGO_BIN_EXE_nee"))
        .args([
            "runtime",
            "capabilities",
            "--endpoint",
            "https://127.0.0.1:0",
        ])
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("connecting to Enclave API"), "{stderr}");
    Ok(())
}
