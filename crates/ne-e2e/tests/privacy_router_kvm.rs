// SPDX-FileCopyrightText: 2026 Mindpool, Inc.
// SPDX-FileCopyrightText: 2026 Infrastacks LLC
// SPDX-License-Identifier: Apache-2.0

//! Run the same privacy policy over loopback and from a Firecracker guest.
//! On a Linux KVM host, run the guest case with
//! `cargo test -p ne-e2e --test privacy_router_kvm -- --ignored`.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

// Build the router in a separate process to capture its actual stdout audit
// stream. Resolve its dependencies against a private copy of the workspace
// lockfile so the fixture needs no changes to the workspace dependency graph.
fn build_fixture(guest: bool) -> PathBuf {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let manifest = include_str!("../fixtures/privacy/Cargo.toml.in")
        .replace("@FIXTURE@", here.join("fixtures/privacy").to_str().unwrap())
        .replace(
            "@ROUTER@",
            here.join("../ne-privacy-router").to_str().unwrap(),
        );
    std::fs::write(tmp.path().join("Cargo.toml"), manifest).unwrap();
    std::fs::copy(here.join("../../Cargo.lock"), tmp.path().join("Cargo.lock")).unwrap();
    let target = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("privacy-fixture");
    for binary in ["privacy-host", "privacy-client"] {
        let mut cargo = std::process::Command::new(env!("CARGO"));
        cargo
            .args(["rustc", "--quiet", "--bin", binary, "--manifest-path"])
            .arg(tmp.path().join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target);
        if guest && binary == "privacy-client" {
            // The guest has its own userspace. Link the client statically
            // without changing how Cargo builds host tools and proc macros.
            cargo.args(["--", "-C", "target-feature=+crt-static"]);
        }
        assert!(cargo.status().unwrap().success(), "build {binary}");
    }
    target.join("debug")
}

#[tokio::test]
async fn privacy_router_loopback() {
    let bin = build_fixture(false);
    exercise(&bin, "127.0.0.1", None).await;
}

const SECRET: &str = "synthetic-host-token-5b1f";

async fn exercise(bin: &Path, ip: &str, guest: Option<&Path>) {
    for mode in ["redact", "block"] {
        let tmp = tempfile::tempdir().unwrap();
        let executable = bin.join("privacy-host");
        let mut command = if guest.is_some() {
            // Give only the router process a local npm origin. Mount propagation
            // is private, so the host resolver and other tests are unchanged.
            std::fs::write(
                tmp.path().join("hosts"),
                "127.0.0.1 localhost registry.npmjs.org\n",
            )
            .unwrap();
            let mut ns = Command::new("unshare");
            ns.args([
                "--mount",
                "--propagation",
                "private",
                "sh",
                "-ec",
                r#"mount --bind hosts /etc/hosts && exec "$@""#,
                "privacy-router",
            ])
            .arg(executable);
            ns
        } else {
            Command::new(executable)
        };
        let mut host = command
            .args([ip, mode])
            .env("NE_TEST_CREDENTIAL", SECRET)
            .current_dir(tmp.path())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(host.stdout.take().unwrap()).lines();
        let ready = tokio::time::timeout(Duration::from_secs(10), lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .expect("router startup");
        let mut args = vec![mode.to_string()];
        args.extend(ready.split_whitespace().map(String::from));
        let ca = tmp.path().join("ca.der");
        if let Some(socket) = guest {
            #[cfg(target_os = "linux")]
            kvm::run_client(socket, args, &ca).await;
            #[cfg(not(target_os = "linux"))]
            unreachable!("guest client requires Linux: {socket:?}");
        } else {
            let status = Command::new(bin.join("privacy-client"))
                .args(args)
                .arg(ca)
                .status()
                .await
                .unwrap();
            assert!(status.success(), "client failed in {mode} mode");
        }
        // All decisions and observations are written before the HTTP response.
        host.kill().await.unwrap();
        let mut events = Vec::new();
        let placeholder = format!("opaque-slot-{}", "7c4a");
        while let Some(line) = lines.next_line().await.unwrap() {
            for marker in [SECRET, placeholder.as_str(), "123-45-6789"] {
                assert!(!line.contains(marker), "sensitive value in audit stream");
            }
            events.push(serde_json::from_str::<serde_json::Value>(&line).unwrap());
        }
        verify(mode, &events, guest.is_some());
    }
}

fn verify(mode: &str, events: &[serde_json::Value], guest: bool) {
    let event = |kind: &str, path: &str| {
        events
            .iter()
            .find(|e| e["kind"] == kind && e["path"] == path)
            .unwrap_or_else(|| panic!("missing {kind} for {path} in {mode} mode"))
    };
    let redact = mode == "redact";
    let upstream: Vec<_> = events.iter().filter(|e| e["kind"] == "upstream").collect();
    assert_eq!(upstream.len(), if redact { 4 } else { 0 });
    assert!(upstream.iter().all(|e| e["leak"] == false));
    for (path, tls) in [("/pii-http", false), ("/pii-https", true)] {
        let decision = event("privacy_decision", path);
        assert_eq!(
            decision["decision"],
            if redact { "redacted" } else { "blocked" }
        );
        assert_eq!(decision["detection_count"], 1);
        if redact {
            let seen = event("upstream", path);
            assert_eq!(seen["tls"], tls);
            assert_eq!(seen["redacted"], true);
        }
    }
    if redact {
        let injected = event("upstream", "/inject");
        assert_eq!(injected["tls"], true);
        assert_eq!(injected["injected"], true);
        let rewrite = event("credential_decision", "/inject");
        assert_eq!(rewrite["rules"], serde_json::json!(["test-token"]));
        for path in ["/clear", "/wrong-port", "/wrong-host"] {
            assert_eq!(event("privacy_decision", path)["decision"], "blocked");
        }
        let denied = event("supply_chain_decision", "/left-pad");
        assert_eq!(denied["decision"], "blocked");
        assert_eq!(denied["ecosystem"], "npm");
        assert_eq!(denied["package"], "left-pad");
        assert!(denied["reason"].as_str().unwrap().contains("denylisted"));
        let allowed = event("supply_chain_decision", "/safe-package");
        assert_eq!(allowed["decision"], "allowed");
        assert_eq!(allowed["package"], "safe-package");
        assert_eq!(allowed["host"], denied["host"]);
        if guest {
            let seen = event("upstream", "/safe-package");
            assert_eq!(seen["host"], allowed["host"]);
            assert_eq!(seen["tls"], true);
        } else {
            assert_eq!(event("upstream", "/local-control")["tls"], true);
        }
    }
}

#[cfg(target_os = "linux")]
mod kvm {
    use super::*;
    use ne_protocol::guest::GuestResponse;
    use ne_supervisor::firecracker::{
        LaunchConfig, NetworkAttachment, launch, run_command_via_vsock, terminate,
        wait_for_guest_ready, write_file_via_vsock,
    };
    use ne_supervisor::network::{NetworkController, NetworkPolicy, SlotIpLayout};

    const PORT: u32 = 52;

    fn env_path(key: &str, default: &str) -> PathBuf {
        let path = std::env::var_os(key).map_or_else(|| PathBuf::from(default), PathBuf::from);
        assert!(path.is_file(), "missing {key} at {}", path.display());
        path
    }

    async fn upload(socket: &Path, name: &str, file: &Path) {
        let data = std::fs::read(file).unwrap();
        let len = data.len() as u64;
        let response = write_file_via_vsock(socket, PORT, name, data, 30_000)
            .await
            .unwrap();
        match response {
            GuestResponse::FileWritten(w) => assert_eq!(w.bytes_written, len),
            other => panic!("upload {name}: {other:?}"),
        }
    }

    async fn run(socket: &Path, cmd: &str, args: &[String]) {
        match run_command_via_vsock(socket, PORT, cmd, args, 30_000)
            .await
            .unwrap()
        {
            GuestResponse::CommandCompleted(c) => assert_eq!(c.exit_code, 0, "{cmd}: {}", c.stderr),
            other => panic!("{cmd}: {other:?}"),
        }
    }

    pub(super) async fn run_client(socket: &Path, mut args: Vec<String>, ca: &Path) {
        upload(socket, "ca.der", ca).await;
        args.push("/workspace/ca.der".into());
        run(socket, "/workspace/privacy-client", &args).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "requires /dev/kvm + firecracker + root + ip/iptables"]
    async fn privacy_router_guest_to_host() {
        if !ne_e2e::host_can_launch_firecracker() {
            eprintln!("skip: /dev/kvm missing — run on a KVM host");
            return;
        }
        let kernel = env_path("NE_E2E_KERNEL", "/var/lib/ne-enclave/vmlinux");
        let rootfs = env_path("NE_E2E_ROOTFS", "/var/lib/ne-enclave/rootfs.img");
        let firecracker_binary = env_path("NE_E2E_FIRECRACKER", "/usr/local/bin/firecracker");
        let jailer_binary = env_path("NE_E2E_JAILER", "/usr/local/bin/jailer");
        let bin = build_fixture(true);
        let elf = std::process::Command::new("readelf")
            .args(["--program-headers", "--dynamic"])
            .arg(bin.join("privacy-client"))
            .output()
            .unwrap();
        let headers = String::from_utf8_lossy(&elf.stdout);
        assert!(
            elf.status.success() && !headers.contains("INTERP") && !headers.contains("NEEDED"),
            "guest client requires a loader or shared library"
        );
        let tmp = tempfile::tempdir().unwrap();
        let (_, _, verified_images) =
            ne_e2e::resolve_managed_images(&tmp.path().join("images"), &kernel, &rootfs).await;
        let workspace_id = format!("e2e-privacy-{}", std::process::id());
        let network = NetworkController::new(
            "/usr/sbin/ip".into(),
            "/usr/sbin/iptables".into(),
            "eth0".into(),
            None,
            "1.1.1.1:53".into(),
            None,
            None,
            None,
        );
        // Use the host veth address directly. No public egress or DNS is needed.
        let slot = network
            .setup(&workspace_id, &NetworkPolicy::default())
            .await
            .unwrap();
        let ip = SlotIpLayout::for_slot(slot.slot).ip_boot_arg();
        let launched = launch(LaunchConfig {
            workspace_id,
            verified_images,
            rootfs_read_only: true,
            vcpu_count: 1,
            mem_size_mib: 128,
            guest_vsock_cid: 3,
            kernel_boot_args: format!("console=ttyS0 reboot=k panic=1 pci=off ro {ip}"),
            firecracker_binary,
            jailer_binary,
            chroot_base: tmp.path().into(),
            jailer_uid: 1000,
            jailer_gid: 1000,
            api_socket_timeout: Duration::from_secs(5),
            network: Some(NetworkAttachment {
                netns_path: format!("/var/run/netns/{}", slot.netns).into(),
                tap_name: slot.tap.clone(),
            }),
        })
        .await;
        let instance = match launched {
            Ok(instance) => instance,
            Err(error) => {
                network.teardown(slot).await.unwrap();
                panic!("launch: {error}");
            }
        };
        let socket = instance.vsock_host_socket.clone();
        let host_ip = slot.host_ip.clone();
        // Keep teardown outside the assertion task so a failed check cannot
        // leave the VM or its network namespace running.
        let result = tokio::spawn(async move {
            wait_for_guest_ready(&socket, PORT, Duration::from_secs(30))
                .await
                .unwrap();
            upload(&socket, "privacy-client", &bin.join("privacy-client")).await;
            run(
                &socket,
                "/bin/chmod",
                &["700".into(), "/workspace/privacy-client".into()],
            )
            .await;
            exercise(&bin, &host_ip, Some(&socket)).await;
        })
        .await;
        let stopped = terminate(instance, Duration::from_secs(2)).await;
        network.teardown(slot).await.unwrap();
        stopped.unwrap();
        result.unwrap();
    }
}
