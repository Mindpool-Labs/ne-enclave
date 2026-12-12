# `enclave-browser` Rootfs Profile

Reproducible rootfs profile for isolated headless Chromium execution inside a
NeuronEdge Enclave Standard Tier Firecracker microVM.

## Provenance & Supply Chain

- **Base packages:** Debian `bookworm-slim` packaged `chromium`, `libnss3-tools`,
  `ca-certificates`, and deterministic fonts (`fonts-liberation`, `fonts-dejavu-core`).
- **Guest daemon:** `ne-browser-guest` (Apache-2.0, `#![forbid(unsafe_code)]`),
  supervising Chromium strictly via `--remote-debugging-pipe` with native
  sandboxing enabled and zero TCP DevTools listener.
- **Managed policy:** `/etc/chromium/policies/managed/enclave-policy.json`
  unconditionally disables downloads (`DownloadRestrictions: 3`), extensions,
  sync, password manager, autofill, popups, and DevTools UI.
- **Ephemeral state:** Chromium runs with `--user-data-dir=/run/ne-browser/profile`
  on a size-capped `tmpfs` mount destroyed on microVM teardown.
- **Redistribution & SBOM:** Release builds pin the final ext4/dm-verity image by
  SHA-256 digest, attach a CycloneDX SBOM, and include Debian/Chromium copyright
  notices (`/usr/share/doc/enclave-browser/chromium-copyright.txt`).
