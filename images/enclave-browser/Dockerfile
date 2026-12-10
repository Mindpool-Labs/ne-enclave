# SPDX-FileCopyrightText: 2026 Mindpool, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Reproducible Debian stable packaged Chromium rootfs profile (`enclave-browser`).
# Built exclusively from public upstream Debian packages and the Apache-2.0
# `ne-browser-guest` binary; zero private inputs or pre-provisioned credentials.

FROM debian:bookworm-slim AS rootfs

ARG DEBIAN_FRONTEND=noninteractive
ARG CHROMIUM_PKG=chromium

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ${CHROMIUM_PKG} \
       ca-certificates \
       libnss3-tools \
       fonts-liberation \
       fonts-dejavu-core \
       dumb-init \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin ne-browser \
    && mkdir -p /run/ne-browser/profile /etc/chromium/policies/managed \
    && chown -R ne-browser:ne-browser /run/ne-browser

# Managed Chromium policy: unconditionally disable downloads, extensions, sync, and autofill.
RUN printf '%s\n' \
    '{' \
    '  "DownloadRestrictions": 3,' \
    '  "ExtensionInstallBlocklist": ["*"],' \
    '  "SyncDisabled": true,' \
    '  "PasswordManagerEnabled": false,' \
    '  "AutofillAddressEnabled": false,' \
    '  "AutofillCreditCardEnabled": false,' \
    '  "DefaultPopupsSetting": 2,' \
    '  "DeveloperToolsAvailability": 2' \
    '}' > /etc/chromium/policies/managed/enclave-policy.json \
    && chmod 0444 /etc/chromium/policies/managed/enclave-policy.json

# Preserve Debian/Chromium copyright & redistribution notices in the rootfs image.
RUN mkdir -p /usr/share/doc/enclave-browser \
    && cp /usr/share/doc/chromium/copyright /usr/share/doc/enclave-browser/chromium-copyright.txt

USER ne-browser
ENTRYPOINT ["/usr/bin/dumb-init", "--"]
