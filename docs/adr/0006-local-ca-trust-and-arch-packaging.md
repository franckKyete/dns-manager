# Local CA Trust Provisioning and Arch Packaging

## Context

`dns-manager` must discover Caddy's local root CA, serve only its public certificate at `ca.<zone>` for on-boarding, install trust into the Arch system store and per-user browser NSS databases, and ship as an Arch package. On Arch, Caddy stores its CA under `/var/lib/caddy/pki/authorities/local/` with `0700/0600` permissions, and its admin socket is `0750 caddy:caddy` with mode `0200`. The unprivileged `dns-manager` user can use neither, and opening the admin socket would grant full unauthenticated Caddy control. Trust installation is inherently privileged, and Firefox on Linux does not consume the system store.

## Decision

1. **Privilege-separated CA export.** A small root-only `dns-manager-ca-export` binary, run by a oneshot systemd unit, reads only Caddy's public `root.crt` (never `root.key` or the intermediate key), writes `/var/lib/dns-manager/public/root.crt` and a fingerprint file, and exits. The daemon reads only that public copy. The unit is triggered by a path unit watching Caddy's root certificate and by a boot/safety timer, so the daemon never needs Caddy admin access and no polkit verb is added.
2. **On-demand CA provisioning.** If `root.crt` is absent, the export helper performs a single fixed `GET /pki/ca/local` over Caddy's admin socket, which provisions the default CA as a documented side effect, then copies the public certificate. The helper has a fixed ExecStart and no user-controlled input.
3. **Serving at `ca.<zone>`.** Each managed zone gets a reserved HTTP-only site block that serves `/root.crt` (explicit `application/x-x509-ca-cert` and attachment filename) and `/` with a small HTML page showing the SHA-256 fingerprint and download link. Only the public certificate is served; the daemon writes `root.crt` and `fingerprint.txt` to a world-readable public directory.
4. **Trust installation is CLI-side and explicit.** `sudo dns-manager trust install --system` copies the anchor to `/etc/ca-certificates/trust-source/anchors/dns-manager-root.crt` and runs `update-ca-trust extract`; `dns-manager trust install --browsers` runs as the invoking user and installs into the Chromium NSS DB (`~/.local/share/pki/nssdb`, falling back to `~/.pki/nssdb`) and Firefox profiles discovered via `profiles.ini` (legacy and XDG roots) with `certutil -t "C,,"`. The daemon never writes trust stores.
5. **Rotation and teardown.** A root certificate change is detected by fingerprint, re-rendered through the normal reconcile pipeline, and surfaced as a warning; anchors are not silently replaced. Teardown removes only anchors and NSS entries matching the managed nickname/fingerprint.
6. **Packaging.** The PKGBUILD builds from source with Cargo, installs under `/usr` and `/etc`, ships sysusers, minimal tmpfiles, the daemon unit, the helper unit/path/timer, the polkit rule, default TOML config, completions, and man pages. It does not enable services; the post-install message directs the user to `sudo dns-manager bootstrap`. Project license is dual MIT OR Apache-2.0.

## Consequences

- The daemon remains unprivileged and never reads CA private keys or Caddy's admin socket.
- First-run trust needs an explicit root command for the system store and a per-user command for browsers; this is documented and surfaced by `trust status`/`doctor`.
- The exported public directory must be traversable by the `caddy` user (`/var/lib/dns-manager` 0751, `public/` 0755, files 0644), so the state directory mode is intentionally not fully private at the directory level; state and backup files remain 0600.
- Status page and firewall helper are implementation details of Milestone 5, not decisions held by this ADR.
