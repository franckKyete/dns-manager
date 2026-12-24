# Core Architecture Choices for v1

## Context
`dns-manager` is a local names daemon for Arch Linux that automatically manages dnsmasq and Caddy configurations as local IP addresses change. To build out Milestones 1 through 5, core language runtime, privilege boundaries, DNS integration, and persistence mechanisms need clear, locked decisions.

## Decision
1. **Language & Runtime**: Rust (tokio, rtnetlink, zbus). A single static binary with strict memory safety and minimal resident memory footprint.
2. **Privilege Model**: Dedicated unprivileged system user (`dns-manager`) with narrow polkit rules allowing unit control (`reload`/`restart`) of `dnsmasq.service` and `caddy.service`, plus `reload` only of `systemd-resolved.service` (ADR-0009). No root execution.
3. **DNS Serving Backend**: dnsmasq integration via generated drop-in configuration files, validated before atomic swap and service restart/reload. The drop-in lives in `/etc/dnsmasq.d/dns-manager/`, owned by the daemon and included by one `conf-dir` line that bootstrap adds to `/etc/dnsmasq.conf`. For dnsmasq, the daemon's unit gets `ReadWritePaths=/etc/dnsmasq.d/dns-manager` and nothing else under `/etc`.
4. **State Store & Persistence**: Atomic flat file (JSON/YAML with write-temp, fsync, and atomic rename) under the daemon's state directory.
5. **Project & Daemon Identity**: Named `dns-manager` across binary, service unit, and CLI.

## Accepted risk
The unprivileged user limits mistakes, not an attacker. dnsmasq starts as root and runs `conf-script` and `dhcp-script` lines from the drop-in, which the daemon's user owns, and that user may restart dnsmasq. So control of the `dns-manager` user means root. The daemon never writes such a line. We accept this for now and remove it before packaging (Milestone 5): #44.
