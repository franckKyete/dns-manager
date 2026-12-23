# Netlink Address Selection and Network Resilience Policy

## Context
`dns-manager` must continuously detect the machine's primary LAN IP address as physical interfaces, Wi-Fi connections, VPNs, or sleep/resume cycles occur. We need reliable address selection that keeps LAN hostnames reachable without serving VPN tunnel addresses, avoids interface flapping storms, and gracefully handles sleep/resume.

## Decision
1. **Interface Filtering (Hybrid Model)**:
   - Kernel netlink link inspection (`rtnetlink` / `IFLA_LINKINFO` -> `IFLA_INFO_KIND`) to identify virtual types (`veth`, `bridge`, `wireguard`, `tun`, `tap`).
   - Default configurable exclusion globs in configuration: `exclude_interfaces = ["docker*", "veth*", "br-*", "virbr*", "wg*", "tun*", "tailscale*", "zt*"]`.
   - Optional `include_interfaces` whitelist override.
2. **Address Selection Priority**:
   - `1`: Explicit configuration override (`advertised_address` or `advertised_interface`).
   - `2`: Primary IPv4 address of the physical interface carrying the default route (ignoring tunnel interfaces even if a VPN client routes all traffic through a tunnel).
   - `3`: First private IPv4 address (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) on any active physical interface with carrier.
   - `4`: Loopback (`127.0.0.1`), transitioning the daemon into degraded offline mode.
   - Tentative (`IFA_F_TENTATIVE`) and deprecated (`IFA_F_DEPRECATED`) addresses are ignored until settled.
3. **Configurable Debounce & Anti-Flapping**:
   - Quiet window: Configurable `debounce_interval` (default 2s, hard cap 10s).
   - Anti-flapping: Configurable `min_apply_interval` (default 5s) between DNS re-renders.
4. **Sleep/Resume & Safety Net**:
   - Subscribe to `org.freedesktop.login1.Manager.PrepareForSleep` over system D-Bus via `zbus`.
   - On sleep: pause active polling and flush in-flight operations.
   - On resume: trigger full network snapshot 3 seconds after resume to allow physical and Wi-Fi links to settle.
   - A 30-second periodic safety poll verifies kernel snapshots against applied state in case netlink events were dropped.
