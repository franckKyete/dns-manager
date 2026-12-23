# Research: systemd-resolved Host Resolver Integration

- **Ticket**: Issue #26 ("Research systemd-resolved host resolver integration")
- **Decision**: ADR-0009
- **Status**: Complete; corrected 2026-12-23

The original research covered only the per-link D-Bus interface. ADR-0009 adopts DNS delegate files instead, so findings 1 to 4 and 6 are kept as the reasons for rejecting the per-link approach. Findings 5, 8, and 9 still apply.

## DNS delegate files (adopted)

Sources: `systemd.dns-delegate(5)`, and `src/resolve/resolved-dns-delegate.c`, `resolved-manager.c`, `resolved-dns-scope.c`, `resolved-resolv-conf.c`, and the `conf-files.c` helper at systemd v262.2. Read from source and manual, not tested on a running system.

- Since version 258, resolved reads `*.dns-delegate` files from `dns-delegate.d` under `/etc/systemd`, `/run/systemd`, `/usr/local/lib/systemd`, and `/usr/lib/systemd`. Each file maps domains to DNS servers.
- A delegate has its own lookup scope with no link, so the loopback restriction in finding 2 does not apply.
- The scope with the longest matching domain suffix wins, so `~myapp.test` beats a VPN's `~.`.
- A delegate is not a default route unless `DefaultRoute=` says so. Servers without a default route are left out of `/run/systemd/resolve/resolv.conf`, so that file is a loop-free source of real upstream servers.
- Reloading the unit re-reads all delegates and flushes the DNS caches.
- File enumeration follows symlinks with no ownership check visible in the source.

## Per-link D-Bus settings (rejected)

Sources: `src/resolve/resolved-bus.c`, `resolved-link-bus.c`, `resolved-link.c`, `resolved-dns-server.c` (systemd main), and `/usr/share/polkit-1/actions/org.freedesktop.resolve1.policy` on systemd 261.2 (Arch).

### 1. The mechanism is narrow and exists

`org.freedesktop.resolve1.Manager` carries the legacy composite calls; the `Link` interface carries the per-link ones.

```
SetLinkDNS(i ifindex, a(iay) addresses)
SetLinkDomains(i ifindex, a(sb) domains)        # b = routing-only
SetLinkDefaultRoute(i ifindex, b enable)
RevertLink(i ifindex)
```

`resolvectl dns <link> 127.0.0.1` and `resolvectl domain <link> '~zone'` are thin wrappers over these. Routing-only domains are the `~` form, matching FR-43.

### 2. The loopback interface cannot be used

`link_relevant()` in `resolved-link.c` returns false for `IFF_LOOPBACK` ("A link is relevant if: it isn't a loopback device"). A link's unicast DNS scope is only created when it is relevant. Configuring `lo` therefore compiles and passes back cleanly, but **resolved never queries it**.

The settings must go on the non-loopback link that owns the Advertised Address. That ties the host-resolver state to the address selector's output, and is why FR-43's "re-applies when links change" is load-bearing rather than defensive.

### 3. The setters replace, they do not merge

Both `link_set_dns_servers()` and `link_set_search_domains()` mark every existing entry then add the new list. Sending `[127.0.0.1]` wipes the DHCP-provided servers for that link; sending `~zone` wipes its search domains.

Consequences:

- Applying requires read → merge → write, preserving the link's existing servers and domains.
- `RevertLink` is too blunt for teardown: `link_revert_settings()` calls `link_flush_settings()`, which resets the default route, LLMNR, mDNS, DNSSEC, DNS servers, and search domains, not just the two fields we touched.
- Precise teardown means restoring exactly the values read before the first apply.

### 4. Every mutation is polkit-gated, and a daemon is at the worst tier

All resolve1 actions ship as:

```
<allow_any>auth_admin</allow_any>
<allow_inactive>auth_admin</allow_inactive>
<allow_active>auth_admin_keep</allow_active>
```

A system service has no session, so `allow_inactive` applies: **authentication required, non-interactive, therefore denied**. The daemon needs an ES5 polkit rule of the same shape as the systemd one in `polkit-systemd-dbus-rust.md`, for:

- `org.freedesktop.resolve1.set-dns-servers`
- `org.freedesktop.resolve1.set-domains`

`set-default-route` is not needed (we never make the link the default route). `revert` is only needed if teardown chooses `RevertLink`, which finding 3 argues against.

### 5. `127.0.0.1` is a legal upstream

`resolved-dns-server.c` silently filters exactly `0.0.0.0`, `127.0.0.53`, and `127.0.0.54` ("our own stub DNS listener"). `127.0.0.1` passes, so pointing the link at the local dnsmasq is supported.

### 6. Persistence is partial and must not be relied on

`link_save_user()` writes to `/run/systemd/resolve/netif/<ifindex>` and `link_load_user()` reads it back — but skips entirely when `l->is_managed` ("if the device is managed, then networkd is our configuration source, not the bus API"). So:

- networkd-managed link → settings are not reloaded after a resolved restart;
- NetworkManager-managed link → they survive a restart but not a reboot;
- either way the file is keyed by ifindex, which changes across reboots.

Re-application therefore cannot be conditional. Trigger on `NameOwnerChanged` for `org.freedesktop.resolve1`, on netlink link events, and on the existing 60 s audit, and treat persistence as an optimisation only.

### 7. Verification is cheap

Read back `Manager.Domains` (`a(isb)`) and `Link.DNS`, or resolve a probe name and confirm it answers with the Advertised Address. Reading back is enough to detect a wiped or reordered config.

### 8. Without resolved, per-domain routing is impossible

`/etc/resolv.conf` has no routing-domain concept. The only way to make managed zones work without resolved is to point *all* DNS at `127.0.0.1`, which is a global change. FR-44's "only edits the system resolver file if the administrator opts in" should be read, and documented, as a global opt-in — not a targeted one.

### 9. mDNS shadowing is observable

`/etc/nsswitch.conf` `hosts:` line containing `mdns_minimal` or `mdns4_minimal` (nss-mdns), especially with `[NOTFOUND=return]`, intercepts `.local` before DNS. resolved's own switch is visible as `Manager.MulticastDNS` and per-link `resolvectl mdns <link>`. Both are reportable without privilege.

### 10. A forwarding loop is reachable through `inherit`

If dnsmasq's upstreams are `inherit`, it reads `/etc/resolv.conf` → `127.0.0.53` → resolved → the link's servers, which after this change include `127.0.0.1` → dnsmasq. The M1 renderer always writes `no-resolv`, which makes `upstreams = "inherit"` self-contradictory today. ADR-0009 resolves this by reading the real upstream servers instead.
