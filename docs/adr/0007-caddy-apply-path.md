# Caddy Apply Path through systemd

## Context

The daemon must apply generated Caddy configuration on a stock Arch install, where `/run/caddy/admin.socket` is accessible only to the `caddy` user and the daemon runs unprivileged. Earlier research assumed `POST /load` over that socket and an atomic directory symlink swap. Arch's `caddy.service` already runs `caddy reload` as `caddy` in its `ExecReload`, so a systemd reload job performs the operation the daemon cannot perform itself.

## Decision

1. **Apply path.** The daemon calls `ReloadOrRestartUnit("caddy.service", "replace")` through the same `UnitController` used for dnsmasq: reload when active, start when not. It never uses Caddy's admin socket.
2. **Artifact location.** `/etc/caddy/dns-manager/`, owned `dns-manager:dns-manager` with mode `0755`, holds the live `dns-manager.caddy` (`0644`), `.prev/` as last known good, and `.staging/`. Bootstrap appends one line to `/etc/caddy/Caddyfile` between marker comments:

   ```
   import /etc/caddy/dns-manager/*.caddy
   ```

   The `*.caddy` filter hides `.prev/` and `.staging/`. An import glob that matches nothing only warns, so the line may exist before the first file does. For Caddy, the daemon's unit gains `ReadWritePaths=/etc/caddy/dns-manager` and nothing else under `/etc`.
3. **Swap.** Write to `.staging/`, validate, then `rename` over the live file, keeping the previous content in `.prev/`. There is no directory symlink swap: `caddy reload` re-adapts a single Caddyfile, so a directory pointer adds setup without adding safety.
4. **Validation.** Copy the live Caddyfile to `/var/lib/dns-manager/caddy/validate/Caddyfile`, point its dns-manager import line at the staged file, and run `caddy validate --config` on the copy. This checks the whole configuration, including conflicts with the user's own sites, before the candidate reaches its live path.
5. **Failure handling.**
   - Validation fails: no swap, report `ApplyFailed`, leave the live content untouched.
   - The reload job fails, whatever the cause (a port conflict, another broken file, out of memory): restore `.prev/`, reload again, emit `rolled-back` and a warning naming the underlying error, and let the 60-second audit retry with backoff.
   - The second reload also fails: restart the unit once and emit an error.

   Disk and running configuration are never knowingly left different.
6. **Ownership boundary.** The daemon writes only inside `/etc/caddy/dns-manager/` and its own state directory. `bootstrap` owns the Caddyfile edit, validates the whole file after appending, and reverts on failure. `teardown` removes the line and the directory.

## Considered Options

- **Group access to the admin socket:** gives the daemon full, unauthenticated control of Caddy.
- **A root-owned helper doing `POST /load`:** adds a second privilege boundary for no gain over `ExecReload`.
- **An operator-exposed TCP admin endpoint:** the exposure Arch's packaged Caddyfile warns against.

## Consequences

- This supersedes the `POST /load` and symlink-swap recommendations in `docs/research/caddy-route-management-rust.md`. Its imported-sites approach still stands.
- Relative imports in the user's Caddyfile would resolve from the validation copy's directory, so they are unsupported and reported by `doctor`.
- The `doctor` check for the Caddy admin binding becomes a check that the import is present: the marker line exists, the directory holds at least one `*.caddy` file, and the live file parses.
- The CA export helper from ADR-0006 remains the only component that uses Caddy's admin socket.
