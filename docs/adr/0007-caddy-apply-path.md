# Caddy Apply Path through systemd

## Context

The daemon must apply generated Caddy configuration on a stock Arch install, where `/run/caddy/admin.socket` is accessible only to the `caddy` user and the daemon runs unprivileged. Earlier research assumed `POST /load` over that socket and an atomic directory symlink swap. Arch's `caddy.service` already runs `caddy reload` as `caddy` in its `ExecReload`, so a systemd reload job performs the operation the daemon cannot perform itself.

## Decision

1. **Apply path.** The daemon calls `ReloadOrRestartUnit("caddy.service", "replace")` through the same `UnitController` used for dnsmasq: reload when active, start when not. It never uses Caddy's admin socket.
2. **Artifact location.** `/etc/caddy/dns-manager/`, owned `dns-manager:dns-manager` with mode `0755`, holds the live `dns-manager.caddy` (`0644`), `.prev/` as last known good, and `.staging/`. Bootstrap appends one line to `/etc/caddy/Caddyfile`, with its marker as a comment on the same line:

   ```
   import /etc/caddy/dns-manager/*.caddy # managed by dns-manager
   ```

   The `*.caddy` filter hides `.prev/` and `.staging/`. An import glob that matches nothing only warns, so the line may exist before the first file does. For Caddy, the daemon's unit gains `ReadWritePaths=/etc/caddy/dns-manager` and nothing else under `/etc`.
3. **Swap.** Write to `.staging/`, check, then `rename` over the live file, keeping the previous content in `.prev/`. There is no directory symlink swap: `caddy reload` re-adapts a single Caddyfile, so a directory pointer adds setup without adding safety.
4. **Check before the swap.** Copy the live Caddyfile to `/var/lib/dns-manager/caddy/check/Caddyfile`, point its dns-manager import line at the staged file, and run `caddy adapt` on the copy. This finds syntax errors and duplicate sites, also those between a Route and the user's own sites. Everything else is left to Caddy's reload, which refuses a configuration it cannot run and keeps the old one.

   The same copy without the import line is the baseline. If the baseline fails too, the cause is not a Route: a mistake of the user, a variable that only `caddy.service` has, a relative import, or a file the daemon cannot read. The daemon then skips the check, lets the reload decide, and says in the error that the Caddyfile is the likely cause.
5. **Isolating a Route.** All Routes are in the one live file. A Route that cannot be served is left out when the file is rendered, and reported as failed with the reason. The other Routes are applied.
   - *Name collision.* The user's site wins. The adapted baseline lists the hosts the user already serves. Registering such a name fails with the new code `site-conflict` (exit category 3), which has no override. If the site is added later, the Route is left out, and every audit looks at it again. A user's own `*.<zone>` site replaces the page for unknown names in that Zone, with a warning; exact Routes keep working. Without a usable baseline, collisions are not known in advance: one makes the reload fail and holds back all Route changes until it is resolved.
   - *Any other reason.* If the check fails, each Route that is new or changed since the last good file is checked alone, and if that does not explain the failure, each of the others. A bad one is left out until it changes or the daemon restarts.
6. **Failed reload.** Whatever the cause (a port conflict, a broken file of the user, out of memory), restore `.prev/`, reload again, emit `rolled-back` and a warning naming the underlying error, and let the audit retry with backoff. No Route is singled out. If the second reload fails too, emit an error and leave Caddy alone: it keeps serving the last configuration it accepted.

   The daemon never restarts a running Caddy. A restart stops it first, so a mistake in the user's Caddyfile would take every site down. A stopped Caddy is still started, but not over and over. Arch's `caddy.service` sets `StartLimitIntervalSec=14400` and `StartLimitBurst=10` (seen in the unit of the Arch package as quoted in the [Caddy forum, thread 17168](https://caddy.community/t/understanding-accessible-paths-via-systemd-service-on-arch-linux/17168), and in the AUR units), and counts every start, failed ones included. With a broken Caddyfile or a taken port, the retries of §6 used these up within minutes, after which systemd refused the administrator too, for 4 hours, until `systemctl reset-failed caddy`. So:

   - After a start that failed, Caddy is not started again while neither the Caddyfile nor the Caddy file changed. It is tried again after 1 hour, or at once on `reload`, on registering a failed Route again, and on a `register`, `unregister`, `zone add` or `zone remove` that changes something; other requests do not, and none does past the bound below.
   - The rollback of a run gets a start of its own if Caddy has not failed to start with the previous files, so that a bad new file does not keep Caddy down. What failed is remembered for each pair of files, and the rollback never tries one of them again, so the retries do not take turns between the two.
   - Whatever the reason, the daemon starts Caddy at most 6 times in 4 hours, which leaves 4 to the boot and the administrator.
   - What was started is kept in `/var/lib/dns-manager/caddy/starts.json`, so that a restart of the daemon does not forget it. Caddy seen to run clears the failure.

   The daemon's unit has `Wants=caddy.service`, so starting or restarting the daemon can make systemd start Caddy too. That start is not counted by the daemon, though systemd counts it.

   Only the Caddyfile itself is compared, not the files that it imports: after a repair in one of those, `reload` or the next hour tries again.
7. **Ownership boundary.** The daemon writes only inside `/etc/caddy/dns-manager/` and its own state directory. `bootstrap` owns the Caddyfile edit. It checks the new file with `caddy adapt` and a sample site before the file goes live, because a Caddyfile that holds a single site without braces only breaks once the first Route is imported. It never runs `caddy validate` as root, which could leave log files behind that Caddy cannot write to. `teardown` removes the line and the directory.

## Considered Options

- **Group access to the admin socket:** gives the daemon full, unauthenticated control of Caddy.
- **A root-owned helper doing `POST /load`:** adds a second privilege boundary for no gain over `ExecReload`.
- **An operator-exposed TCP admin endpoint:** the exposure Arch's packaged Caddyfile warns against.
- **`caddy validate` as the check:** it also loads certificates and opens log files. As the daemon's user it fails on sites that Caddy itself runs without a problem, and one of them would block every Route change.
- **One file per Route:** several files cannot be replaced in one step, and leaving a Route out at render time isolates it just as well.
- **Restarting Caddy when the rollback fails:** turns a typo in the user's Caddyfile into an outage.

## Consequences

- This supersedes the `POST /load` and symlink-swap recommendations in `docs/research/caddy-route-management-rust.md`. Its imported-sites approach still stands.
- This replaces FR-31's file per Route, FR-32's check with `caddy validate`, and FR-38's fallback to a restart.
- Relative imports in the user's Caddyfile resolve from the copy's directory, so such a Caddyfile cannot be checked. `doctor` reports them.
- **Accepted risk:** whoever takes over the daemon's user can make Caddy publish any file that Caddy can read, including the private key of its certificate authority. The daemon never renders such a configuration. This follows from the file permissions and was not tested.
- The `doctor` check for the Caddy admin binding becomes a check that the import is present: the marker line exists, the directory holds at least one `*.caddy` file, and the live file parses.
- The CA export helper from ADR-0006 remains the only component that uses Caddy's admin socket.
