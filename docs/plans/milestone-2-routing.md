# dns-manager: Milestone 2 (Routing) Implementation Plan

Status: ready for implementation
Scope source: `docs/draft/Local Names Daemon - Software Specification.md` §13, §7.1, §7.2, §7.5, §7.8, §7.14
Decisions: ADR-0001 to ADR-0012 (`docs/adr/`). An ADR wins wherever this plan or the specification differs.
Builds on: `docs/plans/milestone-1-foundation.md` and the code merged for it.

---

## 0. What decides what

| Topic | Decision |
|---|---|
| How Caddy configuration is checked, applied, and rolled back; what happens to a bad Route | ADR-0007 |
| What is stored for Routes, Zones, and ports | ADR-0008 |
| What Caddy serves: TLS, wildcard Routes, pages, access, headers, WebSockets | ADR-0010 |
| What `register` and `unregister` promise; `applied` and `state`; timing | ADR-0011 |
| Commands, allowed Upstreams, port rules, new error codes | ADR-0012 |
| Envelope, exit categories, hostname identity | ADR-0005 |

This plan does not repeat them. It says how they fit into the existing code, and settles what they leave to the implementation (marked **Plan rule**).

---

## 1. Scope

### Delivers

- The proxy subsystem: one generated Caddy file, checked, applied, proven, and rolled back through the pipeline of Milestone 1.
- The Route registry with `register`, `unregister`, `list`, and `get`, synchronous by default.
- Port reservations, runtime Zones, and `slug`.
- `bootstrap` and `teardown` for Caddy, also on hosts prepared by Milestone 1.
- Status and doctor checks for Caddy and Routes.

### Defers

| Work | Milestone |
|---|---|
| Health probes, `healthy` and `unhealthy`, garbage collection, unit watching, resolver integration | M3 |
| Bindings, `renew`, `pin`, `unpin` (refused with `unsupported` until then) | M3 and M4 |
| Hooks, `events`, rate limiting per uid | M4 |
| `custom` TLS, trust installation, content of `ca.<zone>` and `status.<zone>`, firewall helper, packaging | M5 |
| dnsmasq without root (#44) | before M5 |

---

## 2. Code layout

New or changed below `crates/`:

```
dns-manager-core/src/
  managed_file.rs                 # from dns/mod.rs: live, .prev, .staging, .unproven
  proxy/{mod,render,adapt,collisions,apply,proof}.rs
  registry/{mod,rules,upstream,ports}.rs
  domain/{upstream,slug}.rs       # typed Upstream host; slug derivation
  net/listening.rs                # ports in use, from diagnostics/port_owner.rs
  reconcile/                      # more than one subsystem, mutations, route results
  bootstrap/caddyfile.rs
dns-manager/src/
  daemon/{routes,ports,zones}.rs  # request handlers
  cli/commands/{register,unregister,list,get,port,zone,slug}.rs
```

- `registry` is pure: it takes the state, the configuration, and a request, and returns a new state or an error. It does no I/O, so every rule can be tested without a daemon.
- `reconcile/reconciler.rs` already has close to 900 lines. Mutations and route results go into modules of their own.
- No new dependency is expected. The proof request uses `hyper`, which is there already.

---

## 3. Reconciler and pipeline

Milestone 1 has the structure for several subsystems, but only one uses it. These changes come first, because everything else builds on them.

### 3.1 Several subsystems

- `SubsystemId::Proxy`, with `caddy.service` as its unit. `Subsystems.proxy` in the status.
- `DesiredState` also holds the Routes.
- **Plan rule: a change only runs the subsystems whose input it changes.** Today every accepted change asks all of them. A Route would then also disturb dnsmasq, and skip its backoff after a failure. Each lane remembers the revision at which its own input last changed. It is up to date once it has applied that revision, even if the global revision is higher.
- The minimum interval becomes a property of the subsystem: `network.min_apply_interval` for DNS (at least 5 s), and a constant 1 s for the proxy.
- A reload publishes its own event, `service-reloaded`, instead of `service-restarted`.

### 3.2 Results per Route

- A run of the proxy reports which Routes are live, at which revision, and which were left out, with the error of each.
- The Reconciler publishes this as a read model next to the status: `Routes`, keyed by hostname, with `applied`, `state`, and `error` (ADR-0011).
- `applied` is true if the live version of the Route is the stored one. After a rollback, a Route can therefore be live in its old version with `applied: false`.

### 3.3 Mutations

- `ReconcilerHandle::mutate` sends a request to the single writer. It runs the pure rules of `registry`, saves the state, and answers with the new revision. Nothing is acknowledged before it is saved.
- A request that changes nothing is not saved and gets no new revision, but the caller can still wait for `applied`.
- Waiting happens outside the writer, on the read model, so a slow Caddy does not hold up others.

---

## 4. The generated Caddy file

### 4.1 Location

```
/etc/caddy/dns-manager/            0755 dns-manager:dns-manager
├── dns-manager.caddy              0644  (live, generated)
├── .prev/dns-manager.caddy        0644  (last known good)
├── .staging/
└── .unproven
```

The same rules as for the dnsmasq drop-in, so `DropInFiles` moves to `managed_file.rs` and serves both.

### 4.2 Content

Sorted by hostname, byte-identical for equal input. This file was tried with Caddy 2.11.7, on other ports:

```caddyfile
# Generated by dns-manager. Do not edit.
http://dns-manager.invalid {
	@remote not remote_ip 127.0.0.0/8 ::1
	abort @remote
	respond "<version>"
}

# Route api.myapp.test
api.myapp.test {
	tls internal
	@public not remote_ip private_ranges
	abort @public
	reverse_proxy http://localhost:3005 {
		header_up Host {host}
		stream_close_delay 1h
	}
	handle_errors 502 503 504 {
		header Content-Type "text/html; charset=utf-8"
		respond "<page>"
	}
}

# Zone myapp.test
myapp.test, *.myapp.test {
	tls internal
	@public not remote_ip private_ranges
	abort @public
	respond "<page>" 404
}
```

- **Wildcard Route:** `name, *.name` as the site address.
- **Under a wildcard site of the user:** a site with an address that the user's `*.<parent>` covers adds `tls force_automate`. Caddy otherwise gets no certificate for that name and relies on the user's, and with a public authority the name did not load at all although `register` reported success (found by the integration suite).
- **`http-only` Zone:** every address gets `http://`, and there is no `tls` line.
- **Redirect:** a name served over HTTPS that a `http://*.<parent>` address of the file matches gets a site of its own, `http://<name>`, with the access rule and `redir https://{host}{uri} 308` (ADR-0010), inside `route { }` because Caddy otherwise runs `redir` before `abort`. The port is added if the Caddyfile moves `https_port`.
- **HTTPS Upstream:** `https://` in `reverse_proxy`, plus `transport http { tls_insecure_skip_verify }` for `insecure_upstream_tls`.
- **`host_header`:** replaces `{host}`.
- **Zone's own name:** left out of the Zone's site if a Route has it. The same goes for `*.<zone>` and a wildcard Route on the Zone itself.
- **Directive order:** Caddy sorts directives, and `abort` comes before `respond`. An `abort` without a matcher therefore wins over a `respond` with one.

### 4.3 The proof page

- **Plan rule:** `dns-manager.invalid` is the host of the proof page. The top-level name `invalid` is reserved, so no real site can have it.
- `<version>` is the SHA-256 of the file without the proof page. The daemon asks `127.0.0.1:80` with that `Host` header and compares the answer.
- This needs Caddy to listen on port 80 of the loopback address. A Caddyfile that changes `http_port`, or sets `default_bind` to another address, makes the proof fail. The error says so.

### 4.4 Safety

No value reaches the file as free text. Hostnames, Upstream hosts, ports, and `host_header` are parsed into types that only hold safe characters. The state file could have been edited by hand, so rendering parses them again, and leaves a Route out if that fails. A property test covers this, as for the drop-in.

---

## 5. Checking and applying

### 5.1 Steps

The pipeline of Milestone 1 stays. The proxy fills it as follows:

| Step | What the proxy does |
|---|---|
| `render` | reads the baseline, leaves out collisions, checks, isolates bad Routes, and returns the file and what was left out |
| `is_proven` | no `.unproven`, and `caddy.service` is active |
| `validate` | requires the import line, then stages the file |
| `swap`, `commit`, `restore` | as for the drop-in |
| `check_live` | nothing more: Caddy's reload is the check |
| `apply` | `reload_or_restart("caddy.service")`, which also starts a stopped Caddy, within the bound on starts of ADR-0007 §6 |
| `verify` | the proof page shows the version of the file |

If the reload of a rollback succeeds and the proof page still does not show the previous file, no Route counts as served.

Restoring an empty file has no proof page. Then an active unit after a successful reload is enough.

### 5.2 `caddy adapt`

- It runs on a copy in `/var/lib/dns-manager/caddy/check/`, mode `0700`. The user's Caddyfile may hold secrets: the copy is `0600` and removed afterwards, and the output of `caddy adapt` is never logged.
- The import line in the copy points to the candidate. The baseline has no import line.
- `caddy adapt` has the time limit `lifecycle.apply_timeout`.
- The baseline is read again in every run, so an audit notices a collision that appeared or went away.
- Hosts in use come from the `match.host` lists of the baseline's servers, together with the ports they listen on. A Route collides if one of its addresses has the same host on the same port.

### 5.3 Isolating a Route

If the check fails but the baseline passes:

1. Each Route whose block is not in `.prev/` word for word is checked alone, together with the baseline.
2. Those that fail are left out, and remembered until their block changes or the daemon restarts.
3. The rest is checked once more. If it still fails, or step 2 found nothing, the other Routes are checked alone in the same way: a change of the user's Caddyfile can break a Route that did not change, such as a second way to get the certificate of its name. If it still fails after that, the run fails as a whole.

Before step 2, the names of the Zone pages are checked. A user's site on such a name, even on another port, can make Caddy refuse ours ("more than one automation policy"). Each refused name is left off its page, with a warning. Names that pass alone and are refused together are added one at a time, and the one that breaks the file is refused. Then the file with no Route is checked. If that fails, no Route is to blame, and the run fails.

A `caddy adapt` that is killed by a signal has not judged the file: no Route is blamed, and on the baseline the run fails.

### 5.4 When Caddy is not set up

**Plan rule:** a host that only uses DNS stays healthy.

- The proxy counts as set up when `caddy.service` exists and the Caddyfile has the import line.
- Not set up and no Routes: the subsystem reports `not-set-up` and does nothing. The daemon is not degraded.
- Not set up, but a Route is registered: the Route is stored, the command fails with `apply-failed`, and the hint is to install Caddy or to run `sudo dns-manager bootstrap`.

---

## 6. Registry rules

### 6.1 Order of checks for `register`

1. Hostname is valid (`invalid-hostname`) and in a managed Zone (`zone-not-managed`).
2. No bindings are asked for (`unsupported`).
3. The name is not a Reserved Host (`name-reserved`).
4. The name is not in the user's Caddyfile, as far as the last baseline knows (`site-conflict`).
5. The Owner matches, or an override is given and allowed (`name-taken`, `forbidden`). For a new name, this also goes for a wildcard Route of another Owner that covers it (ADR-0012 §11), and a user who is no administrator stays within 256 Routes (`forbidden`).
6. The Upstream is allowed (`upstream-forbidden`).
7. The port is not reserved by another Owner (`port-conflict`), or one is reserved now (`port-unavailable`).

### 6.2 Owner

- The uid comes from the socket, never from the request.
- **Plan rule:** the label is optional and defaults to `default`. Scripts that share a uid and must not overwrite each other pass `--label`.
- Registering with the same uid, label, and node updates the Route. Anything else needs `--override`, and admin rights if the uid differs.

### 6.3 Upstream

| Given | Normal user | Admin, with `--allow-remote` |
|---|---|---|
| `localhost`, `127.0.0.0/8`, `::1` | yes | yes |
| `10/8`, `172.16/12`, `192.168/16`, `fc00::/7` | yes | yes |
| any other name or address | no | yes |
| unspecified or multicast address | no | no |
| port 80 or 443 on loopback or the Advertised Address, without `host_header` | no | no |

These rules run at registration and again when rendering.

The loop rule goes by loopback and the Advertised Address alone (ADR-0012 §5). Other addresses of this host, such as `docker0`, are not recognised.

### 6.4 Ports

- The starting point comes from a hash of the hostname, then the search goes upwards and wraps around. Without a hostname it starts at the beginning of the range.
- A port is free if it is not in `reserved`, not reserved by anyone, not the port of a Route on this host, and nothing listens on it in `/proc/net/tcp` and `tcp6`.
- The audit releases reservations that no Route ever used, once they are older than 1 hour and nothing listens on the port.
- `port release` works for the Owner's uid and for admins. A port that a Route still uses is refused with `port-conflict`.

### 6.5 Zones

- `zone add <name> [--tls internal|http-only]` and `zone remove <name>` change the state. Both wait for DNS and proxy.
- Removing a Zone from `config.toml` this way is refused, with a hint to edit the file.
- Routes in a removed Zone stay stored, are left out of the file, and report `failed` with `zone-not-managed`.

---

## 7. API and command line

| Method | Path | Access | Command |
|---|---|---|---|
| PUT | `/v1/routes/{hostname}` | Standard | `register` |
| DELETE | `/v1/routes/{hostname}` | Standard | `unregister` |
| GET | `/v1/routes`, `/v1/routes/{hostname}` | Standard | `list`, `get` |
| POST | `/v1/ports` | Standard | `port allocate` |
| DELETE | `/v1/ports/{port}` | Standard | `port release` |
| GET | `/v1/zones` | Standard | `zone list` |
| PUT, DELETE | `/v1/zones/{name}` | Admin | `zone add`, `zone remove` |

```
dns-manager register <hostname> (--upstream <url> | --port <n> | --allocate-port)
    [--label <text>] [--wildcard] [--host-header <host>] [--insecure-upstream-tls]
    [--allow-remote] [--override] [--no-wait] [--timeout <duration>] [--json]
dns-manager unregister <hostname> [--no-wait] [--timeout <duration>] [--json]
dns-manager list [--zone <zone>] [--state <state>] [--owner <uid|label>] [--json]
dns-manager get <hostname> [--json]
dns-manager port allocate [--name <hostname>] [--label <text>] [--json]
dns-manager port release <port> [--json]
dns-manager zone add <name> [--tls <mode>] | zone remove <name> | zone list
dns-manager slug <text>
```

- A Route in a response has the stored fields of ADR-0008 plus `hostname`, `zone`, `state`, `applied`, and, if failed, `error`.
- An error after the Route was stored carries `details: { "stored": true, "revision": … }`. `DaemonError` gets the optional `details` of ADR-0005 for this.
- `--timeout` defaults to 10 s and is at most 50 s, because the server closes a connection after 60 s. The time limit of the CLI has to be longer than the wait.
- `--lease`, `--bind-pid`, `--bind-path`, `--pin`, and the API fields `bindings` and `pinned` are known and refused with `unsupported`. Other unknown request fields are ignored (FR-80).
- `slug` works without a daemon. It follows FR-4: lowercase, every invalid run becomes one hyphen, hyphens at the ends go. If the result is longer than 63 characters, it is cut and ends in a hyphen and 8 characters of the text's SHA-256. Text without a usable character is an error.
- `/v1/version` lists the new capabilities `routes`, `ports`, and `zones`.
- Every change is logged with uid, pid, label, hostname, and result.

---

## 8. Bootstrap and teardown

### 8.1 Bootstrap

Runs on a fresh host, and on one that Milestone 1 already prepared.

1. Create `/etc/caddy/dns-manager/`.
2. Append one line to `/etc/caddy/Caddyfile`, with the marker on the same line, as for dnsmasq:

   ```
   import /etc/caddy/dns-manager/*.caddy # managed by dns-manager
   ```

3. Enable `caddy.service`, then start or reload it.

- **The check before the edit goes live uses a sample site.** A Caddyfile that holds a single site without braces accepts the import line while the directory is empty, and breaks as soon as the first Route is there. So the check imports a file with one site and requires that site in the output of `caddy adapt`. If it fails, bootstrap refuses, and says to put braces around the site.
- **Never `caddy validate` as root.** It opens log files, and would leave some behind that Caddy cannot write to. Bootstrap uses `caddy adapt`.
- **Caddy not installed:** bootstrap prepares DNS, says that Routes need Caddy, and can be run again later.
- **Ports 80 and 443** held by something else: a warning that names the holder, as for port 53.
- If the daemon is running, bootstrap says to restart it, because its sandbox only sees the new directory after that.

### 8.2 Manifest

The manifest of Milestone 1 was made for one service:

- `Manifest::add` treats every `unit-enable` entry as the same one, and every start or restart too. With two units, the entry of the second is lost, and teardown leaves it as it is.
- `append` and `forget_append` only know one edited file.

Both get the unit or path as part of the identity. The manifest version becomes 2, and version 1 is still read.

### 8.3 Teardown

Removes the import line, reloads Caddy, removes the directory, and stops or disables `caddy.service` only if bootstrap started or enabled it. If the administrator changed the Caddyfile since, only the marked line goes.

### 8.4 Unit and packaging files

- `ReadWritePaths=-/etc/caddy/dns-manager`. The `-` matters: without it, the daemon does not start on a host without that directory.
- `packaging/dns-manager.tmpfiles` creates the directory. `packaging/config.toml` gets `[ports]`, and its remark that `tls` has no effect goes away.
- The polkit rule already allows reloading and restarting `caddy.service`.
- `MemoryDenyWriteExecute` also applies to `caddy adapt`, which the daemon starts. The acceptance run has to show that it works there.

---

## 9. Status and doctor

- **Status:** `subsystems.proxy`, the proxy state of each Zone, and Route counts for `pending` and `failed`. Warnings for a user's site that replaces the "no such route" page, and for a Caddyfile that cannot be checked.
- **Doctor**, in addition to the eight checks of Milestone 1:
  - `ports-80-443`: held by Caddy, or free.
  - `caddy-import`: the import line is there, a Caddyfile that cannot be checked is named with the reason, and the live file is the applied one.
  - `routes`: every failed Route with its reason, and whether the proof page shows the applied version.
- `packages` and `units` treat a missing Caddy as a failure once a Route exists, and as information before that.

---

## 10. Testing

| Layer | What it proves |
|---|---|
| Unit | registry rules in their order, Upstream table, port search and release, slug, collisions from sample `caddy adapt` output, lanes that only run for their own input |
| Golden | the Caddy file for one Route, a wildcard, `http-only`, HTTPS Upstream, `host_header`, the Zone's own name, several Zones, no Routes |
| Property | rendering is deterministic, and nothing unescaped reaches the file |
| Fake-driven | every failure point of the proxy with its rollback; a bad Route among good ones; waiting, timeout, and `--no-wait`; bootstrap and teardown for both services in a temporary root |
| With real Caddy | `caddy adapt` accepts every golden file |
| Integration (root) | the scenarios below, with real dnsmasq and Caddy |

Integration scenarios:

1. `register` makes a name load over HTTPS from the host and from the LAN device.
2. An app that is not running shows the page, and works once it starts, without another command.
3. A user's site wins a collision, and the Route returns after the site is gone.
4. A broken user Caddyfile: Caddy keeps running, the Route fails with the right reason, and works after the repair.
5. A stopped Caddy is started again by the next audit.
6. An open WebSocket survives the registration of another Route.
7. A change of a Route does not restart dnsmasq.
8. `zone add` and `zone remove` with a Route in the Zone.
9. Bootstrap over a Milestone 1 host, and teardown back to the original files.

The integration workflow installs a pinned Caddy and checks its checksum. The stand-in for systemd learns to reload Caddy the way Arch's unit does.

---

## 11. Exit criteria

1. `cargo build --locked`, `cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo test` are clean, and the integration suite passes.
2. On a clean Arch host, bootstrap and one `register` make a name load over HTTPS from the host and a second LAN device (AC-1). The certificate warning is expected until Milestone 5.
3. Ten Routes registered with `--no-wait` in a loop all work after a single reload (AC-3).
4. An invalid Route or a collision never affects another Route, and a failed apply leaves the previous configuration running (AC-6).
5. Names outside managed Zones and forbidden Upstreams are refused with the documented codes (AC-7).
6. Teardown restores the original files and unit states (AC-8).
7. These open points of the ADRs are settled by measurement on real Arch:
   - A single registration through systemd takes less than 2 seconds (NFR-1).
   - Caddy's attempt to install its certificate authority as the service user only leaves a log message.
   - A request from a public address is dropped. Try it over HTTPS: Caddy's own redirect from HTTP answers anyone (ADR-0010).

---

## 12. Work breakdown

| # | Step | Needs |
|---|---|---|
| 1 | Reconciler and pipeline for several subsystems (§3.1, §3.2) | |
| 2 | Shared managed files and the Caddy renderer (§4) | 1 |
| 3 | `caddy adapt`, baseline, collisions, isolation (§5.2, §5.3) | 2 |
| 4 | Proxy subsystem: apply, proof, rollback, not set up (§4.3, §5.1, §5.4) | 1, 3 |
| 5 | Bootstrap, teardown, manifest version 2, packaging files (§8) | 3 |
| 6 | Registry rules and mutations in the Reconciler (§3.3, §6.1 to §6.3) | 1 |
| 7 | Route API and commands, with waiting (§7) | 4, 6 |
| 8 | Port reservations and `--allocate-port` (§6.4) | 7 |
| 9 | Zone commands (§6.5) | 7 |
| 10 | `slug` (§7) | |
| 11 | Status and doctor (§9) | 4, 6 |
| 12 | Integration suite (§10) | 5, 7, 8, 9, 11 |
| 13 | Acceptance checklist and run on a real Arch host (§11) | 10, 12 |

Steps 1 and 10 can start at once. After 1, the Caddy side (2 to 5) and the registry (6) can be built in parallel. One step is one ticket and one pull request.

---

## 13. Risks

- **Registering in a loop is slow without `--no-wait`.** Each `register` waits for its own reload, and reloads are at least 1 second apart. Ten in a row take about 10 to 15 seconds (estimated). They only share a reload with `--no-wait`, or when they run at the same time. The documentation of `register` has to say so.
- **A user's Caddyfile that cannot be checked** hides collisions, and one then holds back all Route changes (ADR-0007). The error and `doctor` have to name the Caddyfile clearly.
- **At most 16 connections per user** (Milestone 1). A script that registers more Routes than that at the same time gets refused connections.
- **Caddy versions.** The behaviour above was tried with 2.11.7 only. The golden files are checked against the pinned version in CI, and the acceptance run uses the one in Arch.
- **Control of the daemon's user** gives access to every file Caddy can read (ADR-0007, accepted).
