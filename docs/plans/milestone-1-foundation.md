# dns-manager — Milestone 1 (Foundation) Implementation Plan

Status: ready for implementation
Scope source: `docs/draft/Local Names Daemon - Software Specification.md` §13, §7.3–7.4, §7.9, §7.11–7.13, §7.15
Architecture source: `docs/draft/Local Names Daemon - Architecture and Inner Workings.md` §4–§9, §14
Decisions: ADR-0001 … ADR-0009 (`docs/adr/`). An ADR wins wherever this plan differs.

---

## 0. Locked decisions for this milestone

Carried from the wayfinder effort:

- Rust, tokio, rtnetlink, zbus; single static binary; unprivileged `dns-manager` user with a narrow polkit rule (ADR-0001).
- Pretty-printed JSON `state.json`, full atomic durability sequence, 5 rolling backups, corruption fallback (ADR-0002).
- UDS HTTP/1.1 + SSE under `/v1/`, `SO_PEERCRED` identity, two-tier RBAC (ADR-0003).
- Netlink interface classification plus 4-tier address priority, 2 s quiet window, 5 s min-apply interval, logind resume, 30 s safety poll (ADR-0004).
- Uniform JSON envelope, stable kebab-case error codes, seven exit categories (ADR-0005).
- Config at `/etc/dns-manager/config.toml`; dual MIT OR Apache-2.0; no auto-enabled services (ADR-0006).

Resolved while drafting this plan (all four recommended options accepted):

1. **Control slice pulled forward.** M1 builds the Unix-socket server with `/v1/status`, `/v1/doctor`, `/v1/reload`, `/v1/version` and the matching CLI commands, using the ADR-0005 envelope and exit codes.
2. **Poll-only network watcher.** M1 uses a one-shot rtnetlink snapshot at startup, after each audit, and on a 30 s safety poll. Debounce, `AddressChanged`, and min-apply gating are implemented now; M3 replaces the poll with subscriptions.
3. **dnsmasq drop-in lives in a dedicated `/etc` directory** owned by the daemon, with exactly one narrow `ReadWritePaths` in the unit. Recorded in ADR-0001.
4. **Bootstrap inspects Caddy but writes nothing.** The Caddy import line and sites directory arrive with the proxy manager in M2; bootstrap stays idempotent across that change.

---

## 1. Scope

### Delivers

- Cargo workspace, toolchain pin, lint/format/CI baseline, `dns-manager` binary.
- Domain model, `Paths`, TOML configuration with validation and SIGHUP reload.
- State store with **node identity and route `owner_node` present from the first schema**, per MM-1.
- Exclusive instance lock, crash-safe writes, backup recovery, migration hooks.
- Structured logging, in-process event bus, published status read-model.
- One-shot network snapshot, interface classifier, pure address selector.
- systemd service supervisor over zbus/polkit, plus the unit file and polkit rule checked in.
- dnsmasq manager: render → validate → swap → apply → verify → rollback.
- Reconciler framework: single writer, revisions, coalescing, per-subsystem backoff, 60 s audit.
- Minimal control server and CLI: `status`, `doctor`, `reload`, `version`, `completions`, plus the `daemon` entry point.
- `bootstrap` / `teardown` with inspect → plan → diff → backup → apply → manifest.
- Doctor checks for packages, units, port 53, drop-in hash, DNS answers, state, config, address stability.
- Unit, golden, fake-driven and root-gated integration tests.

### Defers

| Work | Milestone |
|---|---|
| Live netlink subscriptions, logind resume, NetworkManager events | M3 |
| Caddy proxy manager, route registry/API, coalesced route bursts, synchronous registration, port allocator | M2 |
| Offline-mode behaviour beyond loopback selection, host resolver integration, health probes, leases, GC, service watching | M3 |
| Stable scripting surface beyond the M1 commands, bindings, hooks, SSE stream | M4 |
| TLS modes, CA export helper, trust tooling, `ca.<zone>`, QR, status page, firewall helper, PKGBUILD, man pages | M5 |
| Peer group | M6 |

### Caddy reload correction (carry forward)

On stock Arch the daemon cannot reach `/run/caddy/admin.socket` (0750 `caddy:caddy`, mode 0200), so `POST /load` is not the v1 apply path. M1 therefore defines the supervisor around `org.freedesktop.systemd1.Manager.ReloadOrRestartUnit("caddy.service", "replace")`. M2 consumes this interface. See ADR-0007.

---

## 2. Crate and module layout

```
Cargo.toml                       # workspace, resolver 3, edition 2024
rust-toolchain.toml              # stable channel
rustfmt.toml
clippy.toml
.gitignore
crates/
  dns-manager-core/              # library; no terminal output, no clap
    src/lib.rs
    src/accounts.rs
    src/error.rs
    src/ids.rs
    src/paths.rs
    src/time.rs
    src/config/{mod,model,load,validate}.rs
    src/domain/{mod,zone,route,binding,node,upstream,hostname}.rs   # slug derivation: M2
    src/state/{mod,model,store,migrate,lock}.rs
    src/net/{mod,snapshot,classify,selector}.rs
    src/dns/{mod,render,validate,apply,verify}.rs
    src/service/{mod,traits,systemd,units,testing}.rs
    src/reconcile/{mod,reconciler,scheduler,pipeline,address,backoff}.rs
    src/events/{mod,bus,types}.rs
    src/diagnostics/{mod,status,doctor,port_owner,port_53}.rs
    src/bootstrap/{mod,inspect,dnsmasq_conf,plan,apply,files,manifest,teardown}.rs
  dns-manager/                   # binary: `dns-manager`
    src/main.rs
    src/api.rs                   # envelope and payloads, shared by the server and the CLI
    src/cli/{mod,args,output,client,changes}.rs
    src/cli/commands/{status,doctor,reload,version,completions,bootstrap,teardown,daemon}.rs
    src/daemon/{mod,runtime,signals,notify,logging,control,access,reload,doctor}.rs
    tests/integration/           # real daemon and dnsmasq, needs root
```

- `dns-manager-core` holds every rule that must be testable without a terminal, a socket, or root.
- `dns-manager` owns argument parsing, human rendering, and process lifecycle.
- `crates/dns-manager-ca-export` is added in M5; keeping the root helper a separate crate is the point of the privilege split.
- The audit is part of the reconciler and its scheduler, and the applied state is part of the status read-model, so neither has a module of its own.
- Golden fixtures: `crates/dns-manager-core/tests/golden/`.
- Packaging seed (not installed until M5): `packaging/{dns-manager.service,dns-manager.conf,dns-manager.tmpfiles,50-dns-manager.rules,config.toml}`.

CI runs `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo build --locked`.

---

## 3. Dependencies

| Concern | Crates | Notes |
|---|---|---|
| Runtime | `tokio` (rt-multi-thread, macros, sync, time, net, process; `signal` in the binary), `async-trait` | one runtime; current-thread for the CLI and tests |
| Serialization | `serde`, `serde_json`, `serde_path_to_error`, `toml`, `humantime-serde` | errors name the TOML key; durations as `"2s"` in config |
| CLI | `clap` (derive), `tracing-subscriber` (env-filter) | completions via `clap_complete` |
| Errors | `thiserror` | no `anyhow` below the binary boundary |
| Logging | `tracing` | stderr is journal-native; no journald crate |
| Identity | `uuid` (v4, serde), `time` (RFC3339 serde) | node id, route ids, timestamps |
| Hashing | `sha2`, `hex` | artifact hashes; CA fingerprints in M5 |
| Diffs | `similar` | what bootstrap and teardown would change |
| Network facts | `rtnetlink`, `netlink-packet-route`, `futures` | one-shot dump in M1 |
| systemd | `zbus` (system bus, async) | job tracking |
| DNS verification | `hickory-resolver` | only its message types: queries go over a UDP socket straight to `127.0.0.1:53`, because a resolver would add a cache, `/etc/hosts`, and search domains |
| Control server and client | `axum`, `hyper`, `hyper-util`, `http-body-util`, `tokio-util` | `CancellationToken` for shutdown |
| OS primitives | `rustix` (flock, fsync, uid/gid), `globset` | no direct `libc` use |
| Notify | `sd-notify` | READY / RELOADING / STOPPING |
| Dev | `proptest`, `tempfile`, `assert_cmd`, `predicates` | property and command-line tests; golden files are compared as they are |

`Cargo.lock` is committed so the M5 PKGBUILD can build `--locked`.

Deliberately absent in M1: `notify` (inotify arrives with path bindings in M3/M4), any HTTP client for TCP (the Caddy admin path is M2+), any firewall crate.

---

## 4. Paths and state model

### 4.1 Paths

```rust
pub struct Paths {
    pub state_dir: PathBuf,        // /var/lib/dns-manager         (0751 dns-manager:dns-manager)
    pub runtime_dir: PathBuf,      // /run/dns-manager             (0750)
    pub config_file: PathBuf,      // /etc/dns-manager/config.toml
    pub control_socket: PathBuf,   // /run/dns-manager/control.sock (0660)
    pub lock_file: PathBuf,        // /run/dns-manager/daemon.lock
    pub dnsmasq_dir: PathBuf,      // /etc/dnsmasq.d/dns-manager    (0755)
    pub public_dir: PathBuf,       // /var/lib/dns-manager/public   (0755, M5)
    pub bootstrap_dir: PathBuf,    // /var/lib/dns-manager/bootstrap
}
```

`Paths::with_root(prefix)` supports temp-directory tests. Bootstrap and teardown take a `Paths` plus a `UnitController`, so they never touch the host in tests.

State-dir mode is deliberately `0751`: traversal without listing, so the Caddy user can reach `public/` in M5 while `state.json` and backups remain `0600`.

### 4.2 `state.json` (schema version 1)

```json
{
  "schema_version": 1,
  "revision": 0,
  "updated_at": "2026-11-15T10:00:00Z",
  "node": {
    "id": "3f2c…",
    "name": "workstation",
    "advertised_address": null,
    "status": "starting",
    "last_seen": "2026-11-15T10:00:00Z"
  },
  "zones": {},
  "routes": {},
  "port_allocations": {}
}
```

- `node.id` is generated once and persisted; it is the future peer identity anchor (MM-1).
- `Route`, `Binding`, and `PortAllocation` follow ADR-0008 exactly, even though M1 exposes no route API. `zone`, `state`, health, and lease expiry are not stored.
- `zones` holds only zones added at runtime, so it stays empty in M1. Zones from `config.toml` are never copied into it (ADR-0008).
- Unknown fields are preserved when the file is rewritten.
- `routes` is keyed by canonical lowercase hostname (ADR-0005 identity choice).
- `port_allocations` is keyed by port number.

### 4.3 Durability (ADR-0002, exactly)

1. Serialize to `state.json.tmp.<pid>` in the state directory.
2. `File::sync_all()`.
3. Rotate `state.json.bak.4 → .5`, … `state.json → .bak.1` (five generations).
4. `rename(tmp, state.json)`.
5. `fsync()` the state directory.

Load path: parse failure → move live file to `state.json.corrupt.<unix-ts>`, log a critical event, try `.bak.1 … .bak.5` in order, else start empty. Damaged files are never fatal: the daemon still binds the socket and reports degraded. If the files cannot be read at all, for example because the volume is not mounted, the daemon saves nothing and exits, and systemd starts it again until they are there: without the state it does not know which node it is. dnsmasq keeps serving the last applied configuration meanwhile.

Migrations: `const MIGRATIONS: &[Migration]` keyed by `from_version`; a backup is forced before any migration; an unknown newer version refuses to start rather than guess.

### 4.4 Instance lock

`flock(LOCK_EX | LOCK_NB)` on `/run/dns-manager/daemon.lock`. On contention: exit with the ADR-0005 conflict category (`3`) and a message naming the lock path. The lock file descriptor is held for the process lifetime.

---

## 5. Configuration

`/etc/dns-manager/config.toml`, root-owned `0644`, listed in `backup=()` in M5, read-only to the daemon.

```toml
[daemon]
log_level = "info"

[network]
advertised_address = ""              # explicit override (tier 1)
advertised_interface = ""            # explicit override (tier 1)
include_interfaces = []
exclude_interfaces = ["docker*","veth*","br-*","virbr*","wg*","tun*","tailscale*","zt*"]
debounce_interval = "2s"
min_apply_interval = "5s"            # at least 5s
safety_poll_interval = "30s"

[dns]
upstreams = ["1.1.1.1", "9.9.9.9"]   # or the string "inherit"
record_ttl = 30

[lifecycle]
audit_interval = "60s"
apply_timeout = "10s"

[access]
socket_group = "dns-manager"
admin_group  = "wheel"

[[zones]]
name = "myapp.test"
tls  = "internal"
```

Rules:

- Precedence: built-in defaults → file → per-zone settings.
- Validation errors name the exact TOML path, e.g. `zones[0].name: not a valid DNS zone`.
- Zone names are canonicalized to lowercase and must be valid multi-label names.
- `upstreams` accepts a non-empty IP list or the literal `"inherit"`; anything else is a validation error. `"inherit"` is also an error when no file with the real DNS Upstreams is available (ADR-0009).
- That last check depends on the host, so it is made at two moments. A reload is rejected, naming `dns.upstreams`, and the running config is kept. At the start of the daemon it is no reason to exit, because at boot the file may appear only later: the apply fails, the status says why, and the retries find the file once it is there.
- SIGHUP (and `POST /v1/reload`) parses into a candidate `Config`. On error the running config is kept and a warning event is emitted. Only reloadable fields are swapped; changing `state_dir` or the socket path requires a restart and is reported as such.
- `min_apply_interval` must be at least 5 s: systemd refuses more than 5 starts in 10 s, and a failed apply uses two.
- `[logging]` (`level`, `format`) is reserved for M5; M1 logs compactly to stderr, which systemd captures.

---

## 6. Network snapshot and address selector

### 6.1 Snapshot

One-shot `rtnetlink` dump of links, addresses, and routes into:

```rust
pub struct NetworkSnapshot {
    pub links: Vec<LinkInfo>,        // index, name, kind (IFLA_INFO_KIND), flags, carrier
    pub addresses: Vec<AddressInfo>, // link, address, prefix, flags (tentative/deprecated)
    pub routes: Vec<RouteInfo>,      // destination, gateway, oif, metric, protocol
    pub captured_at: Instant,
}
```

`classify()` marks each link `Physical | Virtual(Veth|Bridge|Wireguard|Tun|Tap|Other)` from `IFLA_INFO_KIND`, then applies `include_interfaces` (whitelist wins) and `exclude_interfaces` globs via `globset`. Soft-deprecated (`IFA_F_DEPRECATED`) and tentative (`IFA_F_TENTATIVE`) addresses are dropped.

### 6.2 Selector

```rust
pub fn select(snapshot: &NetworkSnapshot, cfg: &NetworkConfig)
    -> Selection { address: IpAddr, reason: SelectionReason, degraded: Option<String> }
```

Tiers, in order (ADR-0004):

1. `advertised_address`, else `advertised_interface`'s primary IPv4.
2. Primary IPv4 of the physical interface carrying the default route; tunnel interfaces are skipped even when a VPN owns the default route (FR-18).
3. First private IPv4 (`10/8`, `172.16/12`, `192.168/16`) on a physical link with carrier.
4. `127.0.0.1`, with `degraded: "no LAN address"`.

`reason` is a human string used verbatim by status and doctor (`"default-route interface wlan0"`, `"configured override"`, `"fallback: first private address on enp3s0"`, `"degraded: no LAN address"`).

### 6.3 M1 scheduling

- Snapshot at startup, at each audit tick, after a reload, and every `safety_poll_interval` (30 s).
- A different address counts once every snapshot agreed on it for `debounce_interval` (2 s); a snapshot at the end of that time confirms it. The first selection after a start counts at once, except that a missing LAN does not replace a stored LAN address in the first 30 s, because DHCP may not be done yet. While there is no LAN, the network is read about every `debounce_interval`. A snapshot that fails keeps the address and raises a warning.
- If the selected address differs from the node record: update `node.advertised_address`, increment `revision`, persist, emit `AddressChanged { old, new, reason }`, wake the reconciler.
- Per-subsystem `min_apply_interval` (5 s) is enforced by the scheduler, not the selector.
- Unit tests are table-driven over snapshot fixtures: Wi-Fi default route, VPN default route, docker-only, no carrier, explicit address, explicit interface, loopback-only.

---

## 7. dnsmasq manager

### 7.1 Artifact location

```
/etc/dnsmasq.d/dns-manager/           0755 dns-manager:dns-manager
├── dns-manager.conf                  0644  (live, generated)
├── .prev/dns-manager.conf            0644  (last known good)
├── .staging/dns-manager.conf.<id>    0644  (never matches *.conf)
└── .unproven                         (present while dnsmasq may not run with the live file)
```

Bootstrap adds one line to `/etc/dnsmasq.conf`:

```
conf-dir=/etc/dnsmasq.d/dns-manager,*.conf
```

The `*.conf` filter is what keeps `.staging/` and `.prev/` invisible to dnsmasq. The unit gets `ReadWritePaths=/etc/dnsmasq.d/dns-manager` and nothing else under `/etc`.

### 7.2 Rendered content

Deterministic ordering, marker header, one block per zone sorted by zone name:

```
# Generated by dns-manager. Do not edit.
bind-dynamic
local-service
no-resolv
server=1.1.1.1
server=9.9.9.9
local-ttl=30
local=/myapp.test/
address=/myapp.test/192.168.1.42
```

- `address=` answers A for the zone and all subdomains; `local=` keeps every other query for the zone from leaking upstream, so AAAA and all other types return NODATA (FR-21/FR-24). No name inside a zone returns NXDOMAIN. The integration test asserts the empty-AAAA behaviour explicitly.
- `local-service` keeps dnsmasq from answering non-local clients (SEC-1).
- `upstreams = "inherit"` replaces `no-resolv` and every `server=` line with one `resolv-file=` line: `/run/systemd/resolve/resolv.conf` when systemd-resolved is in use, otherwise `/run/NetworkManager/no-stub-resolv.conf`. It never reads `/etc/resolv.conf`, which can loop (FR-28, ADR-0009).
- `record_ttl` feeds `local-ttl`.

### 7.3 Pipeline

1. **Plan** — render the byte buffer from desired state; if the live file and `.prev/` both hold it, `.unproven` is absent, the unit is active, and step 7 succeeds, skip. The comparison is with the files, so drift is repaired.
2. **Render** — write to `.staging/dns-manager.conf.<id>`. If `.prev/` is still empty, copy the live file there.
3. **Validate** — `/etc/dnsmasq.conf` or something it includes has to include the drop-in, or else the run fails with the advice to run `sudo dns-manager bootstrap`. (If a file cannot be read, the run goes on.) Then `dnsmasq --test --conf-file=<staged>`. A failure of either aborts before any swap, so dnsmasq is not restarted.
4. **Swap** — create `.unproven`, then rename the staged file over the live one. `.prev/` already holds the last known good file.
5. **Validate the whole config** — `dnsmasq --test` against `/etc/dnsmasq.conf`; failure rolls back before touching the service.
6. **Apply** — `RestartUnit("dnsmasq.service", "replace")` with job tracking (wildcard address lines are not re-read on reload, so restart is required).
7. **Verify** — for each zone, raw queries for `probe-<random>.<zone>` to `127.0.0.1:53`. The random name is in no other setting: A equals the advertised address, AAAA is empty, TTL within tolerance.
8. **Commit or roll back** — on success copy the live file to `.prev/`, remove `.unproven`, and record `applied.dns = { revision, artifact_hash, result }`; on failure restore `.prev/`, check the whole config, restart, re-verify, remove `.unproven`, emit `rolled-back`, mark the subsystem failed. The restart is left out only if this run did not touch the service, and when it started the service was up and the live file proven. An unfinished rollback keeps `.unproven`, so the next run applies again whatever the desired state is.

Restart blips are expected to be sub-second; clients retry.

---

## 8. Reconciler

### 8.1 Model

- One writer task owns `DesiredState`. Every input is a single `Event` enum on an `mpsc` channel (control request, `AddressChanged`, audit tick, apply result, shutdown).
- Every accepted mutation increments `revision` and is persisted **before** acknowledgement. If that fails, the change is not adopted.
- A config reload is such a mutation when it changes what subsystems render from: the zones, the DNS settings, or the Advertised Address. The state file then only gets the new revision, never the configuration. Other settings, such as intervals, take effect without a new revision. A successful reload always asks for a run.
- Slow work (rendering, subprocess validation, D-Bus calls, DNS queries) runs in subsystem tasks, never in the core loop; results return as events.

### 8.2 Scheduler

- Coalescing window: 200 ms quiet, 500 ms hard cap (route bursts arrive in M2; the mechanism is built and unit-tested now with synthetic events).
- Per-subsystem `min_apply_interval` (5 s) after every run that changed something or failed, whatever asks for the next one. systemd allows dnsmasq 5 starts in 10 s, and a failed apply uses two.
- Per-subsystem exponential backoff: 1 s doubling to 60 s, reset on success. A change or an explicit request does not wait for it, only for the minimum interval. Subsystems never block each other.

### 8.3 Pipeline

```rust
#[async_trait]
pub trait Subsystem: Send + Sync {
    fn id(&self) -> SubsystemId;
    async fn render(&self, desired: &DesiredState) -> Result<Artifact>;
    async fn is_proven(&self) -> Result<bool>;
    async fn is_live(&self, artifact: &Artifact) -> Result<bool>;
    async fn validate(&self, artifact: &Artifact) -> Result<()>;
    async fn swap(&self, artifact: &Artifact) -> Result<()>;
    async fn check_live(&self) -> Result<()>;
    async fn apply(&self) -> Result<()>;
    async fn verify(&self, artifact: &Artifact) -> Result<()>;
    async fn commit(&self, artifact: &Artifact) -> Result<()>;
    async fn restore(&self) -> Result<Artifact>;
}
```

`pipeline::run` implements the sequence once, including "skip when current" and the rollback (`restore`, then `check_live`, `apply`, and `verify` if the service was or may have been touched, then `commit`). It returns what happened; the reconciler records the revision and emits the events. The DNS manager is the first implementation; the proxy manager in M2 reuses it, and extends the rollback with the one unit restart that ADR-0007 §5 requires when the second reload also fails.

### 8.4 Audit

Every `audit_interval` (60 s): re-render everything, compare hashes, re-check unit state, re-run verification queries, and repair drift through the same pipeline. Emits `service-restarted` and `applied` when it repairs something, `apply-failed` when it cannot, and nothing when there is no drift.

### 8.5 Read model and startup

- The core publishes `Arc<StatusSnapshot>` through a `watch` channel; request handlers read the latest value and never take a lock.
- Startup: signal handlers → config → lock (only as the owner of the state directory) → load state → give leases a full TTL and drop lapsed PID and path bindings (ADR-0008; no bindings exist in M1) → bind socket → `sd_notify(READY=1)` with `STATUS=reconciling` → snapshot/select → full reconcile → `STATUS=ready` when applied revisions match desired.

---

## 9. Service supervisor

```rust
#[async_trait]
pub trait UnitController {
    async fn unit_state(&self, unit: &str) -> Result<UnitState>;
    async fn reload(&self, unit: &str) -> Result<()>;
    async fn restart(&self, unit: &str) -> Result<()>;
    async fn reload_or_restart(&self, unit: &str) -> Result<()>;
    async fn watch(&self) -> Result<BoxStream<'static, UnitStateChange>>;
    // For bootstrap and teardown, which run as root:
    async fn start(&self, unit: &str) -> Result<()>;
    async fn stop(&self, unit: &str) -> Result<()>;
    async fn enable(&self, unit: &str) -> Result<()>;
    async fn disable(&self, unit: &str) -> Result<()>;
}
```

- `SystemdUnits` uses `zbus::Connection::system()`.
- Race-free job tracking: open the `JobRemoved` stream **before** issuing the call, then filter on the returned job object path with `apply_timeout`.
- Units exercised in M1: `dnsmasq.service`. `caddy.service` is only queried for state in M1; `reload_or_restart` is used from M2.
- Errors map to ADR-0005 codes: `apply-failed`, `timeout`, `daemon-unreachable`.
- `packaging/50-dns-manager.rules` is ES5-only, returns a single-shot `polkit.Result.YES`, is restricted to `reload`, `restart`, and `reload-or-restart` of the two units (M3 adds `reload` of `systemd-resolved.service`, ADR-0009), and never returns `NO` (so `wheel`/root still fall through to their own policy).
- The rule leaves out `start`: since systemd 257, `StartTransientUnit` asks for that verb with a unit name the caller picks, so while a unit is not installed the daemon could define it and run commands as root. `restart` also starts a stopped unit. `start` is for bootstrap, which runs as root.
- The audit asks for `unit_state` in M1. `watch()` is implemented and tested, but nothing uses it until the event-driven re-verify loop lands in M3.

---

## 10. Control server and CLI slice

### 10.1 Server

- Path `/run/dns-manager/control.sock`, mode `0660`, owner `dns-manager:dns-manager`, created via `RuntimeDirectory`.
- `axum` on `tokio::net::UnixListener`; HTTP/1.1; `/v1` prefix.
- Identity from `SO_PEERCRED` on accept; `Admin` = `uid == 0` or member of `admin_group`; `Standard` = member of `socket_group`.
- `Standard` is checked for every request, by the groups of the caller's user and the group its process runs with. A failed lookup counts as "not a member". The daemon's own user gets no special treatment.
- The daemon gives the socket and `/run/dns-manager` to `socket_group`, so its user has to be a member of a group other than its own. If that fails, only root can use the socket, and the log and `doctor` say why.
- Members of `admin_group` who are not in `socket_group` cannot open the socket (mode `0660`); they use sudo.
- One request per connection. At most 16 connections per user and 64 for all of them; root has room of its own. Request size limit (64 KiB) from the start; per-uid rate limiting is M4.
- A request that is not valid HTTP is refused by the HTTP library with an empty `400` or `431`; every other response has the envelope.
- `POST /v1/reload` returns `{ revision, changed, restart_required }`. `access.socket_group` and `lifecycle.apply_timeout` need a restart.

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/v1/status` | Standard | Status snapshot |
| GET | `/v1/doctor` | Standard | Doctor report |
| POST | `/v1/reload` | Admin | Re-read config |
| GET | `/v1/version` | Standard | Version + capability list |

Responses use the ADR-0005 envelope. `GET /v1/doctor` returns `200` with `ok: true` even when checks fail; the report carries severity, and the CLI maps a failed check to exit category `5`.

### 10.2 CLI

```
dns-manager status [--json]
dns-manager doctor [--json]
dns-manager reload [--json]
dns-manager version [--json]
dns-manager completions <shell>
dns-manager bootstrap [--dry-run] [--yes]
dns-manager teardown [--dry-run] [--yes]
dns-manager daemon --config /etc/dns-manager/config.toml
```

- Results on stdout, diagnostics on stderr.
- Exit categories: `0` success, `2` usage/validation, `3` conflict (instance lock), `4` not found, `5` apply/runtime failure (including failed doctor checks), `6` daemon unreachable, `1` internal.
- With `--json`, stdout holds the daemon's envelope as received. Failures that never reached the daemon use the same envelope, and stderr always has the readable form.
- `version` also works without a daemon.
- `bootstrap` and `teardown` run client-side as root and never go through the socket.
- CLI errors print `error.code` plus `hint` when present, so scripts and humans see the same contract.

---

## 11. Bootstrap and teardown

### 11.1 Bootstrap

`bootstrap [--dry-run] [--yes]` — interactive by default, idempotent, safe to re-run.

**Inspect** — no writes:

- packages: `dnsmasq` (required), `caddy`, `polkit`, `ca-certificates-utils` (reported)
- unit states for `dnsmasq.service` and `caddy.service`
- port 53 holders (best effort, see §12); one that keeps dnsmasq from starting is a warning before anything changes, by the same rule as in `doctor`
- `/etc/dnsmasq.conf`: presence of our `conf-dir` line, duplicates, syntax
- existing `/etc/dnsmasq.d/*.conf` entries that already mention managed zones
- resolver stack: systemd-resolved stub on `127.0.0.53:53`, `/etc/resolv.conf` target
- Caddy admin binding: Unix socket or loopback only (reported, not changed in M1)
- candidate interfaces from a live snapshot

**Plan** — an ordered `Vec<Change>` with a unified diff per file:

```rust
enum Change {
    EnsureDir { path, owner, mode },
    AppendLine { path, line, marker },
    CreateFile { path, contents, owner, mode },
    EnableUnit { unit },
    StartUnit { unit },
    RestartUnit { unit },   // dnsmasq already runs and has to read the new line
}
```

**Apply**:

1. Back up every touched file once into `bootstrap/backups/<unix-ts>/<absolute-path>`, recording the original SHA-256.
2. Write with the marker `# managed by dns-manager`; every managed line is removable by marker.
3. Create `/etc/dnsmasq.d/dns-manager/` as `dns-manager:dns-manager 0755`.
4. Create a first drop-in there if none exists, with `bind-dynamic` and `local-service`. Without `bind-dynamic` dnsmasq cannot start beside systemd-resolved, and the daemon has not rendered its own file yet.
5. Append `conf-dir=/etc/dnsmasq.d/dns-manager,*.conf` with the marker on the same line if absent. `dnsmasq --test` checks the new file before it goes live.
6. Enable and start (or restart) `dnsmasq.service` via the `UnitController`.
7. Say what is left to do: a valid `config.toml`, a `[[zones]]` entry, and `sudo systemctl enable --now dns-manager` if that unit is installed. Bootstrap does not start the daemon.

The manifest holds an entry per change and is written before the first of them, so an interrupted run can be reversed or finished.

**Manifest** (`bootstrap/manifest.json`, `version: 1`):

```json
{
  "version": 1,
  "created_at": "…",
  "complete": true,
  "changes": [
    { "kind": "append-line", "path": "/etc/dnsmasq.conf",
      "marker": "# managed by dns-manager",
      "backup": "backups/1763…/etc/dnsmasq.conf",
      "sha256_before": "…", "sha256_after": "…" },
    { "kind": "ensure-dir", "path": "/etc/dnsmasq.d/dns-manager",
      "owner": "dns-manager", "mode": "0755" },
    { "kind": "unit-enable", "unit": "dnsmasq.service" },
    { "kind": "unit-start", "unit": "dnsmasq.service" }
  ]
}
```

Re-runs compare against the manifest and current hashes; drift is re-planned, the original backup is never overwritten, and already-correct state is skipped silently.

Bootstrap and teardown run as root next to directories the daemon can write to. They never follow links there, use the record only if root alone can write to it, and accept no path or unit outside a fixed list.

### 11.2 Teardown

`teardown [--dry-run] [--yes]` reverses the manifest in reverse order: stop/disable units it enabled, remove only marker-owned lines and files, restore backups, and leave everything else untouched. It first stops `dns-manager.service`, which would write its files again. If the administrator edited a file since, only the marked lines are removed and the backup stays. It never deletes `state.json` unless `--purge` is passed (reserved for M5).

---

## 12. Status and doctor

### 12.1 Status

```rust
pub struct StatusSnapshot {
    pub daemon: DaemonStatus,        // ready | reconciling | degraded, version, started_at, revision
    pub node: NodeStatus,            // id, name, advertised_address, reason, degraded_reason
    pub zones: Vec<ZoneStatus>,      // name, advertised address, dns state
    pub subsystems: Subsystems,      // dns: applied_revision, last_result, last_error, unit state
    pub routes: RouteCounts,         // by state; all zero in M1
    pub warnings: Vec<Warning>,
}
```

`started_at` is published instead of an uptime, which would be stale at once; the CLI computes the uptime.

Warnings include "degraded: no LAN address", "address changed recently — DHCP reservation advised", "applied revision behind desired", "dnsmasq unit not active".

### 12.2 Doctor

Each check yields `{ id, severity: pass|warn|fail, summary, hint }`:

1. `packages` — `dnsmasq` present; `caddy`, `polkit`, `ca-certificates-utils` reported.
2. `units` — `dnsmasq.service` enabled and active; `caddy.service` reported.
3. `port-53` — UDP/TCP 53 held by dnsmasq or free; other holders named when resolvable.
4. `dropin-hash` — live artifact hash equals the last applied hash.
5. `dns-answers` — every zone answers `probe-<random>.<zone>` with the advertised A and an empty AAAA.
6. `state` — state loaded without corruption fallback; revision consistent.
7. `config` — current file parses; running config matches; dnsmasq includes the drop-in and has no conflicting settings; the control socket belongs to `socket_group`.
8. `address` — selection reason sane; degraded/loopback flagged with the stale-device hint.

The "Caddy import present" check arrives with the proxy manager in M2 (ADR-0007).

**Port-owner honesty:** `/proc/net/udp{,6}` is world-readable, but mapping a root-owned socket inode to a PID requires root. When the PID cannot be resolved, the hint reads: `run sudo ss -lunp 'sport = :53'`.

---

## 13. systemd unit and packaging seed

`packaging/dns-manager.service`, smoke-tested in M1, installed in M5:

```ini
[Unit]
Description=dns-manager daemon
After=network.target
# No After= for these: when both units change at once, systemd would hold back the restart of dnsmasq
# until the daemon has stopped, while the daemon waits for that restart
Wants=dnsmasq.service caddy.service

[Service]
Type=notify
User=dns-manager
Group=dns-manager
ExecStart=/usr/bin/dns-manager daemon --config /etc/dns-manager/config.toml
# An invalid file does not fail this: `dns-manager reload` reports it
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3s
# Retrying cannot fix an invalid configuration (2) or a second instance (3)
RestartPreventExitStatus=2 3
TimeoutStopSec=30s
KillSignal=SIGTERM
StateDirectory=dns-manager
StateDirectoryMode=0751
RuntimeDirectory=dns-manager
RuntimeDirectoryMode=0750
# Removing the directory would unlink the lock file that keeps a second instance out
RuntimeDirectoryPreserve=yes
UMask=0077

NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

# /proc must stay readable for cross-UID PID liveness (ADR-0005)
ProtectProc=default
ProcSubset=all

RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
IPAddressAllow=localhost
IPAddressDeny=any

# The one narrow writable location outside the state directory
ReadWritePaths=/etc/dnsmasq.d/dns-manager

[Install]
WantedBy=multi-user.target
```

Also checked in:

- `packaging/dns-manager.conf` (sysusers) — `u! dns-manager - "dns-manager daemon" /var/lib/dns-manager`
- `packaging/dns-manager.tmpfiles` — `d /etc/dnsmasq.d/dns-manager 0755 dns-manager dns-manager -`, `d /var/lib/dns-manager 0751 dns-manager dns-manager -`, and `d /var/lib/dns-manager/public 0755 dns-manager dns-manager -`
- `packaging/50-dns-manager.rules` — polkit rule
- `packaging/config.toml` — default config

No unit is enabled by the package; the install message points at `sudo dns-manager bootstrap`.

`MemoryDenyWriteExecute` is kept but flagged: re-audit when M2 adds the proxy manager's dependencies, and drop it if any dependency JITs.

---

## 14. Testing

| Layer | What it proves |
|---|---|
| Unit | hostname validation (slug derivation and collision rules: M2), config validation, selector tiers and reasons, classifier globs, state rotation and corruption recovery, backoff, manifest reversibility |
| Golden | rendered drop-in for single zone, multi-zone, explicit upstreams, `inherit`, explicit address override, degraded loopback |
| Property (`proptest`) | renderer output is deterministic and never contains unescaped input; hostname validation totality |
| Fake-driven | full pipeline success and each failure point; rollback restores `.prev`; supervisor job timeout; bootstrap plan/diff/apply against a temp root with a fake `UnitController` |
| Integration (root, network namespace) | real dnsmasq: apply, A answer, empty AAAA, address-change re-render, invalid-content rollback, corrupted-state recovery, `teardown` restoration |
| Security | socket mode and permissions, unauthorized `reload` rejected, oversized request rejected, hostname/path validation fuzz corpus |

Integration tests are gated behind `--features integration` (root + dnsmasq) and skipped in normal CI.

### M1 exit criteria

1. `cargo build --locked`, `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` all clean.
2. Unit starts under systemd, reports `READY=1`, survives `systemctl restart`, state persists across restart, a second instance exits with category `3` and a clear message.
3. `bootstrap --dry-run` prints an exact diff; `bootstrap --yes` prepares the host and says what is left to do. Once the daemon is started too (`sudo systemctl enable --now dns-manager`) and a zone is configured, dnsmasq answers `*.myapp.test` with the selected address for both the host and a second LAN device.
4. A simulated address change updates the DNS answer within one poll plus one apply window, emits `address-changed`, and surfaces the stale-device advisory in status.
5. Corrupting `state.json` falls back to a backup and logs it; `teardown` restores the pre-bootstrap files.
6. `status`, `doctor`, `reload`, and `version` work over the socket in both human and `--json` modes.

---

## 15. Work breakdown

Ordered so each step is independently verifiable:

1. Workspace, toolchain, lint/format, CI, `dns-manager version`.
2. `Paths`, `error.rs` (code → exit-category mapping), config model/load/validate.
3. State model, store, node identity, lock, migration stub.
4. Logging, event bus, status read-model plumbing.
5. Network snapshot, classifier, selector, fixtures and tests.
6. `UnitController` trait + zbus implementation + job tracking + polkit rule + unit file.
7. dnsmasq render/validate/swap/apply/verify/rollback + golden tests.
8. Reconciler: scheduler, pipeline, audit, backoff, fake-subsystem tests.
9. Control server + CLI slice + envelope + exit codes.
10. Bootstrap: inspect, plan, diff, apply, manifest; then teardown.
11. Doctor checks and port-owner helper.
12. sd_notify, signal handling, graceful shutdown, unit smoke test.
13. Integration suite and VM acceptance run.

Staging and committing remain the user's responsibility.

---

## 16. Risks and follow-ups

### Open: needs a decision by the maintainer

- **Control of the daemon's user means root.** dnsmasq starts as root and reads the drop-in, which the daemon's user owns. The options `conf-script` and `dhcp-script` in it run a program as root, and the polkit rule lets the same user restart dnsmasq. The daemon itself never renders such a line, but whoever takes over its user can write one. So the unprivileged user limits mistakes, not an attacker (`docs/research/polkit-systemd-dbus-rust.md` §5.2).

  A mitigation that was tested, but is **not implemented**: a root-owned drop-in for `dnsmasq.service`, so that dnsmasq never has root:

  ```ini
  [Service]
  User=dnsmasq
  Group=dnsmasq
  AmbientCapabilities=CAP_NET_BIND_SERVICE
  CapabilityBoundingSet=CAP_NET_BIND_SERVICE
  NoNewPrivileges=yes
  ```

  Its cost: it breaks a dnsmasq that is also used for DHCP. To decide: install it from bootstrap, offer it, or accept the risk and document it in ADR-0001.

### Risks

- **AAAA assumption.** `local=` + `address=` should yield NODATA for AAAA. The integration test is the gate; if it fails, add an explicit zone-scoped empty answer and record the change.
- **`local-service`** restricts answers to local subnets. Verify it neither blocks the loopback verification query nor breaks a LAN device on a routed subnet.
- **`MemoryDenyWriteExecute`** may conflict with a future dependency; re-check at M2.
- **`IPAddressAllow=localhost`** is correct while dnsmasq owns upstream DNS. Revisit if the daemon ever needs a LAN address.
- **Poll-only watcher** intentionally misses the 1 s detection target; M3 closes it.
- **`/proc` relaxation** (`ProtectProc=default`) is untested against real cross-UID PID visibility until bindings land in M3/M4.
- **dnsmasq restart** drops the cache briefly. Acceptable per spec; if noisy, evaluate hosts-style records in a later milestone.

### Doc follow-ups

Done: the drop-in location is in ADR-0001, the Caddy apply path is ADR-0007, and **Managed Directory** is in `GLOSSARY.md`.

### Explicit non-goals for this plan

- No route registration, bindings, leases, ports, hooks, or SSE.
- No Caddy file writing, TLS configuration, or trust tooling.
- No PKGBUILD, man pages, status page, or firewall helper.
- No peer group, replication, or shared CA.
