# Stable CLI/API Contract and Route Binding Lifecycles

## Context

Milestone 4 exposes `dns-manager` to external scripts. The CLI and the local HTTP API must stay compatible across v1, and route lifetimes must be enforceable without leaking registrations. The alternatives were ad-hoc per-command output, opaque server-side route IDs as the primary key, single-binding routes, and polling-only PID checks.

## Decision

1. **Hybrid command grammar.** Hot-path scripting verbs stay flat (`register`, `unregister`, `list`, `get`, `pin`, `unpin`, `renew`, `port`, `status`, `doctor`, `events`); admin/system concerns are grouped (`zone`, `trust`, `bootstrap`, `teardown`, `reload`; `cluster` later).
2. **Hostname-centric identity.** Routes are addressed by canonical lowercase hostname in CLI and API paths (`/v1/routes/{hostname}`); registration is an idempotent upsert for the same owner.
3. **One JSON envelope.** Every `--json` CLI result and `/v1` response is either `{ok:true,data,meta?}` or `{ok:false,error:{code,message,hint?,details?}}`. HTTP statuses remain transport signals.
4. **Stable error registry.** Kebab-case codes (for example `invalid-hostname`, `name-taken`, `zone-not-managed`, `upstream-forbidden`, `apply-failed`, `timeout`, `daemon-unreachable`) map to a small fixed set of CLI exit categories (0 success; 2 usage/validation; 3 conflict/forbidden; 4 not found; 5 apply/runtime failure; 6 timeout/unavailable; 1 internal).
5. **Multiple bindings with OR-lapse.** A route may carry typed `lease`, `pid`, and `path` bindings with stable IDs. Any one lapsing removes the route unless it is pinned. Pinning suppresses binding-lapse/GC removal but not an authorized explicit unregister. `renew` targets a lease binding (by ID when ambiguous) and extends expiry from now.
6. **PID and path tracking.** PID bindings default to the caller PID; explicit `--bind-pid` is admin-only. Tracking is pidfd-first with `/proc` plus process start-time fallback, because `pidfd_open` is unavailable cross-UID without ptrace privileges. Path bindings require an absolute, existing path and use inotify plus periodic audit.

## Consequences

- The CLI and API are one contract, so scripts and agents parse a single shape and branch on `error.code`.
- PID bindings work for unprivileged callers, but the daemon's systemd unit must keep `/proc` visible (`ProtectProc=default`, `ProcSubset=all`); this is a deliberate relaxation of otherwise strong hardening.
- New error codes and fields are additive only within v1; capability discovery is the extension point.
