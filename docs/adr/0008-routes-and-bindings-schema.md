# Routes and Bindings Schema in `state.json` v1

## Context

ADR-0002 fixes the state file's format and ADR-0005 fixes hostname identity and binding lifecycles, but neither pins the stored field set. The draft architecture, specification, and Milestone 1 plan disagree on it. A wrong first schema forces a migration right after v1 ships, and the future peer group needs route ownership from the start. ADR-0005 governs what the API reports; this ADR governs only what is stored.

## Decision

1. **Identity.** `routes` is keyed by canonical hostname, the only key callers use. Each route also has a UUID `id` that survives updates and changes when the route is removed and registered again. `owner_node` holds the node id.
2. **Ownership.** The same owner means the same `owner_node`, uid, and label. A same-owner registration updates the route. Any other gets `name-taken` unless an explicit override is passed, which needs admin rights only when the uid differs. An override is a removal followed by a registration: new `id`, nothing inherited, including the pin. Unregister, pin, unpin, and renew by a non-admin check the uid alone.
3. **Upstream.** Stored as `{scheme, host, port}`, with the host as given and never a resolved address. Loopback means loopback on the owner node.
4. **Options.** Exactly `wildcard`, `insecure_upstream_tls`, `host_header`, and `allow_remote_upstream`. The last is granted by an admin, re-checked at render time, and cleared when a non-admin changes the upstream. TLS mode belongs to the zone.
5. **Bindings.** An ordered list of typed objects, each with an `id` unique within its route and `created_at`. Order has no meaning: any one lapse removes an unpinned route.
   - `lease`: `ttl_seconds`. Expiry is runtime-only. Renewals do not write to disk, every lease gets a full TTL at daemon start, and the timer pauses during suspend.
   - `pid`: `pid`, `start_time_ticks`, `boot_id`. A mismatch on any of them is a lapse, which covers PID reuse and reboots.
   - `path`: an absolute, normalized path. Only existence is checked, so a path recreated while the daemon was down still counts as present.
6. **Re-registration.** The new binding set replaces the old one. A binding keeps its `id` if its type and PID identity or path match; a lease keeps its `id` if there is exactly one before and after. Re-registering without `--pin` does not unpin.
7. **Pinning.** `pinned` is stored. Bindings stay stored while a route is pinned and are evaluated again at unpin; if any has lapsed, the route is removed and the response says so.
8. **Derived, never stored.** `hostname` is the map key. `zone` is the longest matching managed zone. `state`, health, `expires_at`, and `last_seen_at` are runtime facts; every route starts as `pending`. If its zone is removed, a route stays stored but unserved, reported as `failed` with `zone-not-managed`, and recovers if the zone returns.
9. **Conflicts.** v1 refuses a second registration, so it stores nothing for conflicts. The peer group can add a separate collection for losing routes, keeping one entry per hostname in `routes`.
10. **Reserved Hosts.** `ca.<zone>` and `status.<zone>` are computed, never stored in `routes`. Registering one fails with the new code `name-reserved` (exit category 3), with no admin override, even if the status page is disabled.
11. **Port allocations.** Keyed by port, each stores `owner`, `created_at`, and optional `hostname` and `route_id`. `route_id` is set to the first route that uses the port. The port is released when no route uses it any more; if routes remain, `route_id` moves to one of them. ADR-0012 covers reservations that were never used.
12. **Evolution.** Optional fields with safe defaults do not change `schema_version`, and a daemon preserves unknown fields when it rewrites the file. Changing the meaning or shape of existing data, or adding a binding type, raises the version.
13. **Zones.** `zones` holds only zones an admin added at runtime. Zones declared in `config.toml` are never copied into it. The managed zones are the union of both. If a zone is in both, the `config.toml` entry applies and the stored one stays dormant. Removing a zone declared in `config.toml` through the CLI is refused, with a hint to edit the file.

## Example

Other top-level fields are unchanged. Here `myapp.test` was added at runtime.

```json
{
  "schema_version": 1,
  "revision": 42,
  "updated_at": "2026-12-23T15:00:00Z",
  "node": {
    "id": "3f2c9d54-8a1b-4e77-b0c6-5e9a7d2f1c38",
    "name": "workstation",
    "advertised_address": "192.168.1.20",
    "status": "ready",
    "last_seen": "2026-12-23T15:00:00Z"
  },
  "zones": {
    "myapp.test": { "tls": "internal", "settings": {} }
  },
  "routes": {
    "api.myapp.test": {
      "id": "0b8e6c1e-6f0e-4c0b-9a57-2d1f0c9e4a11",
      "owner_node": "3f2c9d54-8a1b-4e77-b0c6-5e9a7d2f1c38",
      "owner": { "uid": 1000, "label": "myapp-main" },
      "upstream": { "scheme": "http", "host": "127.0.0.1", "port": 3000 },
      "options": {
        "wildcard": false,
        "insecure_upstream_tls": false,
        "host_header": null,
        "allow_remote_upstream": false
      },
      "pinned": false,
      "bindings": [
        {
          "id": "b1",
          "type": "lease",
          "ttl_seconds": 300,
          "created_at": "2026-12-23T15:00:00Z"
        },
        {
          "id": "b2",
          "type": "pid",
          "pid": 48213,
          "start_time_ticks": 918273,
          "boot_id": "c1d7e0a2-94b3-4f16-8e55-7a60b2c3d4e5",
          "created_at": "2026-12-23T15:00:00Z"
        },
        {
          "id": "b3",
          "type": "path",
          "path": "/home/dev/myapp",
          "created_at": "2026-12-23T15:00:00Z"
        }
      ],
      "revision": 42,
      "created_at": "2026-12-23T15:00:00Z",
      "updated_at": "2026-12-23T15:00:00Z"
    }
  },
  "port_allocations": {
    "3000": {
      "owner": { "uid": 1000, "label": "myapp-main" },
      "hostname": "api.myapp.test",
      "route_id": "0b8e6c1e-6f0e-4c0b-9a57-2d1f0c9e4a11",
      "created_at": "2026-12-23T15:00:00Z"
    }
  }
}
```

## Consequences

- Renewals cause no disk writes, so the five backups hold real changes. The cost is that a long lease on a machine rebooted more often than its TTL may never expire. This replaces the draft architecture's rule of dropping expired leases at start.
- Scripts sharing a uid must use distinct labels to be protected from overwriting each other.
- This supersedes the Milestone 1 plan's `target`, `zone`, and `state` route fields, and the draft architecture's typed target kinds for v1.
