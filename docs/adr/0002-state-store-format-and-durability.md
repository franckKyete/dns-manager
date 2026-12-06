# Flat File State Store Format and Durability Protocol

## Context
`dns-manager` persists its desired state (zones, routes, bindings, port allocations) to a local file. We need crash consistency, schema versioning, human inspectability, and reliable recovery on sudden power failure without external database dependencies.

## Decision
1. **Format**: Pretty-printed JSON (`state.json`) using `serde_json`, with top-level `schema_version: 1`, `revision: u64`, `updated_at`, `zones`, `routes` (keyed by canonical hostname), and `port_allocations` (keyed by port number).
2. **Durability Sequence**:
   - Write serialized buffer to temporary file on the same filesystem (`state.json.tmp.<id>`).
   - Flush file data and metadata with `fsync()` (`File::sync_all()`).
   - Retain rolling history of the last 5 known-good states (`state.json.bak.1` to `.5`).
   - Atomically swap live file via POSIX `rename()`.
   - Call `fsync()` on the parent state directory (`/var/lib/dns-manager/`) to persist the directory entry across power loss.
3. **Corruption Recovery**:
   - If `state.json` fails deserialization or is malformed, move it aside to `state.json.corrupt.<timestamp>`.
   - Sequentially attempt fallback to `state.json.bak.1` through `.5`.
   - If all snapshots fail or none exist, initialize a clean empty registry and log a critical error event.
