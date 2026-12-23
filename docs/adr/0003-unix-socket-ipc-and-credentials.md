# Unix Domain Socket IPC Protocol and Privilege Validation

## Context
`dns-manager` provides a local API and CLI for scripts and users to register and manage hostnames. The daemon runs unprivileged as the `dns-manager` user and must authenticate and authorize local callers securely without network exposure.

## Decision
1. **Wire Protocol**: HTTP/1.1 REST with Server-Sent Events (SSE) over a local Unix domain socket using `axum`/`hyper` on top of `tokio::net::UnixListener`. All endpoints are versioned under `/v1/`. This enables seamless interaction via `curl --unix-socket /run/dns-manager/control.sock http://localhost/v1/...` in standard shell scripts.
2. **Caller Identity Extraction**: Caller credentials (`uid`, `gid`, `pid`) are extracted directly from the kernel via `SO_PEERCRED` (`tokio::net::unix::UCred`) upon connection handshake, guaranteeing that caller identity cannot be spoofed.
3. **Socket Lifecycle & Permissions**: The socket is placed at `/run/dns-manager/control.sock` with file mode `0660`, owned by user `dns-manager` and group `dns-manager`. The parent runtime directory is managed via systemd `RuntimeDirectory=dns-manager`.
4. **Authorization Model**: Two-tier RBAC:
   - **Admin** (`uid == 0` or caller in `wheel`/`admin_group`): Global zone management, configuration reload, forced reconciliation, and teardown.
   - **Standard User** (socket group member): Route registration, updating, deletion, lease renewal, and port allocation within permitted zones, plus status and SSE event stream access.
