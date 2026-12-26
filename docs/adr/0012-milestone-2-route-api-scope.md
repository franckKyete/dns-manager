# Scope and Rules of the Route API in Milestone 2

## Context

ADR-0005 defines the whole command line, but the parts of it depend on work spread over Milestones 2 to 4. No milestone names the Zone commands. The rules for ports and for Upstreams given by name were open, and the CLI decision left the final list of error codes to the implementation.

## Decision

1. **Commands.** Milestone 2 adds `register`, `unregister`, `list`, `get`, `port allocate`, `port release`, `zone add`, `zone remove`, `zone list`, and `slug`, which turns any text into a valid hostname label (FR-4).
2. **Bindings.** `--lease`, `--bind-pid`, and `--bind-path`, and the same fields in the API, are refused with `unsupported` until the daemon enforces them. `renew`, `pin`, and `unpin` arrive with them. Until then a Route stays until it is unregistered.
3. **Zones.** Adding and removing Zones needs admin rights. ADR-0008 holds the rules.
4. **Upstreams.** Any caller may use `localhost`, loopback addresses, and private addresses. Every other name or address needs an admin, who sets `allow_remote_upstream` for that Route. The daemon never looks names up. `localhost` is stored and rendered as a name, because some development servers only listen on `::1`.
5. **Loops.** An Upstream on port 80 or 443 of this host is refused unless `host_header` is set, because the request would come straight back to Caddy. "This host" means loopback and the Advertised Address only. Another address of this host, such as that of `docker0` or of a second network, passes, and two Routes whose `host_header` name each other can loop in an `http-only` Zone.
6. **Choosing a port.** `--port <n>` is short for `--upstream http://localhost:<n>`. `--allocate-port` reserves a free port, uses it the same way, and prints it.
7. **Port range.** `[ports]` in `config.toml` holds `range` (default 3000 to 3999) and `reserved`, the ports that are never handed out (default 3000, 3001, and 3306).
8. **Port reservations.** The same owner and hostname always get the same port. A reservation is released when the last Route that uses it is gone, or with `port release`. If no Route ever used it, it is released after 1 hour, unless something listens on the port then.
9. **Shared ports.** Several Routes may use the same port. A port that another owner reserved is refused with `port-conflict`.
10. **New error codes.** The existing codes keep their meaning.

    | Code | Meaning | HTTP | Exit category |
    |---|---|---|---|
    | `site-conflict` | the user's own Caddyfile serves this name (ADR-0007) | 409 | 3 |
    | `port-conflict` | another owner reserved this port | 409 | 3 |
    | `port-unavailable` | no free port is left in the range | 409 | 3 |
    | `unsupported` | this version cannot do that yet | 400 | 2 |

11. **Names under a wildcard Route.** A new name that the wildcard Route of another owner covers, one level below it, needs `--override`, with the same admin rule as for taking over a Route: its traffic moves to the new Route. The same owner registers below its own wildcard freely. A wildcard Route on a Zone's own name yields, since its owner would otherwise hold the whole Zone.
12. **Limits.** A user who is not an administrator holds at most 256 Routes (`forbidden`), and the port in `host_header` has at most 5 digits. One user can then not make the list of Routes too long for the command line to read.

## Considered Options

- **Storing bindings without enforcing them:** scripts could use the final commands early, but their Routes would silently stay.
- **Looking up names of Upstreams:** the address can change after the check, and the sandbox of the daemon blocks DNS servers on the network.
- **Forbidding shared ports:** catches copy-paste mistakes, but one development server often serves several names.

## Consequences

- `unsupported` is an exception to FR-80, which ignores unknown request fields: a caller must not believe that a Route expires when it does not.
- This replaces FR-49's rule against sharing a port, narrows FR-8 for names, and changes when ADR-0008 releases a port.
- Reading which ports are in use needs `/proc/net` to stay visible in the daemon's unit.
