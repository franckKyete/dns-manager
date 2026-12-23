# dns-manager

A daemon and CLI for Arch Linux that manages local DNS (dnsmasq) and reverse proxying (Caddy) for development hostnames across LAN address changes.

Under construction. The current work is Milestone 1, described in [`docs/plans/milestone-1-foundation.md`](docs/plans/milestone-1-foundation.md).

## Development

```sh
cargo build --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

- `crates/dns-manager-core`: every rule that can be tested without a terminal, a socket, or root.
- `crates/dns-manager`: the `dns-manager` binary: arguments, human output, and the process lifecycle.
