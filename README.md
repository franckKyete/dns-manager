# dns-manager

A daemon and CLI for Arch Linux that manages local DNS (dnsmasq) and reverse proxying (Caddy) for development hostnames across LAN address changes.

Under construction. Milestone 1 (DNS) and Milestone 2 (routing) are implemented, see [`docs/plans/milestone-2-routing.md`](docs/plans/milestone-2-routing.md). Trusting the local certificate authority comes later, so browsers warn about HTTPS names until then.

## Use

Names are served in Zones, which come from `/etc/dns-manager/config.toml` or from `zone add`. A Route sends one name of a Zone to an app.

```sh
sudo dns-manager bootstrap                     # once; prepares dnsmasq and Caddy
dns-manager register api.myapp.test --port 8080
dns-manager register web.myapp.test --allocate-port   # reserves a port and prints it
dns-manager list
dns-manager unregister api.myapp.test
sudo dns-manager zone add other.test --tls http-only
dns-manager status && dns-manager doctor
```

`register` returns once Caddy serves the Route. Each call waits for a reload of its own, so use `--no-wait` to register many at once. `dns-manager --help` lists every command.

Good to know:

- Routes need Caddy (`sudo pacman -S caddy`). Without it, bootstrap prepares DNS only; run it again after installing Caddy.
- Every site of dns-manager drops requests from public addresses. Caddy's own redirect from HTTP to HTTPS still answers them; only the HTTPS request that follows is dropped.
- An Upstream on port 80 or 443 of this host needs `--host-header`. Only loopback and the advertised address count as this host, so do not point a Route back at Caddy through another address, such as that of `docker0`.
- A wildcard Route (`--wildcard`) covers the names one level below it, and others need `--override` to register one of them. On a Zone's own name it yields to them.
- A Caddy that does not start is not started over and over, since systemd soon refuses it for 4 hours. After repairing the cause, run `sudo systemctl reset-failed caddy && sudo systemctl start caddy`. `sudo dns-manager reload` also makes dns-manager try once, unless it has already started Caddy 6 times in 4 hours.

## Upgrade from Milestone 1

1. Install Caddy, if Routes are wanted.
2. Install the new binary and files, from a checkout after `cargo build --release --locked`. Keep your `/etc/dns-manager/config.toml`: do not install `packaging/config.toml` over it, which would remove your Zones. Copy only its `[ports]` part into yours, and only if you want to change the ports.

   ```sh
   sudo install -Dm755 target/release/dns-manager /usr/bin/dns-manager
   sudo install -Dm644 packaging/dns-manager.service /etc/systemd/system/dns-manager.service
   sudo install -Dm644 packaging/dns-manager.tmpfiles /etc/tmpfiles.d/dns-manager.conf
   ```

3. Run these, in this order:

   ```sh
   sudo systemd-tmpfiles --create
   sudo systemctl daemon-reload
   sudo dns-manager bootstrap
   sudo systemctl restart dns-manager
   ```

## Development

The tests need `dnsmasq` and Caddy 2.11.7 (the version that CI installs) on the path.

```sh
cargo build --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

- `crates/dns-manager-core`: every rule that can be tested without a terminal, a socket, or root.
- `crates/dns-manager`: the `dns-manager` binary: arguments, human output, and the process lifecycle.

Two more ways of testing:

- The [integration suite](crates/dns-manager/tests/integration/README.md) runs the real program and a real dnsmasq in network namespaces. It needs root, so `cargo test` leaves it out.
- The acceptance checklists of [Milestone 1](docs/acceptance/milestone-1.md) and [Milestone 2](docs/acceptance/milestone-2.md) are done by hand on a real Arch host, with systemd and a second device.
