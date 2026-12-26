# Integration suite

Runs the real `dns-manager` binary, a real dnsmasq, and a real Caddy on a small LAN: this host, and one other device.

## Run it

It needs root, and `dnsmasq`, `caddy`, `curl`, `openssl`, `dbus-daemon`, `ip`, `unshare`, `setpriv`, `mount`, `getent`, `timeout`, and `pkaction`. On Arch:

```sh
sudo pacman -S --needed dnsmasq caddy curl openssl dbus iproute2 polkit util-linux
```

The workflow `Integration` installs the Caddy release that the golden files are checked against, 2.11.7, and checks its checksum.

This builds as you and runs only the tests as root, so no file in `target/` ends up owned by root:

```sh
cargo test -p dns-manager --features integration --test integration --locked \
  --config 'target."cfg(all())".runner="sudo"'
```

Add the name of a test at the end to run only that one, and `-- --nocapture` to see its output. A run takes a minute or two. `-- --nocapture routes_registered` prints how long ten registrations with `--no-wait` took, and how often Caddy was reloaded for them.

Without `--features integration` the suite is not even built. With it, a missing program or missing root is a failure, not a skipped test.

## What it does to your machine

Nothing. Each test runs in network, mount, and PID namespaces of its own. `/etc`, `/run`, and `/var/lib` are empty in-memory file systems there, filled with fixtures. When a test ends or is killed, the kernel ends its processes and drops its interfaces and mounts.

A dnsmasq or Caddy that already runs on your machine is not touched, and its ports are not in the way.

No trust store changes. The fixture's Caddyfile sets `skip_install_trust`, `/etc` and `/usr/local/share/ca-certificates` are in-memory inside a test, and the clients are told of the local authority on their command line. Each test also compares every file in the trust stores of your machine before and after it, and fails if one changed.

## When a test fails

The message starts with the subsystem and the artifact, such as `[dnsmasq: /etc/dnsmasq.d/dns-manager/dns-manager.conf]`. Before it come the status, the logs of the daemon and of dnsmasq, and the files involved.

## What is real, and what is not

| Part | In the suite |
|---|---|
| `dns-manager` daemon, CLI, `bootstrap`, `teardown` | real, at the real paths, the daemon as the user `dns-manager` |
| dnsmasq | real, on port 53, reading `/etc/dnsmasq.conf` |
| Caddy | real, on ports 80 and 443, as the user `caddy`, with the XDG directories and the admin socket of Arch. It issues certificates with its own local authority |
| Caddyfile | a fixture: the admin socket, a site for every other HTTP name, `conf.d`, and `skip_install_trust`, which the file of Arch does not have |
| Clients | `curl` on the host and on the LAN device, and `openssl s_client` for the WebSocket, on the host only. Names are resolved by dnsmasq |
| Apps behind Routes | threads of the test that speak just enough HTTP, and echo on an upgraded connection. No WebSocket frames |
| Interface | one end of a veth pair called `lan0`. The other end is in the namespace of the LAN device |
| systemd-resolved | only its sockets on `127.0.0.53:53`, which dnsmasq must not claim |
| System bus | a private `dbus-daemon` |
| **systemd** | **a stand-in** (`systemd.rs`) that starts, stops, reloads, and enables the three services |
| A Milestone 1 host | `bootstrap` of this version while Caddy is not installed, with the version of its record set back to 1. The programs of Milestone 1 do not run |

The stand-in reads no unit file. What it runs follows the units: for Caddy `caddy validate` before the start, `caddy run`, and `caddy reload --force`, and `sd_notify` for readiness. These were written from what is known about the unit of Arch, not read from an installed package. The stand-in keeps systemd's default limit of 5 starts in 10 seconds, except for Caddy, which has the 10 starts in 4 hours of the unit of Arch (`StartLimitBurst=10`, `StartLimitIntervalSec=14400`), and it applies no sandbox. An archived copy of that unit also has `ProtectSystem=strict` and `MemoryDenyWriteExecute`. The stand-in lets the daemon's user only reload and restart dnsmasq and Caddy, as the polkit rule does.

So the suite does **not** test:

- `packaging/`: the units and their sandbox (`ReadWritePaths=`, `MemoryDenyWriteExecute=` for `caddy adapt`), the polkit rule itself, `sysusers`, or `tmpfiles`.
- Caddy's attempt to install its authority into a trust store, which `skip_install_trust` turns off.
- A request from a public address, and public certificates of a user's own sites: a test has no network.
- Arch's versions of Caddy and dnsmasq.

The acceptance checklists of [Milestone 1](../../../../docs/acceptance/milestone-1.md) and [Milestone 2](../../../../docs/acceptance/milestone-2.md) cover a real host with the real systemd.

## Add a test

```rust
#[test]
fn a_sentence_about_the_behaviour() {
    isolated(|host| {
        host.set_up(); // bootstrap, start the daemon, wait until it is ready
        let status = host.data(User::Operator, &["status", "--json"]);
        host.assert_serves(ZONE, HOST);
        // For a Route: `App::start` behind it, and `web::fetch` in front.
    });
}
```

Wait with `eventually` or `wait_for_status`, which have a deadline, and not with a sleep. Change the host only inside `isolated`.
