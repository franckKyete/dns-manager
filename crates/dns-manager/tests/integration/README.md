# Integration suite

Runs the real `dns-manager` binary and a real dnsmasq on a small LAN: this host, and one other device.

## Run it

It needs root, and `dnsmasq`, `dbus-daemon`, `ip`, `unshare`, `setpriv`, `mount`, `getent`, `timeout`, and `pkaction`. On Arch:

```sh
sudo pacman -S --needed dnsmasq dbus iproute2 polkit util-linux
```

This builds as you and runs only the tests as root, so no file in `target/` ends up owned by root:

```sh
cargo test -p dns-manager --features integration --test integration --locked \
  --config 'target."cfg(all())".runner="sudo"'
```

Add the name of a test at the end to run only that one, and `-- --nocapture` to see its output. A run takes less than a minute.

Without `--features integration` the suite is not even built. With it, a missing program or missing root is a failure, not a skipped test.

## What it does to your machine

Nothing. Each test runs in network, mount, and PID namespaces of its own. `/etc`, `/run`, and `/var/lib` are empty in-memory file systems there, filled with fixtures. When a test ends or is killed, the kernel ends its processes and drops its interfaces and mounts.

A dnsmasq that already runs on your machine is not touched, and its port 53 is not in the way.

## When a test fails

The message starts with the subsystem and the artifact, such as `[dnsmasq: /etc/dnsmasq.d/dns-manager/dns-manager.conf]`. Before it come the status, the logs of the daemon and of dnsmasq, and the files involved.

## What is real, and what is not

| Part | In the suite |
|---|---|
| `dns-manager` daemon, CLI, `bootstrap`, `teardown` | real, at the real paths, the daemon as the user `dns-manager` |
| dnsmasq | real, on port 53, reading `/etc/dnsmasq.conf` |
| Interface | one end of a veth pair called `lan0`. The other end is in the namespace of the LAN device |
| systemd-resolved | only its sockets on `127.0.0.53:53`, which dnsmasq must not claim |
| System bus | a private `dbus-daemon` |
| **systemd** | **a stand-in** (`systemd.rs`) that starts and stops the two services |

The stand-in keeps systemd's limit of 5 starts in 10 seconds, and lets the daemon's user only restart dnsmasq, as polkit does. It reads no unit file. So the suite does **not** test `packaging/`: the unit and its sandbox, the polkit rule, `sysusers`, or `tmpfiles`. The [acceptance checklist](../../../../docs/acceptance/milestone-1.md) covers those with the real systemd.

## Add a test

```rust
#[test]
fn a_sentence_about_the_behaviour() {
    isolated(|host| {
        host.set_up(); // bootstrap, start the daemon, wait until it is ready
        let status = host.data(User::Operator, &["status", "--json"]);
        host.assert_serves(ZONE, HOST);
    });
}
```

Wait with `eventually` or `wait_for_status`, which have a deadline, and not with a sleep. Change the host only inside `isolated`.
