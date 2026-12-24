# Milestone 1 acceptance checklist

To be done by hand on a real Arch host, or a VM with a **bridged** network, with a second device on the same LAN. It takes about 45 minutes.

Before you start:

- Work at the machine itself, not over SSH: steps 8 and 9 change its address.
- M1 does **not** make this host use its own dnsmasq (that is Milestone 3). So browsers here will not find the zone, and every lookup below names the server: `dig @127.0.0.1`.
- **To abort at any point,** go to [Stop and go back](#stop-and-go-back).

Run the commands from the repository, in one `bash` session, because later steps use the variables.

## 1. Prepare

```sh
sudo pacman -S --needed base-devel git rustup dnsmasq polkit bind curl
mkdir -p ~/m1-acceptance
SHELL=/bin/bash script -a ~/m1-acceptance/log.txt
```

`script` opened a new shell, `bash`, and records everything until you `exit` it. In that shell:

```sh
IFACE=$(ip -4 route show default | awk '{print $5; exit}')
GATEWAY=$(ip -4 route show default | awk '{print $3; exit}')
CIDR=$(ip -4 -brief address show "$IFACE" | awk '{print $3}')
ADDR=${CIDR%/*}
echo "$IFACE $CIDR $GATEWAY"
use_address() {   # use_address <old/prefix> <new/prefix>
  sudo ip address del "$1" dev "$IFACE" && sudo ip address add "$2" dev "$IFACE" &&
    sudo ip route replace default via "$GATEWAY" dev "$IFACE"
}
sudo ss -lntup 'sport = :53'
systemctl is-active dnsmasq; systemctl is-enabled dnsmasq
```

- [ ] The interface and address are those of your LAN. Bridges, containers, and VPNs do not count. If the LAN address is on a bridge such as `br0`, set `include_interfaces = ["br0"]` in step 3.
- [ ] Nothing holds port 53 except possibly `systemd-resolve` on `127.0.0.53` and `127.0.0.54`, or a dnsmasq that belongs to `dnsmasq.service`, which is then `active`. NetworkManager with `dns=dnsmasq` runs a dnsmasq of its own on `127.0.0.1`, and then ours cannot start: remove that setting and restart NetworkManager first. libvirt also runs a dnsmasq, on its bridge `virbr0`, and then ours cannot start. If you see it, add `except-interface=virbr0` to `/etc/dnsmasq.conf` now, before the backup.

Back up, and keep the output of the third command:

```sh
sudo cp -a /etc/dnsmasq.conf ~/m1-acceptance/dnsmasq.conf.backup
sudo grep -vE '^\s*(#|$)' /etc/dnsmasq.conf
sudo sha256sum /etc/dnsmasq.conf
```

- [ ] The second command prints none of `bind-interfaces`, `local-service`, and `local-ttl`. Bootstrap refuses to work with those, and names the line.

## 2. Build and test

```sh
cargo build --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p dns-manager --features integration --test integration --locked \
  --config 'target."cfg(all())".runner="sudo"'
cargo build --release --locked
```

- [ ] Everything passes. The integration suite reports `0 failed`, and changes nothing on the host.

## 3. Install

```sh
sudo install -Dm755 target/release/dns-manager /usr/bin/dns-manager
sudo install -Dm644 packaging/dns-manager.service /etc/systemd/system/dns-manager.service
sudo install -Dm644 packaging/dns-manager.conf /etc/sysusers.d/dns-manager.conf
sudo install -Dm644 packaging/dns-manager.tmpfiles /etc/tmpfiles.d/dns-manager.conf
sudo install -Dm644 packaging/50-dns-manager.rules /usr/share/polkit-1/rules.d/50-dns-manager.rules
sudo install -Dm644 packaging/config.toml /etc/dns-manager/config.toml
printf '\n[[zones]]\nname = "myapp.test"\n' | sudo tee -a /etc/dns-manager/config.toml
sudo systemd-sysusers
sudo systemd-tmpfiles --create dns-manager.conf
sudo systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/dns-manager.service
stat -c '%n %U:%G %a' /var/lib/dns-manager /etc/dnsmasq.d/dns-manager
```

- [ ] `systemd-analyze` says nothing about `dns-manager.service`. A missing `caddy.service` is fine.
- [ ] `/var/lib/dns-manager dns-manager:dns-manager 751` and `/etc/dnsmasq.d/dns-manager dns-manager:dns-manager 755`.

Record the host as it is before the bootstrap:

```sh
snapshot() {
  sudo find /etc/dnsmasq.conf /etc/dnsmasq.d -printf '%p %M %U:%G %l\n' | sort
  sudo find /etc/dnsmasq.conf /etc/dnsmasq.d -type f -exec sha256sum {} + | sort -k2
  echo "dnsmasq: $(systemctl is-active dnsmasq) $(systemctl is-enabled dnsmasq)"
}
snapshot > ~/m1-acceptance/before.txt
```

## 4. Bootstrap

```sh
sudo dns-manager bootstrap --dry-run
snapshot | diff ~/m1-acceptance/before.txt - && echo "nothing changed"
```

- [ ] It lists your interface, who holds port 53, and the changes. The diff of `/etc/dnsmasq.conf` adds exactly one line: `conf-dir=/etc/dnsmasq.d/dns-manager,*.conf # managed by dns-manager`.
- [ ] `nothing changed`.

```sh
sudo dns-manager bootstrap          # answer `n` first
sudo dns-manager bootstrap --yes
sudo dns-manager bootstrap --yes
systemctl is-active dnsmasq; systemctl is-enabled dnsmasq
```

- [ ] The first run ends with `Nothing was changed.`, the last says `This host is prepared. Nothing to change.` Both of the last two name what is next: `sudo systemctl enable --now dns-manager`.
- [ ] dnsmasq is `active` and `enabled`.

## 5. Start the daemon

```sh
sudo systemctl start dns-manager; sleep 5
sudo dns-manager doctor; echo "exit $?"
sudo systemctl enable dns-manager
systemctl status dns-manager --no-pager
sudo dns-manager status
stat -c '%n %U:%G %a' /run/dns-manager
sudo stat -c '%n %U:%G %a' /run/dns-manager/control.sock
cat /etc/dnsmasq.d/dns-manager/dns-manager.conf
```

- [ ] The unit is `active (running)`, and its `Status:` line says `ready, advertising` and your address.
- [ ] `status` says `ready`, your LAN address with `default-route interface` and its name, `myapp.test  applied`, and `dnsmasq is active`.
- [ ] `dns-manager:dns-manager 750` for the directory, and `dns-manager:dns-manager 660` for the socket.

- [ ] `doctor` warns that dns-manager does not start at boot, with `exit 0`. Bootstrap leaves that to you, and the next command does it.

The daemon runs without privileges, so this also shows that polkit let it restart dnsmasq. If it did not, the status names the polkit rule.

## 6. Commands and socket

Join the socket group. The new group needs a new login, or `sg` as here:

```sh
sudo usermod -aG dns-manager "$USER"
for command in status doctor version; do
  sg dns-manager -c "dns-manager $command"; echo "exit $?"
  sg dns-manager -c "dns-manager $command --json"; echo "exit $?"
done
sudo dns-manager reload; sudo dns-manager reload --json
sg dns-manager -c 'curl -s --unix-socket /run/dns-manager/control.sock http://localhost/v1/status'; echo
```

- [ ] Every command ends with `exit 0`. The JSON is one line that starts with `{"ok":true,"data":`.
- [ ] `doctor` shows 8 checks and ends with `Everything is in order.` If it warns, the hint makes sense.
- [ ] `reload` says that the configuration has not changed.

What `doctor` says when something is broken, and the reload through systemd:

```sh
sleep 10   # the reload above may still be at work
sudo systemctl stop dnsmasq
sudo dns-manager doctor; echo "exit $?"
sudo systemctl start dnsmasq
sudo systemctl reload dns-manager; echo "exit $?"
sudo journalctl -u dns-manager --no-pager | tail -3
```

- [ ] While dnsmasq is stopped: `FAIL` for `units` and `dns-answers`, and `exit 5`. (If the daemon was faster and restarted dnsmasq, repeat it.)
- [ ] The reload gives `exit 0`, and the log says `configuration reloaded`.

A user who is not an administrator, a user outside the group, and a request that is too large:

```sh
sudo useradd --no-create-home --groups dns-manager m1member
sudo useradd --no-create-home m1stranger
sudo -u m1member dns-manager status > /dev/null; echo "exit $?"
sudo -u m1member dns-manager reload; echo "exit $?"
sudo -u m1stranger dns-manager status; echo "exit $?"
head -c 70000 /dev/zero | sudo curl -s -w '\n%{http_code}\n' --data-binary @- \
  --unix-socket /run/dns-manager/control.sock http://localhost/v1/reload
sudo userdel m1member; sudo userdel m1stranger
```

- [ ] In this order: `exit 0`, `exit 3`, `exit 3`, and HTTP status `413`. Both refusals say `error[forbidden]` with a hint.

A new zone, and a mistake in the file:

```sh
printf '\n[[zones]]\nname = "second.test"\n' | sudo tee -a /etc/dns-manager/config.toml
sudo dns-manager reload; sleep 10; dig +short @127.0.0.1 x.second.test
printf '\n[[zones]]\nname = "no spaces.test"\n' | sudo tee -a /etc/dns-manager/config.toml
sudo dns-manager reload; echo "exit $?"
sudo dns-manager status
sudo sed -i '/^\[\[zones\]\]$/{N;/no spaces/d}' /etc/dns-manager/config.toml   # only that block
sudo dns-manager reload
```

- [ ] `x.second.test` gives your address.
- [ ] The bad file gives `exit 2`, names `zones[2].name`, and the status still shows both zones, with a warning.
- [ ] The last reload succeeds, and the warning is gone.

## 7. DNS answers

On this host:

```sh
dig +short @127.0.0.1 myapp.test
dig +short @127.0.0.1 a.b.myapp.test
dig @127.0.0.1 AAAA api.myapp.test | grep -E 'status|ANSWER:'
dig +short @"$ADDR" api.myapp.test
dig +short @127.0.0.1 archlinux.org
```

- [ ] Your address for the first two and the fourth. The AAAA answer has `status: NOERROR` and `ANSWER: 0`. The last one gives a public address.

If this host has a firewall, other devices need port 53. Use the line for yours. Step 12 undoes it:

```sh
sudo ufw allow in on "$IFACE" to any port 53                      # ufw
sudo firewall-cmd --add-service=dns                               # firewalld, until the next reload
sudo iptables -I INPUT -i "$IFACE" -p udp --dport 53 -j ACCEPT    # own iptables rules, until reboot
sudo iptables -I INPUT -i "$IFACE" -p tcp --dport 53 -j ACCEPT
```

On a laptop in the same network, with the address of this host in place of `<address>`:

```sh
nslookup api.myapp.test <address>
nslookup archlinux.org <address>
```

On a phone: in the settings of the Wi-Fi network, set the DNS server by hand to this host only, and turn off "Private DNS" (Android) or iCloud Private Relay (iOS). A DNS lookup app, or the browser at `http://api.myapp.test:<port>` with something listening there, then shows it.

- [ ] The second device gets this host's address for `api.myapp.test`, and still resolves other names.

A device in another subnet gets no answer. That is intended (`local-service`).

## 8. Address change

Move this host to another address. **Best:** switch to another Wi-Fi network, or plug in or unplug the cable while Wi-Fi is on. **In a VM or without a second network,** pick a free address in the same subnet:

```sh
NEW=192.168.1.250   # a free one in YOUR subnet
use_address "$CIDR" "$NEW/${CIDR#*/}"
```

At once after the change:

```sh
NEW=${NEW:-$(ip -4 route get 1.1.1.1 | grep -oP 'src \K\S+')}; echo "$NEW"
SECONDS=0
until dig +short +tries=1 +time=1 @127.0.0.1 api.myapp.test | grep -qxF "$NEW"; do sleep 1; done; echo "after $SECONDS s"
sudo dns-manager status
sudo journalctl -u dns-manager --no-pager | grep 'advertised address changed' | tail -1
```

- [ ] At most about 40 s with the default settings: a poll every 30 s, 2 s to confirm, at most 5 s between applies, and the restart. (`Ctrl+C` if it takes longer, and keep the log.)
- [ ] The status names the new address, and warns that other devices may use the old one.
- [ ] The second device gets the new address from this host. Its DNS server setting has to change to it too.

Go back to the first network, or run `use_address "$NEW/${CIDR#*/}" "$CIDR"`. Then run `unset NEW`.

- [ ] The old address is served again.

Disconnect from every network for a minute:

- [ ] `sudo dns-manager status` says `degraded`, `127.0.0.1`, and what to do. After you reconnect, it is `ready` again.

## 9. VPN

If you use one, connect it, wait 40 s, and run `sudo dns-manager status`.

- [ ] The address is still that of the LAN, not of the tunnel.

## 10. Restarts and damage

```sh
sudo dns-manager status --json | grep -oE '"id":"[0-9a-f-]{36}"|"revision":[0-9]+'
sudo systemctl restart dns-manager; sleep 5
sudo dns-manager status --json | grep -oE '"id":"[0-9a-f-]{36}"|"revision":[0-9]+'
```

- [ ] The same id and revision before and after.

```sh
sudo setpriv --reuid dns-manager --regid dns-manager --init-groups dns-manager daemon; echo "exit $?"
systemctl is-active dns-manager
```

- [ ] The second instance ends with `exit 3` and names `/run/dns-manager/daemon.lock`. The first is still `active`.

```sh
sudo systemctl stop dns-manager
dig +short @127.0.0.1 api.myapp.test      # dnsmasq answers without the daemon
echo '{broken' | sudo tee /var/lib/dns-manager/state.json
sudo systemctl start dns-manager; sleep 5
sudo dns-manager status
sudo journalctl -u dns-manager --no-pager | grep 'loaded a backup'
sudo sh -c 'ls -l /var/lib/dns-manager'
sudo dns-manager status --json | grep -oE '"id":"[0-9a-f-]{36}"'
sudo systemctl restart dns-manager; sleep 5; sudo dns-manager status
```

- [ ] The status is served with a warning that names the backup, the log says the same, the damaged file is kept as `state.json.corrupt.<time>`, and the id is still the same. After the last restart the warning is gone.

A configuration that dnsmasq rejects:

```sh
echo 'local-ttl=5' | sudo tee -a /etc/dnsmasq.conf
printf '\n[[zones]]\nname = "third.test"\n' | sudo tee -a /etc/dns-manager/config.toml
sudo dns-manager reload; sleep 10; sudo dns-manager status
dig +short @127.0.0.1 api.myapp.test
sudo sed -i '/^local-ttl=5$/d' /etc/dnsmasq.conf
sleep 40; sudo dns-manager status; dig +short @127.0.0.1 api.third.test
```

- [ ] First: `the last apply failed, the previous configuration is in use`, and the first zone still works. Then: it recovers by itself, and `third.test` is served.

Reboot, go to the repository, and record again:

```sh
SHELL=/bin/bash script -a ~/m1-acceptance/log.txt
```

In the new shell, first run the second block of step 1 again, and define the function `snapshot` of step 3 without its last line, which would overwrite `before.txt`. Then:

```sh
systemctl is-active dnsmasq dns-manager
sudo dns-manager status; dig +short @127.0.0.1 api.myapp.test
```

- [ ] Both are `active`, and the zone is served without any action.

## 11. Teardown

```sh
sudo dns-manager teardown --dry-run
sudo dns-manager teardown --yes
snapshot | diff ~/m1-acceptance/before.txt - && echo "exactly as before"
sudo cmp /etc/dnsmasq.conf ~/m1-acceptance/dnsmasq.conf.backup && echo "same bytes"
systemctl is-active dns-manager
```

- [ ] `exactly as before` and `same bytes`. dns-manager is `inactive`, and dnsmasq is as it was before the bootstrap.
- [ ] It warns that `dns-manager.service` still starts at boot. The next step takes care of that.

## 12. Uninstall

```sh
sudo systemctl disable dns-manager
sudo rm /usr/bin/dns-manager /etc/systemd/system/dns-manager.service \
  /etc/sysusers.d/dns-manager.conf /etc/tmpfiles.d/dns-manager.conf \
  /usr/share/polkit-1/rules.d/50-dns-manager.rules
sudo rm -r /etc/dns-manager /var/lib/dns-manager /run/dns-manager
sudo rmdir /etc/dnsmasq.d/dns-manager
sudo rmdir --ignore-fail-on-non-empty /etc/dnsmasq.d
sudo systemctl daemon-reload
sudo gpasswd --delete "$USER" dns-manager
sudo userdel dns-manager
```

Undo the firewall rule of step 7, with the line for the one you added:

```sh
sudo ufw delete allow in on "$IFACE" to any port 53
sudo firewall-cmd --remove-service=dns
sudo iptables -D INPUT -i "$IFACE" -p udp --dport 53 -j ACCEPT
sudo iptables -D INPUT -i "$IFACE" -p tcp --dport 53 -j ACCEPT
```

Then set the DNS server of the phone back to automatic, and end the recording with `exit`.

## 13. Report

Post `~/m1-acceptance/log.txt`, or the relevant parts, on the acceptance issue. It holds your host name and local addresses, so look through it first. File an issue for each box that you could not tick, with this output:

```sh
sudo dns-manager status --json; sudo dns-manager doctor
sudo journalctl -u dns-manager -u dnsmasq -b --no-pager | tail -100
```

## Stop and go back

First the line of step 10, if it is still there, because the teardown restores the original file only if nothing else changed in it:

```sh
sudo sed -i '/^local-ttl=5$/d' /etc/dnsmasq.conf
sudo dns-manager teardown --yes
sudo systemctl disable --now dns-manager
sudo cmp /etc/dnsmasq.conf ~/m1-acceptance/dnsmasq.conf.backup && echo "same bytes"
```

If the teardown refuses or fails, or the bytes differ, do it by hand:

```sh
sudo systemctl disable --now dns-manager
sudo cp -a ~/m1-acceptance/dnsmasq.conf.backup /etc/dnsmasq.conf
sudo rm -r /etc/dnsmasq.d/dns-manager
sudo systemctl restart dnsmasq            # or `disable --now`, if you did not use it before
```

Then undo what the steps themselves changed:

- **Address, if you stopped in step 8:** `use_address "$NEW/${CIDR#*/}" "$CIDR"` in the same shell. Otherwise reconnect to the network, or reboot: the change was never saved.
- **Users, if you stopped in step 6:** `sudo userdel m1member; sudo userdel m1stranger`.
- **Everything else,** including the firewall rule and the DNS server of the phone: step 12. It may say that something is already gone.

This host's own name resolution never depended on dns-manager.
