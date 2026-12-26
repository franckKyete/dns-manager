# Milestone 2 acceptance checklist

To be done by hand on a real Arch host, or a VM with a **bridged** network, with a second device on the same LAN. It takes about 90 minutes.

There are two runs:

- **Run A** (steps 1 to 17): a clean host, on which dns-manager is not installed.
- **Run B** (step 18): a host that Milestone 1 prepared, upgraded to Milestone 2.

Before you start:

- Work at the machine itself, not over SSH: step 15 adds an address to its network interface.
- This host still does not use its own dnsmasq (that is Milestone 3). So browsers here will not find the Zone, and every command below names the address: `dig @127.0.0.1` and `curl --resolve`.
- **Certificate warnings are expected.** Zones use Caddy's own local authority, which nothing trusts until Milestone 5. So the commands use `curl -k`, and browsers warn.
- **To abort at any point,** go to [Stop and go back](#stop-and-go-back).

Run the commands from the repository, in one `bash` session, because later steps use the variables and functions.

[What was tried before this run](#what-was-tried-before-this-run) says which steps were run in an Ubuntu container. Nothing here has been run on Arch.

## 1. Prepare

```sh
sudo pacman -S --needed base-devel git rustup dnsmasq caddy polkit bind curl openssl python iproute2 util-linux dbus
mkdir -p ~/m2-acceptance
SHELL=/bin/bash script -a ~/m2-acceptance/log.txt
```

`script` opened a new shell, `bash`, and records everything until you `exit` it. In that shell, paste this block, and paste it again in every new shell (after a reboot, and for Run B):

```sh
IFACE=$(ip -4 route show default | awk '{print $5; exit}')
CIDR=$(ip -4 -brief address show "$IFACE" | awk '{print $3}')
ADDR=${CIDR%/*}
echo "$IFACE $ADDR"
# dns-manager as yourself. `sudo -u` picks up the new group without a new login.
dm() { sudo -u "$USER" dns-manager "$@"; }
# A request to a name of this host, from this host.
here() { curl -sk --resolve "$1:443:$ADDR" "https://$1/" -w ' [%{http_code}]\n'; }
# Install on a host that does not have dns-manager yet (steps 4 and 18). From the repository.
install_m2() {
  if [ -e /etc/dns-manager/config.toml ]; then
    echo 'STOP: /etc/dns-manager/config.toml exists. Do not go on: uninstall or back up first.'; return 1
  fi
  sudo install -Dm755 target/release/dns-manager /usr/bin/dns-manager
  sudo install -Dm644 packaging/dns-manager.service /etc/systemd/system/dns-manager.service
  sudo install -Dm644 packaging/dns-manager.conf /etc/sysusers.d/dns-manager.conf
  sudo install -Dm644 packaging/dns-manager.tmpfiles /etc/tmpfiles.d/dns-manager.conf
  sudo install -Dm644 packaging/50-dns-manager.rules /usr/share/polkit-1/rules.d/50-dns-manager.rules
  sudo install -Dm644 packaging/config.toml /etc/dns-manager/config.toml
  printf '\n[[zones]]\nname = "myapp.test"\n' | sudo tee -a /etc/dns-manager/config.toml
}
snapshot() {
  # Without autosave.json, which Caddy writes itself at each reload.
  sudo find /etc/dnsmasq.conf /etc/dnsmasq.d /etc/caddy ! -name autosave.json -printf '%p %M %u:%g %l\n' | sort
  sudo find /etc/dnsmasq.conf /etc/dnsmasq.d /etc/caddy -type f ! -name autosave.json -exec sha256sum {} + | sort -k2
  for unit in dnsmasq caddy; do
    echo "$unit: $(systemctl is-active $unit) $(systemctl is-enabled $unit)"
  done
}
```

```sh
command -v dns-manager || echo "not installed"; ls -d /var/lib/dns-manager
sudo ss -lntup '( sport = :53 or sport = :80 or sport = :443 )'
caddy version; pacman -Q caddy dnsmasq systemd
systemctl is-active dnsmasq caddy; systemctl is-enabled dnsmasq caddy
grep -n '^[[:space:]]*import' /etc/caddy/Caddyfile
```

- [ ] `not installed`, and `/var/lib/dns-manager` does not exist. **If either is there, stop here:** this run is for a clean host, and step 17 deletes `/etc/dns-manager` and `/var/lib/dns-manager`.
- [ ] The interface and address are those of your LAN. If the LAN address is on a bridge such as `br0`, set `include_interfaces = ["br0"]` in step 4.
- [ ] Ports 80 and 443 are free or held by `caddy`. Port 53 is as in step 1 of the [Milestone 1 checklist](milestone-1.md): free, `systemd-resolve` on `127.0.0.53`/`54`, or the dnsmasq of `dnsmasq.service`.
- [ ] The Caddyfile has `import /etc/caddy/conf.d/*`, **with the absolute path**. Steps 11 and 12 put sites there. If the line is missing, copy the file first (`sudo cp -a /etc/caddy/Caddyfile ~/m2-acceptance/Caddyfile.original`), add the line now, and put the copy back after the last run. A relative import cannot be checked by dns-manager (ADR-0007): record that, and make it absolute for this run.

## 2. Look at Arch's Caddy unit

The integration suite and the container run only guessed this unit. Keep the output.

```sh
systemctl cat caddy
systemctl show caddy -p ExecReload -p StartLimitBurst -p StartLimitIntervalUSec -p Restart \
  -p ProtectSystem -p NoNewPrivileges -p MemoryDenyWriteExecute -p PrivateTmp -p ReadWritePaths -p User -p Type
```

- [ ] Recorded: whether the reload line has `--force`: `________`
- [ ] Recorded: `StartLimitBurst`, `StartLimitIntervalUSec`, and `Restart=`: `________`

Without `--force`, Caddy skips a reload of an unchanged configuration. That is fine for dns-manager, which reloads because its file changed. If `Restart=` is not `no`, a Caddy that cannot start also uses up the start limit by itself: record it, because it matters in step 14.

Back up:

```sh
# Never over an earlier backup.
[ -e ~/m2-acceptance/dnsmasq.conf.backup ] || sudo cp -a /etc/dnsmasq.conf ~/m2-acceptance/dnsmasq.conf.backup
[ -e ~/m2-acceptance/caddy.backup ] || sudo cp -a /etc/caddy ~/m2-acceptance/caddy.backup
[ -d /etc/dnsmasq.d ] && touch ~/m2-acceptance/had-dnsmasq.d
sudo grep -vE '^\s*(#|$)' /etc/dnsmasq.conf
sudo caddy adapt --config /etc/caddy/Caddyfile > /dev/null; echo "exit $?"
ls -l /etc/ca-certificates/trust-source/anchors/ > ~/m2-acceptance/anchors.before
sudo ls /var/lib/caddy/.local /var/lib/caddy/pki /var/lib/caddy/caddy/pki
```

- [ ] dnsmasq.conf has none of `bind-interfaces`, `local-service`, and `local-ttl`, and `caddy adapt` ends with `exit 0`.
- [ ] Recorded: whether Caddy already had a local authority (the last command). If it did, step 7 may show nothing about installing it.

## 3. Build and test

```sh
git rev-parse --short HEAD
cargo build --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p dns-manager --all-targets --features integration --locked -- -D warnings
cargo test --workspace --locked
cargo test -p dns-manager --features integration --test integration --locked \
  --config 'target."cfg(all())".runner="sudo"'
cargo build --release --locked
```

- [ ] Everything passes. The integration suite reports `0 failed`, and changes nothing on the host.

## 4. Install

```sh
install_m2
sudo systemd-sysusers
sudo systemd-tmpfiles --create dns-manager.conf
sudo systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/dns-manager.service
stat -c '%n %U:%G %a' /var/lib/dns-manager /etc/dnsmasq.d/dns-manager /etc/caddy/dns-manager
snapshot > ~/m2-acceptance/before.txt
```

- [ ] `systemd-analyze` says nothing about `dns-manager.service`.
- [ ] `/var/lib/dns-manager dns-manager:dns-manager 751`, and `dns-manager:dns-manager 755` for the other two.

## 5. Bootstrap, firewall, daemon

```sh
sudo dns-manager bootstrap --dry-run
snapshot | diff ~/m2-acceptance/before.txt - && echo "nothing changed"
sudo dns-manager bootstrap          # answer `n` first
sudo dns-manager bootstrap --yes
sudo dns-manager bootstrap --yes
systemctl is-active dnsmasq caddy; systemctl is-enabled dnsmasq caddy
```

- [ ] The dry run names who holds ports 53, 80, and 443. It adds exactly one line to `/etc/dnsmasq.conf`, and exactly one to the Caddyfile: `import /etc/caddy/dns-manager/*.caddy # managed by dns-manager`. It enables, starts, restarts, or reloads dnsmasq and Caddy as needed. `nothing changed` follows.
- [ ] The first run ends with `Nothing was changed.`, the last says that there is nothing to change.
- [ ] Both units are `active` and `enabled`.

If this host has a firewall, other devices need ports 53, 80, and 443. **First record what is already allowed** (`sudo ufw status`, `sudo firewall-cmd --list-services`, or `sudo iptables -S INPUT`). Add only what is missing, and in step 17 remove only what you added. Paste the block of **your** firewall only.

ufw:

```sh
sudo ufw allow in on "$IFACE" to any port 53
sudo ufw allow in on "$IFACE" to any port 80,443 proto tcp
```

firewalld, until the next reload:

```sh
sudo firewall-cmd --add-service=dns --add-service=http --add-service=https
```

Your own iptables rules, until a reboot:

```sh
for rule in "udp 53" "tcp 53" "tcp 80" "tcp 443"; do
  sudo iptables -I INPUT -i "$IFACE" -p ${rule% *} --dport ${rule#* } -j ACCEPT
done
```

```sh
sudo systemctl enable --now dns-manager; sleep 5
sudo usermod -aG dns-manager "$USER"
dm status
dm doctor; echo "exit $?"
```

- [ ] `status` says `ready`, your address, `myapp.test  applied, proxy applied`, `dnsmasq is active`, and `caddy is active`.
- [ ] `doctor` says `Everything is in order.` with `exit 0`, including `ports-80-443`, `caddy-import`, and `routes`.

The sandbox of the daemon:

```sh
PID=$(systemctl show dns-manager -p MainPID --value)
grep -E '^(Uid|CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/$PID/status
awk '$5 == "/" || $5 ~ /^\/etc\/(caddy|dnsmasq)/ {print $5, $6}' /proc/$PID/mountinfo
systemctl show dns-manager -p MemoryDenyWriteExecute -p ProtectSystem -p IPAddressDeny -p ReadWritePaths
sudo journalctl -u dns-manager -b --no-pager | grep -iE 'warn|error'
```

- [ ] Not root, both capability sets are zero, `NoNewPrivs: 1`, `Seccomp: 2`. `/` is `ro`, and only the two Managed Directories below `/etc` are `rw`. `MemoryDenyWriteExecute=yes`.
- [ ] The journal has no warning that the Caddyfile cannot be checked.

## 6. Run an app

In a **second terminal**, and leave it running until step 17:

```sh
mkdir -p ~/m2-acceptance/app && echo 'hello from the app' > ~/m2-acceptance/app/index.html
python -m http.server 3005 --bind 127.0.0.1 --directory ~/m2-acceptance/app
```

Do not start it yet if you want to see the "does not answer" page in step 7.

## 7. One `register` (exit criterion 2)

Before the app of step 6 runs:

```sh
MARK=$(date '+%F %T')
TIMEFORMAT='took %R s'
time dm register api.myapp.test --port 3005; echo "exit $?"
dig +short @127.0.0.1 api.myapp.test
here api.myapp.test
```

- [ ] `api.myapp.test -> http://localhost:3005 is served.`, `exit 0`.
- [ ] Your address, then a page `api.myapp.test does not answer` with `[502]`.

Start the app (step 6), then:

```sh
here api.myapp.test
dm get api.myapp.test
echo | openssl s_client -connect "$ADDR:443" -servername api.myapp.test 2>/dev/null |
  openssl x509 -noout -issuer -ext subjectAltName
curl -sS --resolve "api.myapp.test:443:$ADDR" https://api.myapp.test/; echo "exit $?"
curl -si --resolve "api.myapp.test:80:$ADDR" http://api.myapp.test/ | head -3
```

- [ ] `hello from the app` `[200]`, without another dns-manager command. `get` says `Applied  yes`.
- [ ] The issuer is `Caddy Local Authority`, for `*.myapp.test`.
- [ ] Without `-k`, `curl` refuses the certificate (`exit 60`). That is expected.
- [ ] HTTP answers `308` to HTTPS.

**On the second device,** set its DNS server by hand to this host only (turn off "Private DNS" or iCloud Private Relay on a phone), with `<address>` the address of this host:

```sh
nslookup api.myapp.test <address>
curl -k --resolve api.myapp.test:443:<address> https://api.myapp.test/
```

Then open `https://api.myapp.test/` in its browser, and accept the warning.

- [ ] The second device gets this host's address, and `hello from the app`, both with `curl` and in the browser.

## 8. What Caddy does about its certificate authority

```sh
sudo journalctl -u caddy --since "$MARK" --no-pager -o cat |
  grep -E 'pki\.ca|trust|certutil|JAVA_HOME|sudo|"level":"error"'
sudo journalctl --since "$MARK" --no-pager | grep -E 'sudo.*( caddy :|user=caddy)'
ls -l /etc/ca-certificates/trust-source/anchors/ | diff ~/m2-acceptance/anchors.before - && echo "trust store unchanged"
trust list | grep -i 'caddy local'
systemctl is-active caddy
```

- [ ] Caddy only logs it: an attempt such as `installing root certificate`, then `failed to install root certificate`. It may repeat on every reload. No password prompt hangs, Caddy stays `active`, and step 7 worked.
- [ ] `trust store unchanged`, and `trust list` shows nothing of Caddy.
- [ ] Recorded, the exact lines: `________`

If the trust store **did** change, that contradicts ADR-0010. File a ticket, remove what was added (`sudo trust anchor --remove <file>` or delete the new file, then `sudo update-ca-trust`), and go on.

## 9. A registration takes less than 2 seconds (NFR-1)

Through the real systemd, with a pause so that no earlier reload delays it:

```sh
TIMEFORMAT='took %R s'
for n in 1 2 3 4 5; do sleep 3; time dm register t$n.myapp.test --port 3005; done
```

- [ ] Every time is below 2 s. Recorded: `________` (and the first one, from step 7: `________`)

## 10. Ten Routes, one reload (exit criterion 3)

```sh
sleep 3; MARK=$(date '+%F %T')
time for i in $(seq 1 10); do dm register r$i.myapp.test --port 3005 --no-wait > /dev/null; done
sleep 5
sudo journalctl -u caddy --since "$MARK" --no-pager | grep -c 'Reloaded '
for i in $(seq 1 10); do here r$i.myapp.test; done
dm list
```

- [ ] `1` reload, ten times `hello from the app` `[200]`, and every Route applied.

If it says `2`, the loop took longer than the 500 ms in which changes are collected. Record the loop's time, and repeat with `unregister --no-wait` of the ten in between.

## 11. Refused names and Upstreams (exit criterion 5)

```sh
refuse() { dm register "$@"; echo "exit $?"; }
refuse x.other.test --port 3005                            # zone-not-managed, 4
refuse ca.myapp.test --port 3005                           # name-reserved, 3
refuse 'bad name.myapp.test' --port 3005                   # invalid-hostname, 2
refuse up.myapp.test --upstream http://8.8.8.8:8000        # upstream-forbidden, 3
refuse up.myapp.test --upstream http://example.com:8000    # upstream-forbidden, 3
refuse up.myapp.test --upstream http://127.0.0.1:80        # upstream-forbidden, 3
refuse up.myapp.test --port 3005 --lease 1m                # unsupported, 2

sudo useradd --no-create-home --groups dns-manager m2member
sudo -u m2member dns-manager register up.myapp.test --upstream http://example.com:8000 --allow-remote
echo "exit $?"                                             # forbidden, 3
sudo -u m2member dns-manager register api.myapp.test --port 3009
echo "exit $?"                                             # name-taken, 3
sudo userdel m2member

dm get up.myapp.test; echo "exit $?"                       # not-found
here api.myapp.test
```

- [ ] Each refusal has the code and exit status of its comment. Nothing was stored, and `api.myapp.test` still works.

A user's own site wins, also against a Route that exists (exit criterion 4):

```sh
dm register clash.myapp.test --port 3005
printf 'taken.myapp.test, clash.myapp.test {\n\ttls internal\n\trespond "the site of the user"\n}\n' |
  sudo tee /etc/caddy/conf.d/m2-acceptance.caddy
sleep 75                                     # the audit reads the Caddyfile every 60 s
here clash.myapp.test; here api.myapp.test
dm get clash.myapp.test
refuse taken.myapp.test --port 3005          # site-conflict, 3
dm doctor; echo "exit $?"
```

- [ ] `clash.myapp.test` answers `the site of the user`, `api.myapp.test` still answers from the app.
- [ ] `get` says `failed` with `site-conflict`, and `register` of `taken.myapp.test` is refused with `site-conflict`.
- [ ] **This also shows that `caddy adapt` works inside the sandbox of the daemon:** only the daemon's own `caddy adapt` of your Caddyfile can tell it that `taken.myapp.test` is in use. `doctor` passes `caddy-import`, and fails only `routes`, naming `clash.myapp.test` (`exit 5`).

```sh
sudo rm /etc/caddy/conf.d/m2-acceptance.caddy
sleep 75
dm get clash.myapp.test; here clash.myapp.test
```

- [ ] The Route is back by itself, and answers from the app.

A name below another user's wildcard Route is not free:

```sh
dm register w.myapp.test --port 3005 --wildcard
dm register own.w.myapp.test --port 3005                     # the same Owner: free
sudo useradd --no-create-home --groups dns-manager m2member
sudo -u m2member dns-manager register a.w.myapp.test --port 3005; echo "exit $?"              # name-taken, 3
sudo -u m2member dns-manager register a.w.myapp.test --port 3005 --override; echo "exit $?"   # forbidden, 3
sudo userdel m2member
dm unregister own.w.myapp.test; dm unregister w.myapp.test
```

- [ ] The refusals have the codes of their comments, and name the wildcard Route `w.myapp.test`.

A Zone that goes away only takes its own Routes:

```sh
sudo dns-manager zone add second.test
dm register x.second.test --port 3005; here x.second.test
sudo dns-manager zone remove second.test
dm get x.second.test; here api.myapp.test
dm unregister x.second.test
```

- [ ] `x.second.test` is served, then `failed` with `zone-not-managed`, and `api.myapp.test` works throughout.

## 12. A failed apply keeps the previous configuration (exit criterion 4)

This step and step 14 can affect your own Caddy sites.

A mistake of yours that `caddy adapt` accepts and Caddy's reload refuses:

```sh
printf 'broken.invalid:8443 {\n\ttls /nonexistent.pem /nonexistent.key\n}\n' |
  sudo tee /etc/caddy/conf.d/m2-acceptance.caddy
dm register new.myapp.test --port 3005; echo "exit $?"
systemctl is-active caddy; here api.myapp.test
dm status; dm get new.myapp.test
```

- [ ] `error[apply-failed]`, which says that the Route is stored, with `exit 5`. It also says that the rollback failed: your file stops that reload too, and Caddy keeps what it was serving.
- [ ] Caddy is `active`, and `api.myapp.test` still answers from the app.
- [ ] `status` is `degraded` and names the reload. `get` says `Applied  no`.

```sh
sudo rm /etc/caddy/conf.d/m2-acceptance.caddy
sleep 75
dm status; here new.myapp.test
```

- [ ] It recovers by itself (the retries back off, so it may take a few minutes), and `new.myapp.test` answers.

## 13. A stopped Caddy is started again

```sh
sudo systemctl stop caddy
sleep 75
systemctl is-active caddy; here api.myapp.test
```

- [ ] `active`, and the Route answers.

## 14. A stopped Caddy that cannot start

**Caddy is down for 15 minutes or more in this step, with your own sites.**

Arch's unit is expected to let systemd start Caddy 10 times in 4 hours (step 2 records it), and then to refuse you too. So the daemon does not start a Caddy that failed again while neither the Caddyfile nor the Caddy file changed (it tries again after an hour, or when you ask), and starts it at most 6 times in 4 hours (ADR-0007).

The daemon remembers its starts, so this step forgets those of the earlier steps first:

```sh
sudo systemctl reset-failed caddy
sudo systemctl stop dns-manager
sudo rm -f /var/lib/dns-manager/caddy/starts.json
sudo cp -a /etc/caddy/Caddyfile ~/m2-acceptance/Caddyfile.good
sudo systemctl stop caddy
echo 'this is broken {' | sudo tee -a /etc/caddy/Caddyfile
MARK=$(date '+%F %T')
sudo systemctl start dns-manager
sleep 900
starts() { sudo journalctl -u caddy --since "$MARK" --no-pager | grep -cE 'Starting '; }
starts
sudo journalctl -u caddy --since "$MARK" --no-pager | grep -E 'repeated too quickly|start-limit'
dm status
```

`Wants=caddy.service` in the daemon's unit makes systemd start Caddy once itself, when the daemon starts.

- [ ] A few starts (at most 3: one by systemd, and one or two by the daemon), and no `start-limit` line.
- [ ] `status` says that `caddy.service is not started again`, and why, and names `sudo systemctl reset-failed caddy`.
- [ ] Recorded: the number of starts in 15 minutes: `________`

Asking again and again must not get past the bound:

```sh
for i in $(seq 1 8); do sudo dns-manager reload; sleep 15; done
starts
sudo cat /var/lib/dns-manager/caddy/starts.json; echo
dm status
```

- [ ] At most 6 starts by the daemon (the `starts` list in the file), so at most 7 in the journal. `status` says that dns-manager already started it 6 times. Recorded: `________`

Repair the file, then start Caddy. The daemon may not do it itself any more, and systemd must still let you:

```sh
sudo cp -a ~/m2-acceptance/Caddyfile.good /etc/caddy/Caddyfile
sudo systemctl start caddy; echo "exit $?"
sleep 75; dm status; here api.myapp.test
```

- [ ] `exit 0` **without** `reset-failed`, then `ready`, and the Route answers.

If it failed, run `sudo systemctl reset-failed caddy && sudo systemctl start caddy`, which is what the README and the daemon's hints say.

When Caddy runs again, remove the copy: `rm -f ~/m2-acceptance/Caddyfile.good`.

## 15. A request from a public address is dropped

Give both machines a temporary address from `203.0.113.0/24`, a range reserved for documentation that counts as public. On this host:

```sh
sudo ip address add 203.0.113.1/24 dev "$IFACE"
dm register plain.myapp.test --port 3005
sudo dns-manager zone add plain.test --tls http-only; dm register web.plain.test --port 3005
sudo dns-manager zone add in.plain.test; dm register in.plain.test --port 3005   # HTTPS under plain HTTP
```

On the second device, with its interface in place of the name:

```sh
sudo ip address add 203.0.113.2/24 dev <interface>                       # Linux
sudo ifconfig <interface> alias 203.0.113.2 255.255.255.0                # macOS
netsh interface ipv4 add address "Wi-Fi" 203.0.113.2 255.255.255.0       # Windows, as administrator
```

On Windows, `netsh` may refuse while the adapter uses DHCP: run `netsh interface ipv4 set interface "Wi-Fi" dhcpstaticipcoexistence=enabled` first (and `...=disabled` after you removed the address), and use `curl.exe`, one line per name instead of the `for` loop. A phone cannot do this.

Then on the second device. Because the target is in the same range as the new address, it sends from `203.0.113.2`, and `-w` prints the address it really used:

```sh
# Control, to the LAN address: answered
curl -k -w ' [%{http_code}] from %{local_ip}\n' --resolve api.myapp.test:443:<address> https://api.myapp.test/
# From a public address: dropped
for name in api.myapp.test nothing.myapp.test myapp.test; do
  curl -sS -k -w ' [%{http_code}] from %{local_ip}\n' --resolve $name:443:203.0.113.1 https://$name/
done
curl -sS -w ' [%{http_code}] from %{local_ip}\n' --resolve web.plain.test:80:203.0.113.1 http://web.plain.test/
# The redirect that dns-manager adds itself, under an `http-only` Zone: answered to the LAN, dropped for the public
curl -si --resolve in.plain.test:80:<address> http://in.plain.test/ | head -3
curl -sS -w ' [%{http_code}]\n' --resolve in.plain.test:80:203.0.113.1 http://in.plain.test/
# For the record: the redirect from HTTP to HTTPS
curl -si --resolve api.myapp.test:80:203.0.113.1 http://api.myapp.test/ | head -3
```

- [ ] The control gives `hello from the app [200]`.
- [ ] Every request to `203.0.113.1` with `https://`, and the one to `web.plain.test`, gives no page: `[000] from 203.0.113.2` with a `curl` error such as `(92) HTTP/2 stream 1 was not closed cleanly` or `(52) Empty reply`. A time out is **not** a pass: it means a firewall, or no route, and the request never reached Caddy.
- [ ] `in.plain.test` answers `308` to the LAN address, and nothing (`[000]`) to `203.0.113.1`.
- [ ] The last one answers `308 Permanent Redirect`. This is expected: the redirect is Caddy's own, not a generated site, and the access rule does not cover it (ADR-0010). It reveals no content, and the request it points to is dropped.

Remove the addresses, here and on the second device (`ip address del 203.0.113.2/24 dev <interface>`, `ifconfig <interface> -alias 203.0.113.2`, or `netsh interface ipv4 delete address "Wi-Fi" 203.0.113.2`):

```sh
sudo ip address del 203.0.113.1/24 dev "$IFACE"
dm status
sudo dns-manager zone remove in.plain.test; sudo dns-manager zone remove plain.test
dm unregister in.plain.test; dm unregister web.plain.test; dm unregister plain.myapp.test
```

- [ ] `status` still shows your LAN address.

## 16. Restart and reboot

```sh
dm unregister api.myapp.test; here api.myapp.test
dm register api.myapp.test --port 3005
```

- [ ] After `unregister`, the name shows `No such route` `[404]` at once.

Reboot. Then go to the repository, run `SHELL=/bin/bash script -a ~/m2-acceptance/log.txt`, paste the second block of step 1, and start the app of step 6 again:

```sh
systemctl is-active dnsmasq caddy dns-manager
dm status; here api.myapp.test
```

- [ ] All three are `active`, and the Route works without any command.

## 17. Teardown and uninstall (exit criterion 6)

```sh
sudo dns-manager teardown --dry-run
sudo dns-manager teardown --yes
snapshot | diff ~/m2-acceptance/before.txt - && echo "exactly as before"
sudo cmp /etc/dnsmasq.conf ~/m2-acceptance/dnsmasq.conf.backup && echo "same bytes"
sudo cmp /etc/caddy/Caddyfile ~/m2-acceptance/caddy.backup/Caddyfile && echo "same bytes"
systemctl is-active dns-manager
sudo ss -lntp '( sport = :80 or sport = :443 )'
```

- [ ] `exactly as before`, and `same bytes` twice. The unit states in `snapshot` are those of before: a Caddy that was not running or enabled is stopped and disabled again. dns-manager is `inactive`.

```sh
uninstall_m2() {
  sudo systemctl disable dns-manager
  sudo rm /usr/bin/dns-manager /etc/systemd/system/dns-manager.service \
    /etc/sysusers.d/dns-manager.conf /etc/tmpfiles.d/dns-manager.conf \
    /usr/share/polkit-1/rules.d/50-dns-manager.rules
  sudo rm -r /etc/dns-manager /var/lib/dns-manager /run/dns-manager
  sudo rmdir /etc/dnsmasq.d/dns-manager /etc/caddy/dns-manager
  [ -e ~/m2-acceptance/had-dnsmasq.d ] || sudo rmdir --ignore-fail-on-non-empty /etc/dnsmasq.d
  sudo systemctl daemon-reload
  sudo gpasswd --delete "$USER" dns-manager
  sudo userdel dns-manager
}
uninstall_m2
```

Some of these may say that something is already gone. Undo the firewall rules of step 5: **only those that you added**, with the block of your firewall.

ufw:

```sh
sudo ufw delete allow in on "$IFACE" to any port 53
sudo ufw delete allow in on "$IFACE" to any port 80,443 proto tcp
```

firewalld (name only the services that you added):

```sh
sudo firewall-cmd --remove-service=dns --remove-service=http --remove-service=https
```

iptables:

```sh
for rule in "udp 53" "tcp 53" "tcp 80" "tcp 443"; do
  sudo iptables -D INPUT -i "$IFACE" -p ${rule% *} --dport ${rule#* } -j ACCEPT
done
```

Set the DNS server of the second device back to automatic. Caddy's own local authority stays in `/var/lib/caddy`; delete it only if Caddy had none before (step 2). Stop the app.

## 18. Run B: a host that Milestone 1 prepared

First set Milestone 1 up on the host that step 17 left clean. In the shell of step 1 (paste its second block if it is a new one), from the repository. `59857cc` is the merge of Milestone 1. Install Caddy first, if it is not there:

```sh
git worktree add ~/m2-acceptance/m1 59857cc
(cd ~/m2-acceptance/m1 && cargo build --release --locked)
(cd ~/m2-acceptance/m1 && install_m2)        # the same commands, on the files of Milestone 1
sudo systemd-sysusers && sudo systemd-tmpfiles --create dns-manager.conf && sudo systemctl daemon-reload
sudo mkdir -p /etc/caddy/dns-manager && sudo chown dns-manager: /etc/caddy/dns-manager
snapshot > ~/m2-acceptance/before-m1.txt
sudo dns-manager bootstrap --yes
sudo systemctl enable --now dns-manager; sleep 5
sudo usermod -aG dns-manager "$USER"
dm status; dm status --json | grep -oE '"id":"[0-9a-f-]{36}"'
```

(The `mkdir` only makes the two snapshots comparable: Milestone 2's files create that directory.)

- [ ] `status` of Milestone 1 says `ready`.

Now upgrade, as the [README](../../README.md#upgrade-from-milestone-1) says, and **in this order**: the binary, the unit, and the tmpfiles file; then `systemd-tmpfiles`, `daemon-reload`, `bootstrap`, and restart the daemon. Keep your `config.toml`: installing `packaging/config.toml` over it would remove your Zones. From the repository, not from the `m1` worktree:

```sh
sudo sha256sum /etc/dns-manager/config.toml > ~/m2-acceptance/config.sha256
sudo install -Dm755 target/release/dns-manager /usr/bin/dns-manager
sudo install -Dm644 packaging/dns-manager.service /etc/systemd/system/dns-manager.service
sudo install -Dm644 packaging/dns-manager.tmpfiles /etc/tmpfiles.d/dns-manager.conf
sudo systemd-tmpfiles --create
sudo systemctl daemon-reload
sudo dns-manager bootstrap
sudo systemctl restart dns-manager; sleep 5
sudo sha256sum -c ~/m2-acceptance/config.sha256
dm status; dm status --json | grep -oE '"id":"[0-9a-f-]{36}"'
dm doctor; echo "exit $?"
```

- [ ] `bootstrap` adds only Caddy things, asks before it does, and says to restart the daemon.
- [ ] `config.toml` is unchanged (`OK`), the id is the same as before, `status` says `ready` with `proxy applied`, and `doctor` is in order.

Start the app of step 6, open the firewall for 53, 80, and 443 (step 5), and:

```sh
dm register api.myapp.test --port 3005; here api.myapp.test
```

- [ ] `hello from the app`, here and on the second device (step 7).

```sh
sudo dns-manager teardown --yes
snapshot | diff ~/m2-acceptance/before-m1.txt - && echo "exactly as before Milestone 1"
uninstall_m2
git worktree remove --force ~/m2-acceptance/m1
```

- [ ] `exactly as before Milestone 1`, or one difference: `caddy: active disabled` where it was `inactive disabled`. The unit of the Milestone 1 daemon has `Wants=caddy.service`, so starting it started Caddy before the bootstrap of Milestone 2, and teardown leaves a Caddy running that bootstrap did not start. Record which you got.

Undo the firewall rules (step 17), and end the recording with `exit`.

## 19. Report

On the [acceptance issue](https://github.com/franckKyete/dns-manager/issues/65):

1. Post `~/m2-acceptance/log.txt`, or the relevant parts. It holds your host name and local addresses, so look through it first.
2. Post the recorded values: the reload line and start limit (step 2), what Caddy logged (step 8), the registration times (step 9), the number of starts (step 14), and the outcome of step 15.
3. File a ticket for each box that you could not tick, with this output:

   ```sh
   sudo dns-manager status --json; sudo dns-manager doctor
   sudo journalctl -u dns-manager -u caddy -u dnsmasq -b --no-pager | tail -100
   ```

4. Update the open points with the results: ADR-0007 (the reload through Arch's unit), ADR-0010 (the certificate authority, and the public address including the redirect), and ADR-0011 (the time through systemd).

Where each criterion gets its evidence:

| Criterion | Steps |
|---|---|
| Epic 1: build, format, lint, tests, integration suite | 3 |
| Epic 2: clean host, one `register`, HTTPS from the host and a second device | 5, 7 |
| Epic 3: ten Routes, one reload | 10 |
| Epic 4: bad Route or collision affects no other; a failed apply keeps the previous configuration | 11, 12 |
| Epic 5: refused names and Upstreams | 11 |
| Epic 6: teardown restores files and unit states | 17, 18 |
| Epic 7, #65: registration through systemd below 2 s | 9 |
| Epic 7, #65: Caddy's attempt to install its authority | 8 |
| Epic 7, #65: a request from a public address is dropped | 15 |
| #65: `caddy adapt` inside the sandbox of the daemon | 11 |
| #65: results posted, failures ticketed | 19 |

## Stop and go back

First remove what the steps added:

```sh
sudo rm -f /etc/caddy/conf.d/m2-acceptance.caddy
[ -f ~/m2-acceptance/Caddyfile.good ] && sudo cp -a ~/m2-acceptance/Caddyfile.good /etc/caddy/Caddyfile   # only if you stopped in step 14
sudo ip address del 203.0.113.1/24 dev "$IFACE"     # only if you stopped in step 15
sudo userdel m2member                               # only if you stopped in step 11
sudo systemctl reset-failed caddy
sudo dns-manager teardown --yes
sudo systemctl disable --now dns-manager
sudo cmp /etc/dnsmasq.conf ~/m2-acceptance/dnsmasq.conf.backup && echo "same bytes"
sudo cmp /etc/caddy/Caddyfile ~/m2-acceptance/caddy.backup/Caddyfile && echo "same bytes"
```

If the teardown refuses or fails, or the bytes differ, do it by hand:

```sh
sudo systemctl disable --now dns-manager
sudo cp -a ~/m2-acceptance/dnsmasq.conf.backup /etc/dnsmasq.conf
sudo cp -a ~/m2-acceptance/caddy.backup/Caddyfile /etc/caddy/Caddyfile
sudo rm -r /etc/dnsmasq.d/dns-manager /etc/caddy/dns-manager
sudo systemctl restart dnsmasq            # or `disable --now`, if you did not use it before
sudo systemctl restart caddy              # or `disable --now`, if you did not use it before
```

**In either case**, then do step 17 from `uninstall_m2` on (it may say that something is already gone), and the second device: remove its address and DNS server setting.

This host's own name resolution never depended on dns-manager.

## What was tried before this run

This checklist was written on Ubuntu 24.04, and run in Ubuntu 24.04 containers with systemd 255, dnsmasq 2.90, Caddy 2.11.7, and a release build of Milestone 2 after its last fixes (`21bcd1e`, with the redirect fix that came with this checklist). **None of it was run on Arch.**

The containers differ from your host:

- **`caddy.service` is a reconstruction** (`Type=notify`, `User=caddy`, `caddy validate` before the start, `reload --force`, `StartLimitBurst=10` in 4 hours, `ProtectSystem=strict`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, no `Restart=`), and so is the stock Caddyfile.
- The second device was a second container on a Docker bridge.
- `u!` in the sysusers file became `u`, which systemd 255 needs, and `include_interfaces = ["eth0"]` was set, because the interface of a container is virtual. A `wheel` group was made by hand.
- The app was `caddy file-server`, not `python -m http.server`.

The sandbox of the daemon applied there: no capabilities, `NoNewPrivs`, a seccomp filter, a read-only `/` with only the two Managed Directories writable. `IPAddressDeny=` was reported by `systemctl show`, but whether it was enforced was not tested.

| Steps | In the container |
|---|---|
| 1, 2 | Run without `pacman`, on an earlier build. They show the reconstruction, so they say nothing about Arch |
| 3 | Format, both `clippy` commands, the tests, the integration suite (30 passed), and the release build |
| 4, 5 | Passed, without the firewall commands |
| 7 | Passed, with `curl` on the host; `curl` and `nslookup` on the second container on an earlier build. No browser, no phone |
| 8 | On an earlier build: Caddy logged `installing root certificate`, then an error `failed to install root certificate` (`failed to execute sudo: exit status 1`), at each reload, and stayed active. The trust store of Arch was not there to compare |
| 9 | On an earlier build: 0.36 to 0.39 s (0.36 s for the first Route on the last one). Not a measurement for Arch |
| 10, 11 | Passed: one reload for ten Routes, every refusal as written |
| 12, 13 | Passed |
| 14 | Passed: 2 starts in 15 minutes, 7 after eight `reload`s (6 of them by the daemon), and `systemctl start` worked after the repair without `reset-failed` |
| 15 | Passed with the temporary addresses on Linux: HTTPS, `http-only`, and the redirect of dns-manager dropped, `308` for Caddy's own redirect. Not tried on macOS or Windows |
| 16 | On an earlier build, passed, with a restart of the container instead of a reboot |
| 17 | Passed: files and unit states as before. The `cmp` lines were not tried on this build |
| 18 | Passed with a copy of a Milestone 1 build instead of `git worktree` and `cargo build`, and `bootstrap --yes` for want of a terminal. The id and `config.toml` were kept, and teardown restored the files. Caddy stayed `active`, as the box says |
| 19, Stop and go back | Not run |
