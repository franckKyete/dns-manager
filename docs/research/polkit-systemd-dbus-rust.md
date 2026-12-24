# Research: Polkit Rules & Systemd D-Bus Integration via `zbus` in Rust

- **Ticket**: Issue #2 ("Research Polkit and Systemd D-Bus Integration in Rust")
- **Map Ticket**: Issue #1 ("Map: Milestones 1-5 Standalone v1 Release")
- **Context**: ADR-0001 (Rust with tokio/rtnetlink/zbus, unprivileged `dns-manager` user with polkit)
- **Author**: Antigravity (Research Agent)
- **Status**: Complete

---

## Executive Summary

`dns-manager` runs as a dedicated unprivileged system user (`dns-manager`) without root privileges. To manage the lifecycle of `dnsmasq.service` and `caddy.service` (reloading upon configuration updates and restarting when wildcard addresses change or crash recovery occurs), `dns-manager` must invoke systemd D-Bus methods over the system message bus (`/var/run/dbus/system_bus_socket`).

Because systemd gates unit management operations (`org.freedesktop.systemd1.manage-units`) with Polkit, unprivileged requests are denied by default (`auth_admin` challenge). By installing a JavaScript Polkit rule at `/usr/share/polkit-1/rules.d/50-dns-manager.rules`, polkitd authorizes `dns-manager` to reload and restart *only* `dnsmasq.service` and `caddy.service` without authentication prompts or elevated privileges.

In Rust, the daemon communicates with systemd using `zbus` over `zbus::Connection::system()`. To prevent race conditions, the daemon subscribes to systemd manager signals, creates a `JobRemoved` signal stream *before* enqueuing the restart/reload job, and filters incoming events by the returned `job` object path with a configurable timeout.

---

## 1. Primary Sources & Architectural Mechanics

### 1.1 Systemd Polkit Action Metadata

When an unprivileged process calls unit manipulation methods on `org.freedesktop.systemd1.Manager` via D-Bus, systemd delegates authorization to Polkit via `bus_verify_manage_units_async_full` (see `src/core/dbus-manager.c` and `src/core/dbus-util.c`).

The authorization parameters passed to Polkit are:
- **Action ID**: `org.freedesktop.systemd1.manage-units` (defined in `src/core/org.freedesktop.systemd1.policy.in`).
- **`unit`**: The canonical name of the target unit (e.g. `"dnsmasq.service"`, `"caddy.service"`), accessed via `action.lookup("unit")`.
- **`verb`**: The operation verb, accessed via `action.lookup("verb")`.

#### Verb Derivation in systemd Source Code
In `src/core/dbus-manager.c`:
```c
if (reload_if_possible)
        verb = strjoina("reload-or-", job_type_to_string(job_type));
else
        verb = job_type_to_string(job_type);
```

Thus, the exact strings passed as `verb` depend on the D-Bus method invoked:

| D-Bus Method on `org.freedesktop.systemd1.Manager` | `action.lookup("verb")` | Required for `dns-manager`? |
|---|---|---|
| `RestartUnit(name, mode)` | `"restart"` | **Yes** (dnsmasq wildcard drop-in updates, Caddy fallback) |
| `ReloadUnit(name, mode)` | `"reload"` | **Yes** (dnsmasq SIGHUP for host files, Caddy graceful reload) |
| `ReloadOrRestartUnit(name, mode)` | `"reload-or-restart"` | **Yes** (generic convergence apply) |
| `StartUnit(name, mode)` | `"start"` | **No** (`restart` also starts an inactive unit; see the note in 2.2) |
| `StopUnit(name, mode)` | `"stop"` | **No** (stopped only during administrative teardown) |

### 1.2 Polkit Rules Hierarchy & Evaluation Order

According to `polkit(8)`:
- Rules are evaluated from the following directories (highest to lowest priority):
  1. `/etc/polkit-1/rules.d/*.rules` (system administrator overrides)
  2. `/run/polkit-1/rules.d/*.rules` (runtime ephemeral rules)
  3. `/usr/local/share/polkit-1/rules.d/*.rules` (local installs)
  4. `/usr/share/polkit-1/rules.d/*.rules` (distribution / package vendor rules)
- Files within each directory are evaluated in lexical order by basename.
- Package-managed rules (installed by the `dns-manager` Arch package) MUST be placed in `/usr/share/polkit-1/rules.d/50-dns-manager.rules`.
- System administrators can override this policy by creating `/etc/polkit-1/rules.d/50-dns-manager.rules`.

### 1.3 Polkit JavaScript Engine Compatibility

Arch Linux's `polkit` package (currently version 127) uses the `duktape` embeddable engine. Per `polkit(8)`, authorization rules must strictly conform to **ECMA-262 Edition 5 (ES5)**. Features from ES6+ (such as `const`, `let`, arrow functions `=>`, or `class`) should be avoided to ensure portability across all Polkit builds and embedded interpreters.

---

## 2. Polkit Rule Specification & Implementation

### 2.1 File Location
- Package path: `/usr/share/polkit-1/rules.d/50-dns-manager.rules`
- Permissions: `0644 root:root`

### 2.2 JavaScript Rule Code

> Corrected: `start` was removed, because since systemd 257 `StartTransientUnit` uses that verb and would let the daemon define a missing unit that runs as root.

```javascript
// /usr/share/polkit-1/rules.d/50-dns-manager.rules
// Package-managed authorization rules for dns-manager daemon
// See polkit(8) and org.freedesktop.systemd1(5)

polkit.addRule(function(action, subject) {
    // 1. Match systemd unit management action only
    if (action.id === "org.freedesktop.systemd1.manage-units") {
        
        // 2. Restrict to the unprivileged daemon user
        if (subject.user === "dns-manager") {
            var unit = action.lookup("unit");
            var verb = action.lookup("verb");
            
            // 3. Strict allowlist of units
            var isAllowedUnit = (
                unit === "dnsmasq.service" || 
                unit === "caddy.service"
            );
            
            // 4. Strict allowlist of verbs
            var isAllowedVerb = (
                verb === "restart" ||
                verb === "reload" ||
                verb === "reload-or-restart"
            );
            
            if (isAllowedUnit && isAllowedVerb) {
                // Return YES to authorize immediately without password prompt
                return polkit.Result.YES;
            }
        }
    }
    // Return undefined (NOT_HANDLED) so other subjects/rules fall through
});
```

### 2.3 Rule Validation & Edge Cases

1. **Fallthrough behavior**: The rule does NOT return `polkit.Result.NO`. Returning `NO` would abort authorization checks immediately and deny legitimate `root` or `wheel` administrative actions on those units. Returning `undefined` allows Polkit to proceed to subsequent rules or default authentication (`auth_admin`).
2. **Never use `AUTH_ADMIN_KEEP` or `AUTH_SELF_KEEP`**:
   `polkit(8)` explicitly warns:
   > *"If polkit.Result.AUTH_SELF_KEEP or polkit.Result.AUTH_ADMIN_KEEP is returned, authorization checks for the same action identifier and subject will succeed for the next brief period (e.g. five minutes) even if the variables passed along with the check are different."*
   Using `*_KEEP` would inadvertently grant the `dns-manager` user temporary root access to manage *any* system unit! Returning `polkit.Result.YES` authorizes only the specific request and avoids caching across variables.
3. **Exact String Equality**: Using exact string equality (`unit === "dnsmasq.service"`) prevents regex/substring exploitation where an unprivileged actor could manage untrusted units like `dnsmasq-exploit.service`.

---

## 3. Systemd D-Bus Interface Architecture

### 3.1 D-Bus Addressing
- **Bus**: System Bus (`/var/run/dbus/system_bus_socket`)
- **Destination Service**: `org.freedesktop.systemd1`
- **Object Path**: `/org/freedesktop/systemd1`
- **Manager Interface**: `org.freedesktop.systemd1.Manager`

### 3.2 Method Signatures

All unit management methods enqueue a job asynchronously and return an object path to the queued job:

```
RestartUnit(in s name, in s mode, out o job)
ReloadOrRestartUnit(in s name, in s mode, out o job)
ReloadUnit(in s name, in s mode, out o job)
StartUnit(in s name, in s mode, out o job)
```

- `name`: Target unit name (e.g., `"dnsmasq.service"`).
- `mode`: Transaction mode. Recommended value is `"replace"`: starts the unit and its dependencies, replacing conflicting queued jobs. Other options (`"fail"`, `"isolate"`, `"ignore-dependencies"`, `"ignore-requirements"`) are unsuitable for normal daemon convergence.
- `job`: Returns the D-Bus object path of the created job (e.g., `/org/freedesktop/systemd1/job/4215`).

### 3.3 Signal Subscription & Race Conditions

As documented in `org.freedesktop.systemd1(5)`:
> *"Subscribe() enables most bus signals to be sent out. Clients which are interested in signals need to call this method. Signals are only sent out if at least one client invoked this method."*

Furthermore, regarding race-free tracking:
> *"Callers that want to track the outcome of the actual start operation need to monitor the result of this job. This can be achieved in a race-free manner by first subscribing to the JobRemoved() signal, then calling StartUnit() and using the returned job object to filter out unrelated JobRemoved() signals, until the desired one is received, which will then carry the result of the start operation."*

#### Signal Signature: `JobRemoved`
- **Signal**: `JobRemoved(u id, o job, s unit, s result)`
  - `id`: Numeric job ID.
  - `job`: ObjectPath of the job that completed.
  - `unit`: Primary unit name (e.g., `"dnsmasq.service"`).
  - `result`: String status code:
    - `"done"`: The job succeeded.
    - `"canceled"`: The job was canceled before completion (e.g., via `CancelJob`).
    - `"timeout"`: The job hit the systemd unit `TimeoutSec=` threshold.
    - `"failed"`: The unit entered a failed state (e.g., syntax error, exit status failure).
    - `"dependency"`: A dependency of the job failed.
    - `"skipped"`: The job was skipped.

---

## 4. Rust Integration using `zbus`

### 4.1 Recommended Crates & Versions
- `zbus = "5.5"` (or `zbus = "4.4"` / `"6.x"`)
- `tokio = { version = "1.0", features = ["full"] }`
- `futures-util = "0.3"`
- `thiserror = "2.0"`

### 4.2 Comprehensive Rust Implementation

Below is a complete, modular, idiomatic Rust implementation demonstrating how `dns-manager` manages systemd services asynchronously:

```rust
use std::time::Duration;
use futures_util::StreamExt;
use thiserror::Error;
use zbus::{proxy, zvariant::OwnedObjectPath, Connection};

#[derive(Debug, Error)]
pub enum SystemdManagerError {
    #[error("D-Bus communication error: {0}")]
    DBus(#[from] zbus::Error),

    #[error("Operation on unit '{unit}' timed out after {timeout:?}")]
    Timeout { unit: String, timeout: Duration },

    #[error("Systemd job failed for unit '{unit}' with result: '{result}'")]
    JobFailed { unit: String, result: String },

    #[error("Systemd job for unit '{unit}' was canceled")]
    JobCanceled { unit: String },

    #[error("Signal stream terminated unexpectedly")]
    StreamClosed,
}

/// D-Bus proxy interface definition for org.freedesktop.systemd1.Manager
#[proxy(
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1",
    interface = "org.freedesktop.systemd1.Manager"
)]
trait SystemdManager {
    /// Restarts a unit with the given transaction mode
    fn restart_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;

    /// Reloads if possible, or restarts the unit
    fn reload_or_restart_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;

    /// Reloads a unit
    fn reload_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;

    /// Starts a unit
    fn start_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;

    /// Subscribes the current connection to systemd signals
    fn subscribe(&self) -> zbus::Result<()>;

    /// Unsubscribes from systemd signals
    fn unsubscribe(&self) -> zbus::Result<()>;

    /// Signal emitted when a queued job is finished or dequeued
    #[zbus(signal)]
    fn job_removed(
        &self,
        id: u32,
        job: OwnedObjectPath,
        unit: String,
        result: String,
    ) -> zbus::Result<()>;
}

/// Service supervisor client managing dnsmasq and Caddy
pub struct SystemdSupervisor {
    proxy: SystemdManagerProxy<'static>,
}

impl SystemdSupervisor {
    /// Connect to the system D-Bus and enable signal subscriptions
    pub async fn connect() -> Result<Self, SystemdManagerError> {
        let connection = Connection::system().await?;
        let proxy = SystemdManagerProxy::new(&connection).await?;

        // Crucial: systemd does not emit JobRemoved unless subscribed
        proxy.subscribe().await?;

        Ok(Self { proxy })
    }

    /// Reload or restart a service unit with race-free job tracking and timeout
    pub async fn reload_or_restart(
        &self,
        unit_name: &str,
        timeout: Duration,
    ) -> Result<(), SystemdManagerError> {
        self.execute_unit_action(unit_name, timeout, |proxy, name| async move {
            proxy.reload_or_restart_unit(name, "replace").await
        })
        .await
    }

    /// Restart a service unit (used when dnsmasq wildcard drop-in changes)
    pub async fn restart(
        &self,
        unit_name: &str,
        timeout: Duration,
    ) -> Result<(), SystemdManagerError> {
        self.execute_unit_action(unit_name, timeout, |proxy, name| async move {
            proxy.restart_unit(name, "replace").await
        })
        .await
    }

    /// Internal execution helper implementing race-free job tracking
    async fn execute_unit_action<F, Fut>(
        &self,
        unit_name: &str,
        timeout: Duration,
        action: F,
    ) -> Result<(), SystemdManagerError>
    where
        F: FnOnce(&SystemdManagerProxy<'static>, &str) -> Fut,
        Fut: std::future::Future<Output = zbus::Result<OwnedObjectPath>>,
    {
        // 1. RACE-FREE STEP 1: Initialize the signal stream BEFORE calling the method.
        // This guarantees that if the job finishes in sub-millisecond time,
        // the incoming D-Bus signal buffer captures the JobRemoved message.
        let mut job_removed_stream = self.proxy.receive_job_removed().await?;

        // 2. RACE-FREE STEP 2: Enqueue the job via D-Bus
        let target_job_path = action(&self.proxy, unit_name).await?;

        // 3. RACE-FREE STEP 3: Wait for JobRemoved matching target_job_path with timeout
        let wait_for_job = async {
            while let Some(signal) = job_removed_stream.next().await {
                let args = signal.args().map_err(SystemdManagerError::DBus)?;

                // Verify this signal belongs to our enqueued job
                if args.job == target_job_path {
                    return match args.result.as_str() {
                        "done" => Ok(()),
                        "canceled" => Err(SystemdManagerError::JobCanceled {
                            unit: unit_name.to_string(),
                        }),
                        other => Err(SystemdManagerError::JobFailed {
                            unit: unit_name.to_string(),
                            result: other.to_string(),
                        }),
                    };
                }
            }
            Err(SystemdManagerError::StreamClosed)
        };

        tokio::time::timeout(timeout, wait_for_job)
            .await
            .map_err(|_| SystemdManagerError::Timeout {
                unit: unit_name.to_string(),
                timeout,
            })?
    }
}
```

---

## 5. Security Architecture & Threat Analysis

### 5.1 Least Privilege & Blast Radius

| Component | Privilege Level | Enforced By |
|---|---|---|
| `dns-manager` daemon process | Unprivileged user `dns-manager` | systemd `User=dns-manager`, `Group=dns-manager` |
| System service management | Restricted to `dnsmasq.service` and `caddy.service` | Polkit JavaScript rule (`50-dns-manager.rules`) |
| Service configuration files | Owned by `dns-manager:dns-manager` | Directory permissions on drop-in paths |
| Service unit definitions | Owned by `root:root` (Read-only) | Linux DAC permissions on `/etc/systemd/system/` |

### 5.2 Prevention of Arbitrary Unit Management

If an attacker were to exploit a memory corruption or logic vulnerability inside `dns-manager`:
1. **Cannot control other services**: Any attempt to invoke `RestartUnit("sshd.service")` or `StopUnit("firewalld.service")` is blocked by Polkit because the unit name or verb does not match the allowlist in `50-dns-manager.rules`.
2. **Can escalate to root through the dnsmasq drop-in.**

   > Corrected: this section said that the daemon's user cannot escalate to root. Only the unit files are out of its reach.

   - dnsmasq starts as root and reads the drop-in, which the daemon's user owns. A `conf-script=` or `dhcp-script=` line in it runs a program as root, and the polkit rule lets the same user restart dnsmasq. So control of the daemon's user means root.
   - Whether to install the tested mitigation is an open decision: see `docs/plans/milestone-1-foundation.md` §16.

   The unit files themselves are protected:
   - `dnsmasq.service` and `caddy.service` unit files reside in `/usr/lib/systemd/system/` or `/etc/systemd/system/` and are strictly owned by `root`.
   - `dns-manager` cannot modify `ExecStart=` or inject pre-exec scripts into the unit files.
   - When `RestartUnit` is executed, systemd launches the official, untampered executables, but as root, and with the configuration that the daemon wrote.
3. **Cannot modify unit file enablement**: Enabling, disabling, or masking units requires `org.freedesktop.systemd1.manage-unit-files`, which is NOT granted by the Polkit rule.

### 5.3 Hardening the Daemon Service Unit (`dns-manager.service`)

To prevent privilege escalation and contain untrusted input, `dns-manager.service` should include the following systemd hardening directives:

```ini
[Unit]
Description=Local Names Daemon
After=network.target

[Service]
Type=simple
User=dns-manager
Group=dns-manager
ExecStart=/usr/bin/dns-manager daemon
Restart=on-failure
RestartSec=3s

# Security Sandboxing
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
MemoryDenyWriteExecute=yes

# Writable directories needed by dns-manager
ReadWritePaths=/var/lib/dns-manager /run/dns-manager /etc/dnsmasq.d /etc/caddy/sites

[Install]
WantedBy=multi-user.target
```

---

## 6. Recommendations & Implementation Next Steps

1. **Rule Packaging**:
   - Place `50-dns-manager.rules` in `pkg/usr/share/polkit-1/rules.d/50-dns-manager.rules` within the PKGBUILD.
   - Include sysusers.d file (`/usr/lib/sysusers.d/dns-manager.conf`) to provision the `dns-manager` system user automatically upon package installation:
     ```
     u dns-manager - "dns-manager daemon" /var/lib/dns-manager /sbin/nologin
     ```
2. **Reconciliation Integration**:
   - When rendering drop-in files for `dnsmasq`:
     - Render to a temporary staging file in `/etc/dnsmasq.d/.dns-manager.tmp`.
     - Run `dnsmasq --test -C /etc/dnsmasq.d/.dns-manager.tmp` to validate syntax.
     - Atomically swap the file into `/etc/dnsmasq.d/dns-manager.conf`.
     - Trigger `SystemdSupervisor::restart("dnsmasq.service", Duration::from_secs(5))` via `zbus`.
   - When rendering route files for `caddy`:
     - Render routes into `/etc/caddy/sites/`.
     - First attempt graceful reload via Caddy's local HTTP admin socket (`localhost:2019/load`).
     - If the admin socket is unreachable or disabled, fall back to `SystemdSupervisor::reload_or_restart("caddy.service", Duration::from_secs(10))`.
3. **Doctor Diagnostic Check**:
   - Implement a diagnostic probe in `dns-manager doctor` that performs a no-op check or verifies Polkit rule availability via `pkcheck` or a test query, surfacing actionable remediation hints if the Polkit rule is missing or corrupted.
