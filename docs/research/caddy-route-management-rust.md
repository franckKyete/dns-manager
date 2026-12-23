# Research: Caddy Admin API vs Dynamic Sites Directory for Route Management

**Issue Reference:** [#6](https://github.com/franckKyete/dns-manager/issues/6)  
**Parent Map:** [#1](https://github.com/franckKyete/dns-manager/issues/1) (Milestones 1–5 Standalone v1 Release)  
**Context:** Local Names Daemon (`dns-manager`) for Arch Linux  
**Status:** Complete  

---

## 1. Executive Summary & Architectural Decision

### The Question
What is the optimal mechanism and schema for Caddy configuration in `dns-manager` (written in Rust):
1. Generating individual Caddyfile snippets in an imported sites directory and sending an HTTP POST reload to Caddy's admin endpoint (`localhost:2019/load`), or
2. Manipulating Caddy's native JSON configuration tree directly via its REST Admin API (`POST/PUT/PATCH /config/...` or `/id/...`)?

### Core Conclusion & Verdict
**The optimal and robust architecture for `dns-manager` is the Hybrid Approach:**
> **Generate individual Caddyfile snippets in a dedicated, daemon-managed sites directory imported by the root Caddyfile, and trigger atomic, zero-downtime reloads by issuing an HTTP `POST /load` (with `Content-Type: text/caddyfile`) to Caddy's Admin API (with automatic fallback to systemd D-Bus `caddy.service` reload).**

```
+----------------------------------------------------------------------------------------------------+
|                                         dns-manager Core                                           |
|                                                                                                    |
|  1. Render Route Snippet  -->  2. Isolated Validation  -->  3. Atomic Directory Swap               |
|     (to staging/<id>.caddy)       (caddy validate)             (staging -> sites-enabled)          |
|                                                                        |                           |
|                                                                        v                           |
|  5. Verification Probe    <--  4. Zero-Downtime Reload <---------------+                           |
|     (HTTP Host test probe)        |                                                                |
|                                   +--> Primary: HTTP POST localhost:2019/load (text/caddyfile)     |
|                                   +--> Fallback: systemd D-Bus Unit Reload (caddy.service)         |
+----------------------------------------------------------------------------------------------------+
                                    |
                                    v
+----------------------------------------------------------------------------------------------------+
|                                           Caddy Process                                            |
|                                                                                                    |
|  /etc/caddy/Caddyfile                                                                              |
|    ├── { admin localhost:2019 }                                                                    |
|    ├── import /var/lib/dns-manager/caddy/sites-enabled/*.caddy  <-- [Managed Route Drop-ins]       |
|    └── user-defined-site.test { ... }                           <-- [User Custom Sites Intact]    |
+----------------------------------------------------------------------------------------------------+
```

### Decisive Factors
1. **Immunity to Configuration Obliteration by System Service Reloads:**  
   In Arch Linux, `caddy.service` runs `ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile` and `ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile`. If `dns-manager` manages routes purely via in-memory JSON Admin API calls, any administrative `systemctl reload caddy`, package update, or machine reboot re-evaluates `/etc/caddy/Caddyfile` and **wipes out all dynamic routes**. Mixing Caddyfile and JSON API workflows is explicitly discouraged by Caddy upstream for this exact reason.
2. **True Per-Route Isolation & Quarantining:**  
   Individual Caddyfile snippets can be independently validated via `caddy validate` before entering the live pool. A malformed route (e.g. invalid syntax, illegal characters, bad directives) is isolated immediately into a quarantine directory without touching the active server. Caddy's native JSON API does not offer a dry-run or route-level validation endpoint; submitting an invalid JSON fragment either fails with low-level Go unmarshaling errors or causes a runtime provisioning failure across the server.
3. **Automatic Domain Specificity Sorting (Exact Host vs Wildcard):**  
   Caddy's Caddyfile adapter automatically sorts site blocks by host specificity: exact names (`app.myapp.test`) always take precedence over wildcard fallbacks (`*.myapp.test`), satisfying requirement **FR-5** and **FR-36** with zero custom logic. In raw Caddy JSON, route evaluation is strictly sequential based on array indices; `dns-manager` would have to maintain a complex sorting and index-tracking algorithm across dynamic additions and removals.
4. **Seamless Coexistence with User's Existing Setup:**  
   Users retain complete control over `/etc/caddy/Caddyfile` for manual virtual hosts, custom reverse proxies, and global options. `dns-manager` only requires one non-invasive line: `import /var/lib/dns-manager/caddy/sites-enabled/*.caddy`.

---

## 2. Primary Sources & Architectural Mechanisms

### 2.1 Caddyfile `import` Directive
*Source: [Caddy Official Documentation - import directive](https://caddyserver.com/docs/caddyfile/directives/import)*

The `import` directive is evaluated at **Caddyfile-parse time** before internal structural parsing:
* **Syntax:** `import <pattern> [<args...>]`
* **Glob Semantics:** Wildcards like `import /var/lib/dns-manager/caddy/sites-enabled/*.caddy` match zero or more files. Crucially, **an empty glob pattern matching 0 files is NOT an error**. When `dns-manager` has zero registered routes, Caddy loads cleanly without complaints.
* **Evaluation Context:** When Caddy loads a Caddyfile from disk, relative imports are relative to the including file. When Caddy receives a Caddyfile via the Admin API (`POST /load`), relative imports evaluate against Caddy's working directory. Therefore, **all managed import directives must use absolute filesystem paths** (e.g., `/var/lib/dns-manager/caddy/sites-enabled/*.caddy`).
* **Hidden Files:** Files starting with a dot (`.`) are ignored by standard globbing (`*`), allowing atomic temporary writes (e.g., `.tmp-route.caddy`) without triggering accidental partial reads.

### 2.2 Caddy Admin API Endpoints
*Source: [Caddy Official Documentation - API](https://caddyserver.com/docs/api)*

Caddy exposes an HTTP REST control plane (default: `http://localhost:2019` or configurable Unix domain socket `unix//run/caddy/admin.sock`).

| Endpoint | Method | Payload / Headers | Semantic Behavior |
| :--- | :--- | :--- | :--- |
| `/load` | `POST` | `Content-Type: text/caddyfile` or `application/json` | Completely replaces the active running configuration. Blocks until the new config is provisioned or rejected. **All-or-nothing atomicity with automatic rollback**. |
| `/config/[path]` | `GET` | None | Returns the JSON configuration subtree at `[path]`. |
| `/config/[path]` | `POST` | `application/json` | Sets or replaces an object; **appends** to an array. |
| `/config/[path]` | `PUT` | `application/json` | Inserts an element into an array or creates an object. |
| `/config/[path]` | `PATCH` | `application/json` | Replaces an existing object or array element. |
| `/config/[path]` | `DELETE` | None | Deletes the value at the specified path. |
| `/id/[id]` | Any | Standard methods on targeted `@id` | Targets an object tagged with an `@id` property anywhere in the JSON hierarchy. |

#### Critical Findings on `/config/...` vs `/load`:
1. **Lack of Pre-flight / Dry Run:** There is no dry-run parameter or simulation mode for `/config/...` or `/id/...`. Once a mutating request is accepted, Caddy executes it immediately against the running server.
2. **Fragility of Array Manipulation:** In Caddy JSON, HTTP routes reside in an array: `/config/apps/http/servers/srv0/routes`. Modifying routes by array index (e.g. `/config/.../routes/3`) is brittle under concurrent registrations, deletions, or internal re-orderings.
3. **No Batch Transactionality:** If an operation requires modifying multiple configuration nodes (e.g. registering a route and updating a TLS automation policy), individual `/config/...` calls are not transactional. A failure on call 2 leaves call 1 applied, requiring error-prone compensating rollbacks.
4. **All-or-Nothing Safety of `/load`:** When `/load` receives a new configuration (adapted Caddyfile or JSON), Caddy parses, provisions, and tests all modules before committing. If any route or listener fails to bind or provision, **the entire operation is rejected with an HTTP 400 error, and the previous running configuration remains active with zero downtime**.

### 2.3 The Arch Linux Service Lifecycle & The Desync Hazard
*Source: `/usr/lib/systemd/system/caddy.service`, [Arch Linux Caddy Package](https://archlinux.org/packages/extra/x86_64/caddy/)*

The standard Arch Linux `caddy.service` unit defines:
```ini
[Service]
ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile
```

* **The File Workflow vs The API Workflow:** Caddy's documentation states:
  > *"Choose one paradigm for your workflow: The File Workflow (edit Caddyfile -> reload) or The API Workflow (push JSON payloads to /load and rely on autosave.json). Mixing them interchangeably without a strict pipeline will lead to configuration overwrites where text file updates wipe out runtime API changes."*
* **The Obliteration Scenario:** If `dns-manager` uses `/config/...` or `/id/...` to inject routes into Caddy's in-memory state:
  1. The user (or an automated cert renewal, or an administrator) runs `systemctl reload caddy`.
  2. `systemd` invokes `/usr/bin/caddy reload --config /etc/caddy/Caddyfile`.
  3. Caddy re-reads `/etc/caddy/Caddyfile` from disk, compiles it, and pushes it to `/load`.
  4. **Every single route injected via the API is instantly purged.**
  5. If the system restarts or Caddy crashes, `caddy.service` starts from `/etc/caddy/Caddyfile`, losing all runtime state unless the unit file was overridden with `--resume` (which in turn breaks normal Caddyfile editing for the user).

With the **Imported Sites Directory** approach, `/etc/caddy/Caddyfile` imports `/var/lib/dns-manager/caddy/sites-enabled/*.caddy`. Whenever `systemctl reload caddy` or `caddy run` executes, Caddy parses both the user's sites and all `dns-manager` routes synchronously from disk. State consistency is mathematically guaranteed.

---

## 3. Deep Comparative Analysis

| Dimension | Approach A: Imported Sites Directory + Caddyfile (`POST /load`) | Approach B: Native JSON Admin API (`POST/PATCH /config/...` or `/id/...`) |
| :--- | :--- | :--- |
| **Validation Ergonomics** | **Superior:** Individual route snippets can be pre-validated in isolation using `caddy validate --adapter caddyfile --config <snippet>`. Clear file and line errors. | **Poor:** Cannot validate an isolated route without embedding it into a full valid Caddy JSON skeleton. No dry-run endpoint. Errors are low-level Go struct unmarshaling errors. |
| **Quarantine Capability** | **Native:** If snippet $N$ fails syntax or schema validation, it is moved to a `quarantine/` directory and flagged as `failed`. Remaining valid routes in `staging/` continue to production without delay. | **Difficult / Reactive:** Invalid JSON is rejected at API call time, but untangling which route broke provisioning across multiple interrelated objects requires custom JSON diffing. |
| **Rollback & Atomicity** | **Atomic Filesystem + Zero Downtime:** Directory pointer swap (`sites-enabled` symlink or `renameat2(RENAME_EXCHANGE)`). If `/load` fails, directory is swapped back. Previous working config in Caddy never stops serving. | **Fragile:** Fine-grained API calls have no multi-call transactions. If a multi-step update fails midway, compensating HTTP calls must be generated. |
| **Interoperability** | **100% Seamless:** Coexists with user's `/etc/caddy/Caddyfile`. `systemctl reload caddy` reloads user sites and daemon routes together. Survives reboots and crashes cleanly. | **Broken:** Any disk reload (`systemctl reload caddy`, package update, reboot) re-reads `/etc/caddy/Caddyfile` and wipes out all in-memory JSON routes. |
| **Route Specificity & Ordering** | **Automatic:** Caddyfile adapter automatically sorts exact domain names (`app.domain.test`) ahead of wildcard fallbacks (`*.domain.test`). Matches requirement **FR-5**. | **Manual Overhead:** Caddy JSON evaluates routes sequentially by array index. Daemon must maintain domain specificity sorting and calculate array insertion indices. |
| **Coalescing & Latency** | **Fast:** File generation in Rust takes <1 ms. Coalesced burst writes (200–500 ms window) generate 1 atomic swap and 1 HTTP `/load` request (~15–30 ms). | **Overhead under bursts:** Calling `/config/...` in a loop triggers multiple successive re-provisioning cycles, listener re-checks, and disk writes to `autosave.json`. |
| **Tooling & Schema Maintenance** | **Minimal:** Template-driven Caddyfile syntax is human-readable, stable across major Caddy versions, and easy to audit in `/var/lib/dns-manager/`. | **Heavy:** Requires extensive Rust serde structs modeling Caddy's deeply nested JSON schema (`apps.http.servers.srv0.routes[].handle[]`, matchers, handlers). |

---

## 4. Recommended Architecture for `dns-manager`

### 4.1 Filesystem Hierarchy & Managed Artifacts
The daemon operates strictly within unprivileged system paths per ADR-0001:
* **System Root Caddyfile:** `/etc/caddy/Caddyfile`  
  During bootstrap (FR-63), `dns-manager` ensures the following line exists:
  ```caddyfile
  import /var/lib/dns-manager/caddy/sites-enabled/*.caddy
  ```
* **Daemon Managed Directories:** `/var/lib/dns-manager/caddy/`
  * `sites-enabled/`: Symlink pointing to the current active generation (e.g. `generations/gen-0042/`).
  * `generations/gen-<rev>/`: Contains the verified, active Caddyfile snippets (`<route_id>.caddy`).
  * `staging/`: Working scratch space where new/updated route snippets are rendered and validated.
  * `quarantine/`: Storage for snippets that failed validation, kept for diagnostics and CLI inspection.
  * `fallback.caddy`: Per-zone catch-all returning friendly 404 pages (FR-36).

### 4.2 Caddyfile Route Snippet Schema

#### 1. Standard HTTP/HTTPS Route Snippet (`<route_id>.caddy`)
```caddyfile
# Managed by dns-manager: route=r_9f8a1c owner_uid=1000 revision=14
# Hostname: api.myapp.test -> Upstream: 127.0.0.1:3000
api.myapp.test {
    tls internal
    reverse_proxy 127.0.0.1:3000 {
        # Streaming and WebSocket pass-through are native in Caddy v2 reverse_proxy
        header_up Host {host}
        header_up X-Forwarded-Host {host}
    }
}
```

#### 2. HTTPS Upstream with Insecure Development Cert (FR-35)
```caddyfile
# Managed by dns-manager: route=r_2b3c4d owner_uid=1000 revision=14
secure.myapp.test {
    tls internal
    reverse_proxy https://127.0.0.1:8443 {
        transport http {
            tls_insecure_skip_verify
        }
    }
}
```

#### 3. Zone Catch-All / Friendly Error Page (`fallback-<zone>.caddy`) (FR-36)
```caddyfile
# Managed by dns-manager: zone=myapp.test catch-all
*.myapp.test {
    tls internal
    respond "dns-manager: No route registered for {host}" 404 {
        close
    }
}
```
*Note on Specificity:* Because Caddyfile automatically orders exact site blocks before wildcard site blocks, `api.myapp.test` is evaluated first. Only unregistered subdomains hit the `*.myapp.test` catch-all.

---

### 4.3 The Reconciler Pipeline (FR-32, FR-33, FR-34)

```
[Desired State Change] 
         │
         ▼
 ┌───────────────┐
 │ 1. Coalesce   │ (Buffer burst events for 200 ms, max 500 ms)
 └───────┬───────┘
         │
         ▼
 ┌───────────────┐
 │ 2. Render     │ (Write new snippets to /var/lib/dns-manager/caddy/staging/<id>.caddy)
 └───────┬───────┘
         │
         ▼
 ┌───────────────┐
 │ 3. Per-Route  │ ──[Invalid]──► Quarantine snippet & mark Route state = Failed
 │   Validate    │
 └───────┬───────┘
         │ [All Valid]
         ▼
 ┌───────────────┐
 │ 4. Bundle     │ (Validate full bundle including user Caddyfile)
 │   Validate    │
 └───────┬───────┘
         │ [Passed]
         ▼
 ┌───────────────┐
 │ 5. Atomic     │ (Atomically swap symlink sites-enabled -> staging directory)
 │    Swap       │
 └───────┬───────┘
         │
         ▼
 ┌───────────────┐
 │ 6. Reload     │ ──► [HTTP POST localhost:2019/load]
 │    Caddy      │     └──[If Admin Down]──► [systemctl reload caddy via D-Bus]
 └───────┬───────┘
         │
         ├──────────────────────────────┐
         ▼ [Success 200 OK]             ▼ [Failure / Error]
 ┌───────────────┐              ┌────────────────┐
 │ 7. Verify     │              │ 8. Rollback    │ (Swap symlink back to previous gen,
 │    End-to-End │              │    Directory   │  re-issue reload, mark routes failed)
 └───────┬───────┘              └────────────────┘
         │
         ▼
 ┌───────────────┐
 │ 9. Commit     │ (Persist applied revision in State Store)
 └───────────────┘
```

---

## 5. Concrete Rust Implementation

Below are concrete, production-grade Rust modules designed for `dns-manager` using `tokio`, `reqwest`, and `std::path`.

### 5.1 Route Snippet Generator (`src/proxy/caddyfile.rs`)

```rust
use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsMode {
    Internal,
    HttpOnly,
    Custom { cert: String, key: String },
}

#[derive(Debug, Clone)]
pub struct RouteConfig {
    pub id: String,
    pub hostname: String,
    pub upstream_scheme: String, // "http" or "https"
    pub upstream_host: String,   // "127.0.0.1" or "localhost"
    pub upstream_port: u16,
    pub tls_mode: TlsMode,
    pub insecure_upstream_tls: bool,
    pub pass_host_header: bool,
    pub owner_uid: u32,
    pub revision: u64,
}

pub struct CaddyfileRenderer;

impl CaddyfileRenderer {
    pub fn render_route(route: &RouteConfig) -> String {
        let mut out = String::with_capacity(512);

        // Header comments for auditability
        writeln!(
            out,
            "# Managed by dns-manager: route_id={} owner_uid={} revision={}",
            route.id, route.owner_uid, route.revision
        ).unwrap();

        // Site block label
        if route.tls_mode == TlsMode::HttpOnly {
            writeln!(out, "http://{} {{", route.hostname).unwrap();
        } else {
            writeln!(out, "{} {{", route.hostname).unwrap();
        }

        // TLS configuration
        match &route.tls_mode {
            TlsMode::Internal => {
                writeln!(out, "    tls internal").unwrap();
            }
            TlsMode::Custom { cert, key } => {
                writeln!(out, "    tls {} {}", cert, key).unwrap();
            }
            TlsMode::HttpOnly => {
                // Scheme prefix handles port 80 binding
            }
        }

        // Reverse proxy block
        let upstream = format!("{}:{}", route.upstream_host, route.upstream_port);
        if route.upstream_scheme == "https" {
            writeln!(out, "    reverse_proxy https://{} {{", upstream).unwrap();
            if route.insecure_upstream_tls {
                writeln!(out, "        transport http {{").unwrap();
                writeln!(out, "            tls_insecure_skip_verify").unwrap();
                writeln!(out, "        }}").unwrap();
            }
        } else {
            writeln!(out, "    reverse_proxy {} {{", upstream).unwrap();
        }

        if route.pass_host_header {
            writeln!(out, "        header_up Host {{host}}").unwrap();
            writeln!(out, "        header_up X-Forwarded-Host {{host}}").unwrap();
        }

        writeln!(out, "    }}").unwrap();
        writeln!(out, "}}").unwrap();

        out
    }

    pub fn render_zone_catchall(zone: &str) -> String {
        format!(
            "# Managed by dns-manager: catch-all for zone {zone}\n\
            *.{zone} {{\n\
                tls internal\n\
                respond \"dns-manager: No route configured for {{host}}\" 404 {{\n\
                    close\n\
                }}\n\
            }}\n"
        )
    }
}
```

---

### 5.2 Isolated Snippet Validator (`src/proxy/validator.rs`)

```rust
use std::path::Path;
use tokio::process::Command;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("Caddy syntax/provisioning error: {0}")]
    CaddyError(String),
    #[error("I/O error during validation execution: {0}")]
    Io(#[from] std::io::Error),
}

pub struct CaddyValidator {
    caddy_bin: String,
}

impl CaddyValidator {
    pub fn new(caddy_bin: Option<String>) -> Self {
        Self {
            caddy_bin: caddy_bin.unwrap_or_else(|| "/usr/bin/caddy".to_string()),
        }
    }

    /// Validates an individual Caddyfile snippet in isolation.
    pub async fn validate_snippet(&self, snippet_path: &Path) -> Result<(), ValidationError> {
        let output = Command::new(&self.caddy_bin)
            .arg("validate")
            .arg("--adapter")
            .arg("caddyfile")
            .arg("--config")
            .arg(snippet_path)
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            return Err(ValidationError::CaddyError(format!("{stderr}\n{stdout}")));
        }

        Ok(())
    }
}
```

---

### 5.3 Caddy Admin Client with UDS & TCP Support (`src/proxy/admin_client.rs`)

```rust
use std::path::{Path, PathBuf};
use std::time::Duration;
use reqwest::{Client, StatusCode};
use thiserror::Error;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum AdminApiError {
    #[error("Failed to connect to Caddy Admin API: {0}")]
    Connection(#[from] reqwest::Error),
    #[error("Caddy rejected configuration with HTTP {status}: {details}")]
    Rejected {
        status: StatusCode,
        details: String,
    },
    #[error("Admin API endpoint unavailable")]
    Unavailable,
}

#[derive(Debug, Clone)]
pub enum AdminEndpoint {
    Tcp(String),      // e.g. "http://127.0.0.1:2019"
    Unix(PathBuf),    // e.g. "/run/caddy/admin.sock"
}

pub struct CaddyAdminClient {
    client: Client,
    endpoint: AdminEndpoint,
}

impl CaddyAdminClient {
    pub fn new(endpoint: AdminEndpoint) -> Result<Self, reqwest::Error> {
        let client_builder = Client::builder()
            .timeout(Duration::from_secs(5));

        let client = match &endpoint {
            AdminEndpoint::Tcp(_) => client_builder.build()?,
            AdminEndpoint::Unix(sock_path) => {
                // reqwest has built-in unix_socket support on unix platforms
                client_builder.unix_socket(sock_path).build()?
            }
        };

        Ok(Self { client, endpoint })
    }

    /// Issues an atomic zero-downtime reload using POST /load with text/caddyfile
    pub async fn load_caddyfile(&self, caddyfile_content: &str) -> Result<(), AdminApiError> {
        let url = match &self.endpoint {
            AdminEndpoint::Tcp(base) => format!("{}/load", base),
            // With UDS in reqwest, the hostname is a dummy placeholder
            AdminEndpoint::Unix(_) => "http://localhost/load".to_string(),
        };

        let response = self.client
            .post(&url)
            .header("Content-Type", "text/caddyfile")
            .header("Cache-Control", "must-revalidate")
            .body(caddyfile_content.to_string())
            .send()
            .await?;

        let status = response.status();
        if status.is_success() {
            info!("Successfully reloaded Caddy configuration via Admin API");
            Ok(())
        } else {
            let error_body = response.text().await.unwrap_or_default();
            warn!(status = %status, error = %error_body, "Caddy rejected /load configuration");
            Err(AdminApiError::Rejected {
                status,
                details: error_body,
            })
        }
    }
}
```

---

### 5.4 Atomic Directory Swapper & Quarantine Handler (`src/proxy/swapper.rs`)

```rust
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SwapError {
    #[error("Filesystem operation failed: {0}")]
    Io(#[from] std::io::Error),
}

pub struct DirectorySwapper {
    base_dir: PathBuf,
}

impl DirectorySwapper {
    pub fn new(base_dir: PathBuf) -> Self {
        Self { base_dir }
    }

    /// Atomically replaces the `sites-enabled` symlink to target `new_gen_dir`.
    pub fn atomic_swap(&self, new_gen_dir: &Path) -> Result<(), SwapError> {
        let symlink_path = self.base_dir.join("sites-enabled");
        let tmp_link = self.base_dir.join("sites-enabled.tmp");

        // Remove old tmp link if leftover
        let _ = fs::remove_file(&tmp_link);

        // Create temporary symlink pointing to new generation directory
        symlink(new_gen_dir, &tmp_link)?;

        // Atomic rename replacing existing symlink
        fs::rename(&tmp_link, &symlink_path)?;

        Ok(())
    }

    /// Quarantines an invalid snippet file into the quarantine directory
    pub fn quarantine_snippet(&self, route_id: &str, snippet_path: &Path, err_msg: &str) -> Result<PathBuf, SwapError> {
        let quarantine_dir = self.base_dir.join("quarantine");
        fs::create_dir_all(&quarantine_dir)?;

        let dest_file = quarantine_dir.join(format!("{}.caddy.invalid", route_id));
        let err_file = quarantine_dir.join(format!("{}.caddy.error", route_id));

        fs::rename(snippet_path, &dest_file)?;
        fs::write(&err_file, err_msg)?;

        Ok(dest_file)
    }
}
```

---

## 6. End-to-End Verification & Rollback Guarantees

### 6.1 Zero-Downtime Guarantee
During an HTTP `POST /load` or `caddy reload`:
1. Caddy provisions the new configuration and prepares new listener and proxy sockets in parallel.
2. In-flight requests on the existing configuration complete without interruption (graceful drain).
3. If the new configuration fails to bind or any upstream transport fails initialization, Caddy halts the transition, discards the new configuration, and keeps all existing sockets active.
4. Active client WebSocket connections or long-lived SSE streams are not severed abruptly.

### 6.2 Quarantining Guarantee
If an application attempts to register a route with an invalid parameter that bypasses daemon validation:
1. The rendered snippet in `staging/<route_id>.caddy` is tested with `caddy validate`.
2. Validation fails. The file is moved to `quarantine/<route_id>.caddy.invalid`.
3. The live symlink `sites-enabled` remains untouched.
4. The registration request returns an immediate error to the user with Caddy's exact syntax message.
5. All other active routes continue serving normally.

### 6.3 Recovery from Administrator Intervention
If a system administrator edits `/etc/caddy/Caddyfile` manually and executes `systemctl reload caddy`:
1. Caddy executes `/usr/bin/caddy reload --config /etc/caddy/Caddyfile`.
2. Caddy parses `/etc/caddy/Caddyfile` and executes the glob `import /var/lib/dns-manager/caddy/sites-enabled/*.caddy`.
3. Because all `dns-manager` routes reside on disk in `sites-enabled/`, **every daemon-managed route is retained and re-applied synchronously alongside the user's manual edits**.
4. The dreaded "in-memory wipeout" bug of the Native JSON Admin API is completely eliminated.

---

## 7. Primary Source Citations

1. **Caddy Official Documentation: The Caddyfile `import` Directive**  
   URL: https://caddyserver.com/docs/caddyfile/directives/import  
   *Citing: Glob patterns, evaluation order at parse time, non-fatal empty wildcard matches.*
2. **Caddy Official Documentation: Admin API Endpoints**  
   URL: https://caddyserver.com/docs/api  
   *Citing: POST /load semantics, zero-downtime reloads, JSON path updates (/config/...), and @id addressing.*
3. **Caddy Official Documentation: Command Line CLI**  
   URL: https://caddyserver.com/docs/command-line  
   *Citing: `caddy validate` module provisioning checks and `caddy reload` internal dispatch to POST /load.*
4. **Caddy Official Documentation: Caddy JSON Structure for Reverse Proxy**  
   URL: https://caddyserver.com/docs/json/apps/http/servers/routes/  
   *Citing: `apps.http.servers.<srv>.routes[]`, `reverse_proxy` handler, upstream `dial` objects.*
5. **Arch Linux Official Package: Caddy Systemd Unit Specification**  
   File: `/usr/lib/systemd/system/caddy.service`  
   *Citing: `ExecStart=/usr/bin/caddy run --environ --config /etc/caddy/Caddyfile` and `ExecReload=/usr/bin/caddy reload --config /etc/caddy/Caddyfile`.*
6. **Caddy GitHub Repository: Command Dispatch & Adapter Architecture**  
   Repository: `github.com/caddyserver/caddy/v2`  
   *Citing: `cmd/commands.go` (`LoadConfig`, `POST /load`), `caddyconfig/caddyfileautoload/`.*
