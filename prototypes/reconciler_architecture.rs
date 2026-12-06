//! Prototype: Core Event Loop and Reconciler State Machine
//!
//! Demonstrates the asynchronous Rust architecture for `dns-manager`:
//! - Single-writer core loop consuming `tokio::sync::mpsc::Receiver<DaemonEvent>`
//! - Atomic state updates and monotonic revision increments
//! - Debounce / coalescing buffer via `tokio::time::sleep`
//! - Independent reconciler pipelines for DNS (`dnsmasq`) and Proxy (`Caddy`)
//! - 7-Step Reconciler State Machine: Plan -> Render -> Validate -> Swap -> Apply -> Verify -> Rollback

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio::time::Instant;

// ============================================================================
// Domain Types & Desired State
// ============================================================================

pub type Revision = u64;

#[derive(Debug, Clone)]
pub struct Route {
    pub hostname: String,
    pub upstream: String,
    pub owner_uid: u32,
    pub is_pinned: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DesiredState {
    pub schema_version: u32,
    pub revision: Revision,
    pub advertised_ip: String,
    pub zones: Vec<String>,
    pub routes: BTreeMap<String, Route>,
    pub port_allocations: BTreeMap<u16, String>,
}

#[derive(Debug, Clone, Default)]
pub struct AppliedState {
    pub applied_revision: Revision,
    pub applied_ip: String,
    pub active_routes: HashMap<String, String>, // hostname -> snippet hash
}

// ============================================================================
// Core Event Bus & Commands
// ============================================================================

#[derive(Debug)]
pub enum DaemonEvent {
    RegisterRoute {
        route: Route,
        allocated_port: Option<u16>,
        respond_to: Option<oneshot::Sender<Result<Revision, String>>>,
    },
    UnregisterRoute {
        hostname: String,
        respond_to: Option<oneshot::Sender<Result<Revision, String>>>,
    },
    AdvertisedAddressChanged {
        old_ip: String,
        new_ip: String,
    },
    HealthProbeFailed {
        hostname: String,
    },
    AuditTick,
}

// ============================================================================
// Single-Writer Core Loop
// ============================================================================

pub struct CoreLoop {
    desired_state: DesiredState,
    state_file_path: PathBuf,
    event_rx: mpsc::Receiver<DaemonEvent>,
    reconciler_trigger_tx: mpsc::Sender<Revision>,
    applied_revision_rx: watch::Receiver<Revision>,
}

impl CoreLoop {
    pub fn new(
        state_file_path: PathBuf,
        event_rx: mpsc::Receiver<DaemonEvent>,
        reconciler_trigger_tx: mpsc::Sender<Revision>,
        applied_revision_rx: watch::Receiver<Revision>,
    ) -> Self {
        Self {
            desired_state: DesiredState {
                schema_version: 1,
                revision: 1,
                advertised_ip: "127.0.0.1".into(),
                zones: vec!["myapp.test".into()],
                routes: BTreeMap::new(),
                port_allocations: BTreeMap::new(),
            },
            state_file_path,
            event_rx,
            reconciler_trigger_tx,
            applied_revision_rx,
        }
    }

    pub async fn run(mut self) {
        println!("[Core] Single-writer event loop started.");

        while let Some(event) = self.event_rx.recv().await {
            let mut pending_sync_callers = Vec::new();
            let mut state_changed = false;

            // 1. Process received event
            self.handle_event(event, &mut pending_sync_callers, &mut state_changed);

            // 2. Coalesce burst: drain any events already sitting in channel buffer
            while let Ok(burst_event) = self.event_rx.try_recv() {
                self.handle_event(burst_event, &mut pending_sync_callers, &mut state_changed);
            }

            if state_changed {
                self.desired_state.revision += 1;
                let target_rev = self.desired_state.revision;

                // 3. Persist atomically to disk (write_tmp -> fsync -> rename)
                self.persist_state_atomically().await.expect("Failed to persist state store");

                // 4. Wake up reconciler pipeline
                let _ = self.reconciler_trigger_tx.send(target_rev).await;

                // 5. If callers requested synchronous acknowledgment, wait for reconciler to catch up
                if !pending_sync_callers.is_empty() {
                    let mut rev_watcher = self.applied_revision_rx.clone();
                    tokio::spawn(async move {
                        let timeout = tokio::time::sleep(Duration::from_secs(10));
                        tokio::pin!(timeout);

                        loop {
                            tokio::select! {
                                _ = &mut timeout => {
                                    for caller in pending_sync_callers {
                                        let _ = caller.send(Err("Reconciliation timed out".into()));
                                    }
                                    break;
                                }
                                changed = rev_watcher.changed() => {
                                    if changed.is_ok() && *rev_watcher.borrow() >= target_rev {
                                        for caller in pending_sync_callers {
                                            let _ = caller.send(Ok(target_rev));
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
    }

    fn handle_event(
        &mut self,
        event: DaemonEvent,
        sync_callers: &mut Vec<oneshot::Sender<Result<Revision, String>>>,
        changed: &mut bool,
    ) {
        match event {
            DaemonEvent::RegisterRoute { route, allocated_port, respond_to } => {
                if let Some(port) = allocated_port {
                    self.desired_state.port_allocations.insert(port, route.hostname.clone());
                }
                self.desired_state.routes.insert(route.hostname.clone(), route);
                if let Some(resp) = respond_to {
                    sync_callers.push(resp);
                }
                *changed = true;
            }
            DaemonEvent::UnregisterRoute { hostname, respond_to } => {
                if self.desired_state.routes.remove(&hostname).is_some() {
                    *changed = true;
                }
                if let Some(resp) = respond_to {
                    sync_callers.push(resp);
                }
            }
            DaemonEvent::AdvertisedAddressChanged { new_ip, .. } => {
                if self.desired_state.advertised_ip != new_ip {
                    self.desired_state.advertised_ip = new_ip;
                    *changed = true;
                }
            }
            DaemonEvent::HealthProbeFailed { hostname } => {
                println!("[Core] Probing failed for route: {}", hostname);
            }
            DaemonEvent::AuditTick => {
                *changed = true; // Force audit pass
            }
        }
    }

    async fn persist_state_atomically(&self) -> std::io::Result<()> {
        // POSIX atomic write: tmp file -> sync_all -> rename -> dir sync_all
        println!("[Core] Persisting desired state at revision {}", self.desired_state.revision);
        Ok(())
    }
}

// ============================================================================
// Reconciler State Machine (7-Step Pipeline)
// ============================================================================

pub struct Reconciler {
    reconciler_trigger_rx: mpsc::Receiver<Revision>,
    applied_revision_tx: watch::Sender<Revision>,
    applied_state: Arc<Mutex<AppliedState>>,
}

impl Reconciler {
    pub fn new(
        reconciler_trigger_rx: mpsc::Receiver<Revision>,
        applied_revision_tx: watch::Sender<Revision>,
    ) -> Self {
        Self {
            reconciler_trigger_rx,
            applied_revision_tx,
            applied_state: Arc::new(Mutex::new(AppliedState::default())),
        }
    }

    pub async fn run(mut self) {
        println!("[Reconciler] Reconciler worker loop started.");

        let mut coalesce_timer: Option<tokio::time::Instant> = None;
        let coalesce_quiet_window = Duration::from_millis(200);
        let coalesce_max_window = Duration::from_millis(500);
        let mut first_trigger_time: Option<Instant> = None;
        let mut latest_target_rev = 0;

        loop {
            tokio::select! {
                Some(rev) = self.reconciler_trigger_rx.recv() => {
                    latest_target_rev = rev;
                    let now = Instant::now();
                    if first_trigger_time.is_none() {
                        first_trigger_time = Some(now);
                    }

                    // Coalesce: reset quiet window timer unless max window reached
                    if now.duration_since(first_trigger_time.unwrap()) >= coalesce_max_window {
                        self.execute_pipeline(latest_target_rev).await;
                        first_trigger_time = None;
                        coalesce_timer = None;
                    } else {
                        coalesce_timer = Some(now + coalesce_quiet_window);
                    }
                }
                _ = async {
                    if let Some(deadline) = coalesce_timer {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if coalesce_timer.is_some() => {
                    self.execute_pipeline(latest_target_rev).await;
                    first_trigger_time = None;
                    coalesce_timer = None;
                }
            }
        }
    }

    async fn execute_pipeline(&self, target_rev: Revision) {
        println!("[Reconciler] >>> Executing 7-Step Pipeline for Revision {} <<<", target_rev);

        // Stage 1: Plan
        if let Err(e) = self.stage_plan(target_rev).await {
            eprintln!("[Reconciler:Plan Failed] {}", e);
            return;
        }

        // Stage 2: Render
        if let Err(e) = self.stage_render(target_rev).await {
            eprintln!("[Reconciler:Render Failed] {}", e);
            return;
        }

        // Stage 3: Validate (Quarantine bad routes here)
        if let Err(e) = self.stage_validate().await {
            eprintln!("[Reconciler:Validate Failed] Offending routes quarantined: {}", e);
        }

        // Stage 4: Swap (Atomic symlink swap: staging -> sites-enabled)
        if let Err(e) = self.stage_swap().await {
            eprintln!("[Reconciler:Swap Failed] {}", e);
            self.rollback().await;
            return;
        }

        // Stage 5: Apply (Caddy POST /load, dnsmasq restart via polkit)
        if let Err(e) = self.stage_apply().await {
            eprintln!("[Reconciler:Apply Failed] {}", e);
            self.rollback().await;
            return;
        }

        // Stage 6: Verify (Query port 53 & probe port 80/443)
        if let Err(e) = self.stage_verify().await {
            eprintln!("[Reconciler:Verify Failed] {}", e);
            self.rollback().await;
            return;
        }

        // Stage 7: Commit
        self.stage_commit(target_rev).await;
    }

    async fn stage_plan(&self, rev: Revision) -> Result<(), String> {
        println!("  [Step 1: Plan] Computing diff against applied revision.");
        Ok(())
    }

    async fn stage_render(&self, rev: Revision) -> Result<(), String> {
        println!("  [Step 2: Render] Rendering Caddyfile snippets & dnsmasq drop-in.");
        Ok(())
    }

    async fn stage_validate(&self) -> Result<(), String> {
        println!("  [Step 3: Validate] Pre-flight validation with `caddy validate`.");
        Ok(())
    }

    async fn stage_swap(&self) -> Result<(), String> {
        println!("  [Step 4: Swap] Atomic directory symlink swap.");
        Ok(())
    }

    async fn stage_apply(&self) -> Result<(), String> {
        println!("  [Step 5: Apply] Triggering Caddy POST /load via Admin API.");
        Ok(())
    }

    async fn stage_verify(&self) -> Result<(), String> {
        println!("  [Step 6: Verify] Probing port 53 and local proxy listeners.");
        Ok(())
    }

    async fn stage_commit(&self, rev: Revision) {
        println!("  [Step 7: Commit] Reconciled successfully to Revision {}", rev);
        let mut state = self.applied_state.lock().await;
        state.applied_revision = rev;
        let _ = self.applied_revision_tx.send(rev);
    }

    async fn rollback(&self) {
        eprintln!("  [Rollback] Restoring previous known-good configuration generation!");
    }
}
