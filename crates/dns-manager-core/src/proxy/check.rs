//! Renders the Caddy file and checks it with the user's Caddyfile (ADR-0007): Routes that collide
//! with the user's sites are left out, and so is a Route or a name of a Zone page that Caddy would
//! reject.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::watch;
use tokio::task::spawn_blocking;

use super::adapt::{self, Adapt, AdaptError, CADDYFILE};
use super::collisions::UserSites;
use super::render::{CaddyFile, page_addresses, page_site, render_without};
use crate::dns::DropInFiles;
use crate::domain::hostname::Hostname;
use crate::error::{DaemonError, ErrorCode, Result};
use crate::paths::Paths;
use crate::reconcile::pipeline::{DesiredState, Rendered};

/// The Caddy file of one run, and what was found out on the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub file: CaddyFile,
    /// Set if the baseline failed, so nothing was checked and collisions are not known. Caddy's
    /// reload decides, and if it fails the Caddyfile is the likely cause.
    pub caddyfile_error: Option<DaemonError>,
}

impl From<Checked> for Rendered {
    fn from(checked: Checked) -> Self {
        checked.file.into()
    }
}

/// Renders and checks, and remembers the Routes that Caddy rejected.
///
/// Runs of the same value must not overlap, since they share the files of the check.
pub struct RouteCheck {
    paths: Paths,
    adapt: Arc<dyn Adapt>,
    /// The block of each Route that Caddy rejected. The Route stays out until its block changes.
    rejected: Mutex<BTreeMap<Hostname, String>>,
    sites: watch::Sender<Arc<UserSites>>,
}

impl RouteCheck {
    pub fn new(paths: Paths, adapt: Arc<dyn Adapt>) -> Self {
        Self {
            paths,
            adapt,
            rejected: Mutex::default(),
            sites: watch::Sender::default(),
        }
    }

    /// The sites of the last baseline that passed, for the `site-conflict` check at registration.
    pub fn user_sites(&self) -> watch::Receiver<Arc<UserSites>> {
        self.sites.subscribe()
    }

    /// The file to apply. It fails if Caddy rejects the file for a reason that is not one Route.
    pub async fn render(&self, desired: &DesiredState) -> Result<Checked> {
        self.remove_leftovers().await?;
        let (caddyfile, baseline) = match self.baseline().await? {
            Ok(found) => found,
            Err(error) => {
                let sites = UserSites::default();
                return Ok(Checked {
                    file: self.render_known(desired, &sites, &BTreeSet::new()),
                    caddyfile_error: Some(error),
                });
            }
        };
        self.sites.send_if_modified(|sites| {
            let modified = **sites != baseline;
            if modified {
                *sites = Arc::new(baseline.clone());
            }
            modified
        });
        let file = self.render_known(desired, &baseline, &BTreeSet::new());
        let file = match self.accepts(&caddyfile, &file).await {
            Ok(()) => file,
            Err(AdaptError::Failed(error)) => return Err(error),
            Err(rejected @ AdaptError::Rejected(_)) => {
                self.isolate(desired, &baseline, &caddyfile, file, rejected)
                    .await?
            }
        };
        Ok(Checked {
            file,
            caddyfile_error: None,
        })
    }

    /// A copy of the Caddyfile stays behind if the daemon was killed during a check.
    async fn remove_leftovers(&self) -> Result<()> {
        let dir = self.check_dir();
        blocking(move || {
            clear(&dir).map_err(|error| {
                DaemonError::new(
                    ErrorCode::ApplyFailed,
                    format!("cannot empty {}: {error}", dir.display()),
                )
            })
        })
        .await
    }

    fn check_dir(&self) -> PathBuf {
        self.paths.state_dir.join("caddy/check")
    }

    /// The user's Caddyfile and what it serves without the Caddy file. The inner error says why
    /// that cannot be known; the outer one that no check can happen at all.
    async fn baseline(&self) -> Result<std::result::Result<(Vec<u8>, UserSites), DaemonError>> {
        let path = self.paths.host(CADDYFILE);
        let read = blocking(move || Ok(fs::read(path))).await?;
        let caddyfile = match read {
            Ok(caddyfile) => caddyfile,
            Err(error) => return Ok(Err(unusable(&format!("it cannot be read: {error}")))),
        };
        if adapt::has_relative_import(&caddyfile) {
            return Ok(Err(unusable("it imports files by a relative path")));
        }
        let json = match self.adapt_copy(&caddyfile, None).await {
            Ok(json) => json,
            // Without `caddy` there is nothing to skip to.
            Err(AdaptError::Failed(error)) if error.code != ErrorCode::Timeout => {
                return Err(error);
            }
            Err(error) => return Ok(Err(unusable(&error.to_string()))),
        };
        Ok(match UserSites::from_adapted(&json) {
            Ok(sites) => Ok((caddyfile, sites)),
            // The parse error is not repeated: it could quote the configuration.
            Err(_) => Err(unusable("the output of `caddy adapt` cannot be read")),
        })
    }

    /// The file without the Routes that are remembered as rejected.
    fn render_known(
        &self,
        desired: &DesiredState,
        sites: &UserSites,
        refused: &BTreeSet<String>,
    ) -> CaddyFile {
        let file = render_without(desired, sites, refused);
        let mut rejected = self.rejected.lock().unwrap_or_else(PoisonError::into_inner);
        rejected.retain(|hostname, block| {
            desired.routes.contains_key(hostname)
                && file.blocks.get(hostname).is_none_or(|now| now == block)
        });
        let known: Vec<_> = rejected
            .keys()
            .filter(|hostname| file.blocks.contains_key(hostname))
            .cloned()
            .collect();
        drop(rejected);
        without(desired, sites, file, &known)
    }

    /// Whether Caddy accepts the user's Caddyfile with `file` imported.
    async fn accepts(
        &self,
        caddyfile: &[u8],
        file: &CaddyFile,
    ) -> std::result::Result<(), AdaptError> {
        let candidate = file.artifact.contents();
        self.adapt_copy(caddyfile, Some(candidate)).await.map(drop)
    }

    /// The names of the Zone pages that Caddy refuses beside the user's Caddyfile: a site of the
    /// user on another port can clash over how the certificate of its name is got.
    async fn refused_pages(
        &self,
        desired: &DesiredState,
        sites: &UserSites,
        caddyfile: &[u8],
    ) -> Result<BTreeSet<String>> {
        let pages: Vec<_> = desired
            .zones
            .iter()
            .map(|(zone, tls)| {
                let mut names = page_addresses(zone, &desired.zones);
                names.retain(|name| !sites.serves(name, *tls));
                (zone, *tls, names)
            })
            .filter(|(_, _, names)| !names.is_empty())
            .collect();
        let all: String = pages
            .iter()
            .map(|(zone, tls, names)| page_site(zone, *tls, names, sites))
            .collect();
        let mut refused = BTreeSet::new();
        match self.adapt_copy(caddyfile, Some(&all)).await {
            Ok(_) => return Ok(refused),
            Err(AdaptError::Failed(error)) => return Err(error),
            Err(AdaptError::Rejected(_)) => {}
        }
        for (zone, tls, names) in &pages {
            for name in names {
                let alone = page_site(zone, *tls, std::slice::from_ref(name), sites);
                match self.adapt_copy(caddyfile, Some(&alone)).await {
                    Ok(_) => {}
                    Err(AdaptError::Failed(error)) => return Err(error),
                    Err(AdaptError::Rejected(_)) => {
                        refused.insert(name.clone());
                    }
                }
            }
        }
        // Names that each pass alone can still clash: two sites of the user that get their
        // certificates in different ways take only one of them each. Then they are added one at a
        // time, and the one that breaks the file is refused.
        let mut accepted = String::new();
        for (zone, tls, names) in &pages {
            let mut kept = Vec::new();
            let mut page = String::new();
            let passed: Vec<_> = names
                .iter()
                .filter(|name| !refused.contains(*name))
                .collect();
            for name in passed {
                kept.push(name.clone());
                let candidate = page_site(zone, *tls, &kept, sites);
                let all = format!("{accepted}{candidate}");
                match self.adapt_copy(caddyfile, Some(&all)).await {
                    Ok(_) => page = candidate,
                    Err(AdaptError::Failed(error)) => return Err(error),
                    Err(AdaptError::Rejected(_)) => {
                        refused.extend(kept.pop());
                    }
                }
            }
            accepted.push_str(&page);
        }
        // All of them refused alone is a fault of the Caddyfile itself, not of these names.
        Ok(refused)
    }

    /// Checks single Routes to find those Caddy rejects, and returns the file without them.
    async fn isolate(
        &self,
        desired: &DesiredState,
        sites: &UserSites,
        caddyfile: &[u8],
        mut file: CaddyFile,
        mut rejection: AdaptError,
    ) -> Result<CaddyFile> {
        // The Zone pages first, since every file below has them.
        let refused = self.refused_pages(desired, sites, caddyfile).await?;
        if !refused.is_empty() {
            file = self.render_known(desired, sites, &refused);
            match self.accepts(caddyfile, &file).await {
                Ok(()) => return Ok(warn_of_refused(file)),
                Err(AdaptError::Failed(error)) => return Err(error),
                Err(error) => rejection = error,
            }
        }
        let only = |hostname: Option<&Hostname>| {
            let mut alone = desired.clone();
            alone.routes.retain(|name, _| Some(name) == hostname);
            render_without(&alone, sites, &refused)
        };
        // Without this, a fault that is no Route's would be blamed on every one of them.
        match self.accepts(caddyfile, &only(None)).await {
            Ok(()) => {}
            Err(AdaptError::Failed(error)) => return Err(error),
            Err(error) => return Err(rejected_file(&error)),
        }
        let previous = DropInFiles::caddy(&self.paths).previous();
        // Without a last good file every Route is new.
        let previous =
            blocking(move || Ok(fs::read_to_string(previous).unwrap_or_default())).await?;
        // New and changed Routes first. A Route that did not change can still be the bad one, if
        // the user's Caddyfile changed.
        let (unchanged, changed): (Vec<_>, Vec<_>) = file
            .blocks
            .clone()
            .into_iter()
            .partition(|(_, block)| previous.contains(block));
        for suspects in [changed, unchanged] {
            let mut bad = Vec::new();
            for (hostname, block) in suspects {
                match self.accepts(caddyfile, &only(Some(&hostname))).await {
                    Ok(()) => {}
                    Err(AdaptError::Failed(error)) => return Err(error),
                    Err(AdaptError::Rejected(_)) => {
                        tracing::warn!(route = %hostname, "Caddy rejects the site of a Route");
                        self.rejected
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(hostname.clone(), block);
                        bad.push(hostname);
                    }
                }
            }
            if bad.is_empty() {
                continue;
            }
            file = without(desired, sites, file, &bad);
            match self.accepts(caddyfile, &file).await {
                Ok(()) => return Ok(warn_of_refused(file)),
                Err(AdaptError::Failed(error)) => return Err(error),
                Err(error) => rejection = error,
            }
        }
        Err(rejected_file(&rejection))
    }

    /// Runs `caddy adapt` on a private copy of the Caddyfile that imports `candidate` in place of
    /// the Caddy file, or nothing. The copy is removed afterwards.
    async fn adapt_copy(
        &self,
        caddyfile: &[u8],
        candidate: Option<&str>,
    ) -> std::result::Result<Vec<u8>, AdaptError> {
        let dir = self.check_dir();
        let candidate_path = dir.join("dns-manager.caddy");
        let import = candidate.map(|_| candidate_path.as_path());
        let copy = adapt::with_import_of(caddyfile, import);
        let candidate = candidate.map(str::to_owned);
        let files = blocking(move || {
            create_private_dir(&dir)
                .and_then(|()| {
                    let candidate = candidate
                        .map(|contents| PrivateFile::create(candidate_path, contents.as_bytes()))
                        .transpose()?;
                    let copy = PrivateFile::create(dir.join("Caddyfile"), &copy)?;
                    Ok((copy, candidate))
                })
                .map_err(|error| {
                    DaemonError::new(
                        ErrorCode::ApplyFailed,
                        format!("cannot prepare the check in {}: {error}", dir.display()),
                    )
                })
        })
        .await
        .map_err(AdaptError::Failed)?;
        let (copy, _candidate) = &files;
        self.adapt.adapt(&copy.0).await
    }
}

/// The file without the Routes in `bad`, which are reported as rejected.
fn without(
    desired: &DesiredState,
    sites: &UserSites,
    file: CaddyFile,
    bad: &[Hostname],
) -> CaddyFile {
    if bad.is_empty() {
        return file;
    }
    let mut served = desired.clone();
    served
        .routes
        .retain(|hostname, _| file.blocks.contains_key(hostname) && !bad.contains(hostname));
    let mut result = render_without(&served, sites, &file.refused_pages);
    result.left_out = file.left_out;
    for hostname in bad {
        let error = DaemonError::new(
            ErrorCode::ApplyFailed,
            format!("`caddy adapt` rejects the site of {hostname} beside your Caddyfile"),
        )
        .with_hint(
            "look for the name in the Caddyfile, or register the Route differently; if you only \
             changed the Caddyfile, then run `sudo systemctl restart dns-manager`",
        );
        result.left_out.insert(hostname.clone(), error);
    }
    result
}

fn warn_of_refused(file: CaddyFile) -> CaddyFile {
    for name in &file.refused_pages {
        tracing::warn!(
            %name,
            "Caddy refuses the page for unknown names beside your Caddyfile, so it is left out"
        );
    }
    file
}

/// Removes the files in `dir`, if there is one.
fn clear(dir: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    for entry in entries {
        fs::remove_file(entry?.path())?;
    }
    Ok(())
}

fn unusable(reason: &str) -> DaemonError {
    DaemonError::new(
        ErrorCode::ApplyFailed,
        format!("{CADDYFILE} cannot be checked: {reason}"),
    )
    .with_hint(
        "see what `caddy adapt --config /etc/caddy/Caddyfile` says; the check also fails on \
         relative imports, on variables that only caddy.service has, and on files that \
         dns-manager cannot read",
    )
}

fn rejected_file(error: &AdaptError) -> DaemonError {
    DaemonError::new(
        ErrorCode::ApplyFailed,
        format!("the Caddy file does not work with your Caddyfile: {error}"),
    )
    .with_hint("see what `caddy adapt --config /etc/caddy/Caddyfile` says")
}

/// A file only the daemon's user can read, removed when dropped.
struct PrivateFile(PathBuf);

impl PrivateFile {
    fn create(path: PathBuf, contents: &[u8]) -> io::Result<Self> {
        // Left behind if the daemon was killed during a check.
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let guard = Self(path);
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(contents)?;
        Ok(guard)
    }
}

impl Drop for PrivateFile {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.0) {
            tracing::warn!(path = %self.0.display(), %error, "cannot remove a file of the check");
        }
    }
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    fs::set_permissions(dir, Permissions::from_mode(0o700))
}

pub(super) async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    spawn_blocking(operation).await.unwrap_or_else(|error| {
        Err(DaemonError::new(
            ErrorCode::Internal,
            format!("a file operation on the Caddy file did not finish: {error}"),
        ))
    })
}
