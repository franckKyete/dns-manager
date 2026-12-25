//! Filesystem locations used by the daemon and by bootstrap.

use std::path::{Path, PathBuf};

/// Every location dns-manager reads or writes.
///
/// Code never spells out an absolute path itself, so a test can move all of them under a
/// temporary directory with [`Paths::with_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub config_file: PathBuf,
    pub control_socket: PathBuf,
    pub lock_file: PathBuf,
    /// Managed Directory of the dnsmasq drop-in.
    pub dnsmasq_dir: PathBuf,
    /// Managed Directory of the Caddy file.
    pub caddy_dir: PathBuf,
    /// Files other services may read, such as the Root Certificate.
    pub public_dir: PathBuf,
    pub bootstrap_dir: PathBuf,
    root: PathBuf,
}

impl Paths {
    /// The locations on a real host.
    pub fn system() -> Self {
        Self::with_root("/")
    }

    /// The same layout below `root`.
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let state_dir = root.join("var/lib/dns-manager");
        let runtime_dir = root.join("run/dns-manager");
        Self {
            config_file: root.join("etc/dns-manager/config.toml"),
            control_socket: runtime_dir.join("control.sock"),
            lock_file: runtime_dir.join("daemon.lock"),
            dnsmasq_dir: root.join("etc/dnsmasq.d/dns-manager"),
            caddy_dir: root.join("etc/caddy/dns-manager"),
            public_dir: state_dir.join("public"),
            bootstrap_dir: state_dir.join("bootstrap"),
            state_dir,
            runtime_dir,
            root,
        }
    }

    /// Where a file that dns-manager does not own lives, given its absolute path on a real host.
    pub fn host(&self, absolute: impl AsRef<Path>) -> PathBuf {
        let absolute = absolute.as_ref();
        self.root
            .join(absolute.strip_prefix("/").unwrap_or(absolute))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_paths_match_the_plan() {
        let paths = Paths::system();
        assert_eq!(paths.state_dir, Path::new("/var/lib/dns-manager"));
        assert_eq!(paths.runtime_dir, Path::new("/run/dns-manager"));
        assert_eq!(paths.config_file, Path::new("/etc/dns-manager/config.toml"));
        assert_eq!(
            paths.control_socket,
            Path::new("/run/dns-manager/control.sock")
        );
        assert_eq!(paths.lock_file, Path::new("/run/dns-manager/daemon.lock"));
        assert_eq!(paths.dnsmasq_dir, Path::new("/etc/dnsmasq.d/dns-manager"));
        assert_eq!(paths.caddy_dir, Path::new("/etc/caddy/dns-manager"));
        assert_eq!(paths.public_dir, Path::new("/var/lib/dns-manager/public"));
        assert_eq!(
            paths.bootstrap_dir,
            Path::new("/var/lib/dns-manager/bootstrap")
        );
        assert_eq!(
            paths.host("/etc/dnsmasq.conf"),
            Path::new("/etc/dnsmasq.conf")
        );
    }

    #[test]
    fn a_root_prefix_moves_every_path() {
        let paths = Paths::with_root("/tmp/x");
        for path in [
            &paths.state_dir,
            &paths.runtime_dir,
            &paths.config_file,
            &paths.control_socket,
            &paths.lock_file,
            &paths.dnsmasq_dir,
            &paths.caddy_dir,
            &paths.public_dir,
            &paths.bootstrap_dir,
            &paths.host("/etc/dnsmasq.conf"),
        ] {
            assert!(path.starts_with("/tmp/x"), "{}", path.display());
        }
    }
}
