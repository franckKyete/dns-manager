//! What bootstrap reports about the host. Nothing here writes.

use std::fmt;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::dnsmasq_conf::{AdminConfig, ConfigFile, Includes, config_files, neighbours, option};
use super::{Host, Target};
use crate::config::{self, Config, ConfigError, Upstreams};
use crate::diagnostics::port_53;
use crate::diagnostics::port_owner::{self, PortHolder};
use crate::domain::hostname::Hostname;
use crate::error::{DaemonError, Result};
use crate::net::{NetworkSnapshot, candidates, select};
use crate::paths::Paths;
use crate::service::traits::UnitState;
use crate::service::units;

#[derive(Debug)]
pub struct Inspection {
    /// `config.toml`, without which the daemon does not start.
    pub config: std::result::Result<Config, ConfigError>,
    pub packages: Vec<Package>,
    /// The daemon, the managed units, and the host resolver.
    pub units: Vec<(&'static str, Result<UnitState>)>,
    pub port_53: Vec<PortHolder>,
    /// Where `/etc/resolv.conf` points. `None` if it is no link.
    pub resolv_conf: Option<PathBuf>,
    /// `None` if there is no Caddyfile.
    pub caddy_admin: Option<CaddyAdmin>,
    /// Who listens on port 80 or 443, which Caddy needs.
    pub web_ports: Vec<(u16, Vec<PortHolder>)>,
    /// Names of the interfaces that can provide the Advertised Address.
    pub interfaces: Vec<String>,
    /// Lines of the administrator's dnsmasq configuration that already deal with a managed Zone.
    pub mentions: Vec<Mention>,
    /// Problems that do not prevent the bootstrap.
    pub warnings: Vec<String>,
    /// Settings of the administrator that make dnsmasq reject the drop-in.
    pub conflicts: Vec<Conflict>,
    pub(super) dnsmasq_conf: ConfFile,
    /// Whether dnsmasq reads the live drop-in already.
    pub(super) included: bool,
    /// The user's Caddyfile. It only matters where Caddy is installed.
    pub(super) caddyfile: Result<ConfFile>,
}

/// An option in the administrator's dnsmasq configuration that the drop-in cannot live with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub option: &'static str,
    /// Absolute path on the host.
    pub file: PathBuf,
    /// Counted from 1.
    pub line: usize,
}

impl fmt::Display for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { option, file, line } = self;
        write!(f, "{}:{line} sets `{option}`, ", file.display())?;
        f.write_str(if *option == "bind-interfaces" {
            "and dnsmasq does not start with that and the `bind-dynamic` that dns-manager needs"
        } else {
            "which dnsmasq accepts only once, and dns-manager sets it too"
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: &'static str,
    pub installed: bool,
    /// Known only where pacman manages the packages.
    pub version: Option<String>,
}

/// Where Caddy accepts administration requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaddyAdmin {
    pub address: String,
    /// Whether only this machine can reach it.
    pub local: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mention {
    pub zone: Hostname,
    /// Absolute path on the host.
    pub file: PathBuf,
    /// Counted from 1.
    pub line: usize,
    pub text: String,
}

/// A file of the administrator that bootstrap adds a line to, as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ConfFile {
    /// `None` if there is no such file.
    pub contents: Option<Vec<u8>>,
    /// Such a file is read, but never written.
    pub is_link: bool,
}

impl ConfFile {
    pub fn read(host: &Host, target: Target) -> Result<Self> {
        let path = host.path(target);
        let contents = match fs::read(&path) {
            Ok(contents) => Some(contents),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                let operation = format!("cannot read {target}");
                return Err(DaemonError::io(operation, &error));
            }
        };
        let is_link = fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_symlink());
        Ok(Self { contents, is_link })
    }
}

/// Collects the facts bootstrap reports and plans with.
///
/// What cannot be found out becomes a warning, so that it does not hide the rest.
pub async fn inspect(host: &Host) -> Result<Inspection> {
    let mut warnings = Vec::new();
    let loaded = config::load(&host.paths.config_file);
    let config = loaded.as_ref().ok().cloned().unwrap_or_default();
    if let Err(error) = &loaded {
        warnings.push(format!(
            "no usable configuration, so its zones are unknown: {error}"
        ));
    }
    let zones: Vec<_> = config.zones.iter().map(|zone| &zone.name).collect();
    let dnsmasq_conf = ConfFile::read(host, Target::DnsmasqConf)?;
    let contents = dnsmasq_conf.contents.as_deref().unwrap_or_default();
    let includes = Includes::find(&host.paths, contents);
    if includes.total() > 1 {
        warnings.push(format!(
            "{} includes {} {} times; one line is enough",
            Target::DnsmasqConf,
            Target::ManagedDir,
            includes.total()
        ));
    }

    let AdminConfig {
        files,
        included,
        unreadable,
    } = config_files(&host.paths);
    warnings.extend(unreadable);
    if config.dns.upstreams == Upstreams::Inherit
        && let Some(problem) = no_resolv(&files)
    {
        warnings.push(format!(
            "{problem}; remove it or list the servers in `dns.upstreams`"
        ));
    }

    let mut unit_states = Vec::new();
    for unit in [units::DAEMON, units::DNSMASQ, units::CADDY, units::RESOLVED] {
        unit_states.push((unit, host.units.unit_state(unit).await));
    }
    let holders = port_owner::holders(&host.paths.host("/proc"), 53).unwrap_or_else(|error| {
        warnings.push(format!("cannot find out who uses port 53: {error}"));
        Vec::new()
    });
    let web_ports = [80, 443]
        .into_iter()
        .map(|port| {
            let holders =
                port_owner::holders(&host.paths.host("/proc"), port).unwrap_or_else(|error| {
                    warnings.push(format!("cannot find out who uses port {port}: {error}"));
                    Vec::new()
                });
            (port, holders)
        })
        .collect::<Vec<_>>();
    let snapshot = NetworkSnapshot::capture().await.unwrap_or_else(|error| {
        warnings.push(error.message);
        NetworkSnapshot::default()
    });
    let interfaces = candidates(&snapshot, &config.network)
        .into_iter()
        .map(|link| link.name.clone())
        .collect();
    let dnsmasq_runs = unit_states.iter().any(|(unit, state)| {
        *unit == units::DNSMASQ && state.as_ref().is_ok_and(UnitState::is_active)
    });
    let caddy_runs = unit_states.iter().any(|(unit, state)| {
        *unit == units::CADDY && state.as_ref().is_ok_and(UnitState::is_active)
    });
    warnings.extend(
        web_ports
            .iter()
            .filter_map(|(port, holders)| web_port_warning(*port, holders, caddy_runs)),
    );
    let address = select(&snapshot, &config.network).address;
    warnings.extend(port_53::start_warning(
        &holders,
        Some(address),
        dnsmasq_runs,
    ));

    Ok(Inspection {
        config: loaded,
        packages: packages(&host.paths),
        units: unit_states,
        port_53: holders,
        resolv_conf: fs::read_link(host.paths.host("/etc/resolv.conf")).ok(),
        caddy_admin: fs::read_to_string(host.paths.host("/etc/caddy/Caddyfile"))
            .ok()
            .map(|text| caddy_admin(&text)),
        web_ports,
        interfaces,
        mentions: find_mentions(&host.paths, &files, &zones),
        conflicts: find_conflicts(&files),
        warnings,
        dnsmasq_conf,
        included,
        caddyfile: ConfFile::read(host, Target::Caddyfile),
    })
}

/// Warns if something else than Caddy listens on one of its ports.
fn web_port_warning(port: u16, holders: &[PortHolder], caddy_runs: bool) -> Option<String> {
    let foreign: Vec<_> = holders
        .iter()
        .filter(|holder| {
            // While Caddy runs, it is probably what cannot be seen.
            let is_caddy = holder.processes.is_empty()
                || holder
                    .processes
                    .iter()
                    .any(|process| process.name.trim() == "caddy");
            !(caddy_runs && is_caddy)
        })
        .collect();
    (!foreign.is_empty()).then(|| {
        format!(
            "port {port} is held by {}, which keeps Caddy from serving Routes: stop that service \
             or move it to another port",
            port_53::list(&foreign)
        )
    })
}

/// How the administrator's dnsmasq configuration gets along with the drop-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsmasqSettings {
    /// Whether dnsmasq reads the live drop-in.
    pub included: bool,
    /// Settings that make dnsmasq reject the drop-in.
    pub conflicts: Vec<Conflict>,
    /// Says where `no-resolv` is set, which makes dnsmasq ignore inherited DNS Upstreams.
    pub no_resolv: Option<String>,
    /// Says which files could not be read, and why. They can hold anything of the above.
    pub unreadable: Vec<String>,
}

/// Reads `/etc/dnsmasq.conf` and what it includes.
pub fn dnsmasq_settings(paths: &Paths) -> DnsmasqSettings {
    let AdminConfig {
        files,
        included,
        unreadable,
    } = config_files(paths);
    DnsmasqSettings {
        included,
        conflicts: find_conflicts(&files),
        no_resolv: no_resolv(&files),
        unreadable,
    }
}

fn no_resolv(files: &[ConfigFile]) -> Option<String> {
    let (file, line) = find_option(files, "no-resolv").next()?;
    Some(format!(
        "{}:{line} sets `no-resolv`, so dnsmasq ignores the inherited DNS Upstreams",
        file.display()
    ))
}

/// The packages the daemon works with, and whether they are installed.
///
/// Reads the package database of pacman, and looks for a program of each package it does not list.
pub fn packages(paths: &Paths) -> Vec<Package> {
    const PROGRAMS: [(&str, &str); 4] = [
        ("dnsmasq", "dnsmasq"),
        ("caddy", "caddy"),
        ("polkit", "pkaction"),
        ("ca-certificates-utils", "update-ca-trust"),
    ];
    let database = fs::read_dir(paths.host("/var/lib/pacman/local")).ok();
    let database: Option<Vec<String>> = database.map(|entries| {
        entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect()
    });
    PROGRAMS
        .into_iter()
        .map(|(name, program)| {
            let version = database.iter().flatten().find_map(|entry| {
                // `<name>-<version>-<release>`, and only the name can contain more hyphens.
                let (rest, release) = entry.rsplit_once('-')?;
                let (package, version) = rest.rsplit_once('-')?;
                (package == name).then(|| format!("{version}-{release}"))
            });
            Package {
                name,
                // A package such as `dnsmasq-git` provides the program under another name.
                installed: version.is_some() || has_program(paths, program),
                version,
            }
        })
        .collect()
}

fn has_program(paths: &Paths, name: &str) -> bool {
    ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin"]
        .iter()
        .any(|dir| {
            fs::metadata(paths.host(dir).join(name)).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
}

/// Reads the `admin` option from the global options block, which can only come first.
fn caddy_admin(caddyfile: &str) -> CaddyAdmin {
    let mut lines = caddyfile
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let mut address = "localhost:2019".to_owned();
    if lines.next() == Some("{") {
        let mut depth = 1;
        for line in lines {
            let mut words = line.split_whitespace();
            if depth == 1
                && words.next() == Some("admin")
                && let Some(value) = words.next().filter(|value| *value != "{")
            {
                value.trim_matches('"').clone_into(&mut address);
            }
            if line.starts_with('}') {
                depth -= 1;
            }
            if line.ends_with('{') {
                depth += 1;
            }
            if depth == 0 {
                break;
            }
        }
    }
    CaddyAdmin {
        local: is_local(&address),
        address,
    }
}

fn is_local(address: &str) -> bool {
    if address == "off" || address.starts_with("unix/") {
        return true;
    }
    let address = address.rsplit_once('/').map_or(address, |(_, rest)| rest);
    let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
    let host = host.trim_matches(['[', ']']);
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Every place that sets an option.
fn find_option<'a>(
    files: &'a [ConfigFile],
    name: &'a str,
) -> impl Iterator<Item = (&'a Path, usize)> {
    files.iter().flat_map(move |file| {
        file.lines()
            .filter(move |(_, line)| option(line).0 == name.as_bytes())
            .map(|(number, _)| (file.path.as_path(), number))
    })
}

fn find_conflicts(files: &[ConfigFile]) -> Vec<Conflict> {
    ["bind-interfaces", "local-service", "local-ttl"]
        .into_iter()
        .flat_map(|option| {
            find_option(files, option).map(move |(file, line)| Conflict {
                option,
                file: file.to_owned(),
                line,
            })
        })
        .collect()
}

/// Searches the files dnsmasq reads, and those that only look as if it did.
fn find_mentions(paths: &Paths, files: &[ConfigFile], zones: &[&Hostname]) -> Vec<Mention> {
    let mut files = files.to_vec();
    for file in neighbours(paths) {
        if !files.contains(&file) {
            files.push(file);
        }
    }
    let mut mentions = Vec::new();
    for file in files {
        for (number, line) in file.lines() {
            let line = String::from_utf8_lossy(line);
            let names: Vec<_> = line
                .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.')))
                .map(|name| name.trim_matches('.').to_ascii_lowercase())
                .collect();
            for zone in zones {
                let is_in_zone = |name: &String| {
                    name.strip_suffix(zone.as_str())
                        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
                };
                if names.iter().any(is_in_zone) {
                    mentions.push(Mention {
                        zone: (*zone).clone(),
                        file: file.path.clone(),
                        line: number,
                        text: line.clone().into_owned(),
                    });
                }
            }
        }
    }
    mentions
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn pacman_knows_the_versions() {
        let root = tempfile::tempdir().unwrap();
        for entry in [
            "dnsmasq-2.91-1/desc",
            "ca-certificates-utils-20240618-1/desc",
            "caddy-security-1.0-1/desc",
            "ALPM_DB_VERSION",
        ] {
            write(root.path(), &format!("var/lib/pacman/local/{entry}"), "");
        }
        let found = packages(&Paths::with_root(root.path()));
        let versions: Vec<_> = found
            .iter()
            .map(|package| (package.name, package.version.as_deref()))
            .collect();
        assert_eq!(
            versions,
            [
                ("dnsmasq", Some("2.91-1")),
                ("caddy", None),
                ("polkit", None),
                ("ca-certificates-utils", Some("20240618-1")),
            ]
        );
        assert!(found[0].installed && !found[1].installed);

        write(root.path(), "usr/bin/caddy", "");
        let program = root.path().join("usr/bin/caddy");
        fs::set_permissions(program, fs::Permissions::from_mode(0o755)).unwrap();
        let caddy = packages(&Paths::with_root(root.path())).remove(1);
        assert!(caddy.installed && caddy.version.is_none(), "caddy-security");
    }

    #[test]
    fn programs_stand_in_for_packages_elsewhere() {
        let root = tempfile::tempdir().unwrap();
        write(root.path(), "usr/sbin/dnsmasq", "");
        write(root.path(), "usr/bin/caddy", "");
        let program = root.path().join("usr/sbin/dnsmasq");
        fs::set_permissions(program, fs::Permissions::from_mode(0o755)).unwrap();
        let found = packages(&Paths::with_root(root.path()));
        assert!(found[0].installed);
        assert!(!found[1].installed, "not executable");
        assert_eq!(found[0].version, None);
    }

    #[test]
    fn the_admin_endpoint_of_caddy_is_read_from_the_global_options() {
        for (text, address, local) in [
            ("", "localhost:2019", true),
            (
                "# Arch\n{\n\tadmin \"unix//run/caddy/admin.socket\"\n}\n",
                "unix//run/caddy/admin.socket",
                true,
            ),
            ("{\n  admin off\n}", "off", true),
            (
                "{\n  servers {\n  }\n  admin :2019 {\n  }\n}",
                ":2019",
                false,
            ),
            ("{\n admin 0.0.0.0:2019\n}", "0.0.0.0:2019", false),
            ("{\n admin [::1]:2019\n}", "[::1]:2019", true),
            (":80 {\n admin 0.0.0.0:1\n}", "localhost:2019", true),
            (
                "{\n}\nx.test {\n admin 0.0.0.0:1\n}",
                "localhost:2019",
                true,
            ),
        ] {
            let found = caddy_admin(text);
            assert_eq!((&*found.address, found.local), (address, local), "{text}");
        }
    }

    #[test]
    fn zones_are_found_as_whole_names_only() {
        let root = tempfile::tempdir().unwrap();
        write(
            root.path(),
            "etc/dnsmasq.conf",
            "#address=/myapp.test/1.1.1.1\naddress=/API.myapp.test/1.1.1.1\n",
        );
        write(
            root.path(),
            "etc/dnsmasq.d/other.conf",
            "local=/notmyapp.test/\nlocal=/.myapp.test/ # x\nserver=/myapp.test.org/1.1.1.1",
        );
        write(
            root.path(),
            "etc/dnsmasq.d/dns-manager/dns-manager.conf",
            "local=/myapp.test/",
        );
        let zone = "myapp.test".parse().unwrap();
        let paths = Paths::with_root(root.path());
        let mentions = find_mentions(&paths, &config_files(&paths).files, &[&zone]);
        let found: Vec<_> = mentions
            .iter()
            .map(|m| (m.file.to_str().unwrap(), m.line, &*m.text))
            .collect();
        assert_eq!(
            found,
            [
                ("/etc/dnsmasq.conf", 2, "address=/API.myapp.test/1.1.1.1"),
                ("/etc/dnsmasq.d/other.conf", 2, "local=/.myapp.test/"),
            ]
        );
    }
}
