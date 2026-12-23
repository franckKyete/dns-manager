//! The administrator's dnsmasq configuration, and the one line bootstrap adds to it.
//!
//! The files may hold any bytes, so everything outside our line is passed through untouched.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::Target;
use crate::paths::Paths;

/// Ends every line that belongs to dns-manager. dnsmasq reads it as a comment.
pub const MARKER: &str = "# managed by dns-manager";

/// Makes dnsmasq read the live file in the Managed Directory, but not the staged and previous ones.
pub const INCLUDE_LINE: &str =
    "conf-dir=/etc/dnsmasq.d/dns-manager,*.conf # managed by dns-manager";

/// The lines that make dnsmasq read the Managed Directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Includes {
    pub managed: usize,
    /// Written by the administrator, and therefore never removed.
    pub unmanaged: usize,
}

impl Includes {
    pub fn find(contents: &[u8]) -> Self {
        let mut found = Self::default();
        for line in lines(contents).filter(|line| includes_drop_in(line)) {
            if is_managed(line) {
                found.managed += 1;
            } else {
                found.unmanaged += 1;
            }
        }
        found
    }

    pub fn total(self) -> usize {
        self.managed + self.unmanaged
    }
}

/// The contents with our line at the end.
pub(super) fn with_include(contents: &[u8]) -> Vec<u8> {
    let mut result = contents.to_vec();
    if !result.is_empty() && !result.ends_with(b"\n") {
        result.push(b'\n');
    }
    result.extend_from_slice(INCLUDE_LINE.as_bytes());
    result.push(b'\n');
    result
}

/// The contents without any line that carries our marker. `None` if there is none.
pub(super) fn without_managed_lines(contents: &[u8]) -> Option<Vec<u8>> {
    let kept: Vec<_> = lines(contents).filter(|line| !is_managed(line)).collect();
    (kept.len() != lines(contents).count()).then(|| kept.concat())
}

/// A file that dnsmasq reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ConfigFile {
    /// Absolute path on the host.
    pub path: PathBuf,
    pub contents: Vec<u8>,
}

impl ConfigFile {
    /// `None` if there is no such file.
    fn read(paths: &Paths, path: PathBuf) -> io::Result<Option<Self>> {
        let file = paths.host(&path);
        // Reading a FIFO would block.
        if !existing(fs::metadata(&file))?.is_some_and(|metadata| metadata.is_file()) {
            return Ok(None);
        }
        let contents = existing(fs::read(file))?;
        Ok(contents.map(|contents| Self { path, contents }))
    }

    /// The effective lines, with their number counted from 1.
    pub fn lines(&self) -> impl Iterator<Item = (usize, &[u8])> {
        lines(&self.contents)
            .map(effective)
            .enumerate()
            .map(|(index, line)| (index + 1, line))
            .filter(|(_, line)| !line.is_empty())
    }
}

/// What dnsmasq reads besides the drop-in.
#[derive(Debug, Default)]
pub(super) struct AdminConfig {
    /// By path.
    pub files: Vec<ConfigFile>,
    /// Whether any of this makes dnsmasq read the live drop-in.
    pub included: bool,
    /// Says which files and directories could not be read, and why.
    pub unreadable: Vec<String>,
}

/// `/etc/dnsmasq.conf` and everything it includes, except the Managed Directory.
///
/// Debian's service also passes a directory on the command line, which counts as included.
pub(super) fn config_files(paths: &Paths) -> AdminConfig {
    let AdminConfig {
        mut files,
        mut included,
        mut unreadable,
    } = AdminConfig::default();
    let mut pending = vec![PathBuf::from(Target::DnsmasqConf.as_str())];
    if let Ok(defaults) = fs::read_to_string(paths.host("/etc/default/dnsmasq"))
        && let Some(value) = defaults
            .lines()
            .filter_map(|line| line.trim().strip_prefix("CONFIG_DIR="))
            .next_back()
    {
        let dir = IncludedDir::parse(unquoted(value.as_bytes()));
        included |= dir.includes_drop_in();
        pending.extend(dir.files(paths, &mut unreadable));
    }
    while let Some(path) = pending.pop() {
        if files.iter().any(|file| file.path == path) {
            continue;
        }
        let file = match ConfigFile::read(paths, path.clone()) {
            Ok(Some(file)) => file,
            Ok(None) => continue,
            Err(error) => {
                unreadable.push(cannot_read(&path, &error));
                continue;
            }
        };
        for (_, line) in file.lines() {
            if includes_drop_in(line) {
                included = true;
                continue;
            }
            match option(line) {
                (b"conf-file", Some(value)) => pending.push(to_path(unquoted(value))),
                (b"conf-dir", Some(value)) => {
                    pending.extend(IncludedDir::parse(value).files(paths, &mut unreadable));
                }
                _ => {}
            }
        }
        files.push(file);
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    unreadable.sort();
    // Several files can include the same one.
    unreadable.dedup();
    AdminConfig {
        files,
        included,
        unreadable,
    }
}

/// Files next to the Managed Directory, whether or not dnsmasq reads them.
pub(super) fn neighbours(paths: &Paths) -> Vec<ConfigFile> {
    let dir = Path::new(Target::DropInParent.as_str());
    let mut files: Vec<_> = names_in(paths, dir)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|name| ConfigFile::read(paths, dir.join(name)).ok()?)
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    files
}

/// The value of a `conf-dir` option.
struct IncludedDir<'a> {
    dir: &'a [u8],
    /// Endings with a star select files, the others skip files.
    endings: Vec<&'a [u8]>,
}

impl<'a> IncludedDir<'a> {
    fn parse(value: &'a [u8]) -> Self {
        let mut arguments = value.split(|byte| *byte == b',').map(unquoted);
        let mut dir = arguments.next().unwrap_or_default();
        while let [rest @ .., b'/'] = dir {
            dir = rest;
        }
        Self {
            dir,
            endings: arguments.filter(|ending| !ending.is_empty()).collect(),
        }
    }

    fn is_managed_dir(&self) -> bool {
        self.dir == Target::ManagedDir.as_str().as_bytes()
    }

    fn includes_drop_in(&self) -> bool {
        self.is_managed_dir() && self.selects(b"dns-manager.conf")
    }

    fn selects(&self, name: &[u8]) -> bool {
        let (selected, skipped): (Vec<&[u8]>, Vec<&[u8]>) = self
            .endings
            .iter()
            .copied()
            .partition(|ending| ending.starts_with(b"*"));
        !name.starts_with(b".")
            && !name.ends_with(b"~")
            && !(name.starts_with(b"#") && name.ends_with(b"#"))
            && (selected.is_empty() || selected.iter().any(|ending| name.ends_with(&ending[1..])))
            && !skipped.iter().any(|ending| name.ends_with(ending))
    }

    fn files(&self, paths: &Paths, unreadable: &mut Vec<String>) -> Vec<PathBuf> {
        if self.is_managed_dir() {
            return Vec::new();
        }
        let dir = to_path(self.dir);
        let names = names_in(paths, &dir).unwrap_or_else(|error| {
            unreadable.push(cannot_read(&dir, &error));
            Vec::new()
        });
        names
            .into_iter()
            .filter(|name| self.selects(name.as_encoded_bytes()))
            .map(|name| dir.join(name))
            .collect()
    }
}

/// Nothing if there is no such directory.
fn names_in(paths: &Paths, dir: &Path) -> io::Result<Vec<OsString>> {
    existing(fs::read_dir(paths.host(dir)))?
        .into_iter()
        .flatten()
        .map(|entry| Ok(entry?.file_name()))
        .collect()
}

fn existing<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

fn cannot_read(path: &Path, error: &io::Error) -> String {
    format!("cannot read {}: {error}", path.display())
}

fn to_path(bytes: &[u8]) -> PathBuf {
    OsStr::from_bytes(bytes).into()
}

/// Splits an effective line into the name of the option and its value.
pub(super) fn option(line: &[u8]) -> (&[u8], Option<&[u8]>) {
    match line.iter().position(|byte| *byte == b'=') {
        Some(equals) => (
            line[..equals].trim_ascii(),
            Some(line[equals + 1..].trim_ascii()),
        ),
        None => (line, None),
    }
}

/// The lines with their line ends.
fn lines(contents: &[u8]) -> impl Iterator<Item = &[u8]> {
    contents.split_inclusive(|byte| *byte == b'\n')
}

fn is_managed(line: &[u8]) -> bool {
    line.trim_ascii_end().ends_with(MARKER.as_bytes())
}

/// The line as dnsmasq reads it: a `#` starts a comment at the start or after white space.
fn effective(line: &[u8]) -> &[u8] {
    let comment = (0..line.len()).find(|&index| {
        line[index] == b'#' && (index == 0 || line[index - 1].is_ascii_whitespace())
    });
    line[..comment.unwrap_or(line.len())].trim_ascii()
}

fn includes_drop_in(line: &[u8]) -> bool {
    match option(effective(line)) {
        (b"conf-dir", Some(value)) => IncludedDir::parse(value).includes_drop_in(),
        (b"conf-file", Some(value)) => unquoted(value) == Target::DropIn.as_str().as_bytes(),
        _ => false,
    }
}

fn unquoted(value: &[u8]) -> &[u8] {
    let value = value.trim_ascii();
    match value {
        [b'"', inner @ .., b'"'] => inner,
        _ => value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find(text: &str) -> (usize, usize) {
        let found = Includes::find(text.as_bytes());
        (found.managed, found.unmanaged)
    }

    #[test]
    fn the_line_carries_the_marker_and_is_recognized() {
        assert!(INCLUDE_LINE.ends_with(MARKER));
        assert_eq!(find(INCLUDE_LINE), (1, 0));
    }

    #[test]
    fn equivalent_lines_of_the_administrator_count() {
        for line in [
            "conf-dir=/etc/dnsmasq.d/dns-manager",
            "conf-dir=/etc/dnsmasq.d/dns-manager/,*.conf",
            "  conf-dir = \"/etc/dnsmasq.d/dns-manager\" , *.conf  # mine",
            "conf-dir=/etc/dnsmasq.d/dns-manager,.bak",
            "conf-file=/etc/dnsmasq.d/dns-manager/dns-manager.conf",
        ] {
            assert_eq!(find(line), (0, 1), "{line}");
        }
    }

    #[test]
    fn other_lines_do_not_include_the_directory() {
        for line in [
            "",
            "#conf-dir=/etc/dnsmasq.d/dns-manager,*.conf",
            "#conf-dir=/etc/dnsmasq.d/dns-manager,*.conf # managed by dns-manager",
            "conf-dir=/etc/dnsmasq.d,*.conf",
            "conf-dir=/etc/dnsmasq.d/dns-manager,*.dnsmasq",
            "conf-dir=/etc/dnsmasq.d/dns-manager,.conf",
            "conf-file=/etc/dnsmasq.d/dns-manager",
            "conf-dir",
        ] {
            assert_eq!(find(line), (0, 0), "{line}");
        }
    }

    #[test]
    fn appending_can_be_undone_even_without_a_final_newline() {
        let added = with_include(b"a\nb");
        assert_eq!(added, format!("a\nb\n{INCLUDE_LINE}\n").as_bytes());
        assert_eq!(without_managed_lines(&added).unwrap(), b"a\nb\n");
        assert_eq!(with_include(b""), format!("{INCLUDE_LINE}\n").as_bytes());
    }

    #[test]
    fn only_marked_lines_are_removed() {
        let text = format!(
            "# caf\u{e9}\r\n{INCLUDE_LINE}\nconf-dir=/etc/dnsmasq.d/dns-manager\n#{INCLUDE_LINE}\nend"
        );
        let mut bytes = text.into_bytes();
        bytes.push(0xff);
        let kept = without_managed_lines(&bytes).unwrap();
        assert_eq!(
            kept,
            [
                "# caf\u{e9}\r\nconf-dir=/etc/dnsmasq.d/dns-manager\nend".as_bytes(),
                &[0xff]
            ]
            .concat()
        );
        assert_eq!(without_managed_lines(&kept), None);
    }

    #[test]
    fn included_files_are_found_wherever_they_are() {
        let root = tempfile::tempdir().unwrap();
        let write = |path: &str, text: &str| {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write(
            "etc/dnsmasq.conf",
            "conf-dir=/etc/more/,*.conf\nconf-dir=/etc/dnsmasq.d/dns-manager\nconf-file=/gone\n",
        );
        write("etc/more/a.conf", "conf-file = \"/srv/deep\" # x\n\nx");
        write("etc/more/b.txt", "");
        write("etc/more/.c.conf", "");
        write("srv/deep", "conf-file=/etc/dnsmasq.conf");
        write("etc/dnsmasq.d/x.conf", "");
        write("etc/dnsmasq.d/x.dpkg-old", "");
        write(
            "etc/dnsmasq.d/dns-manager/dns-manager.conf",
            "conf-file=/srv/no",
        );
        write("srv/no", "");
        let paths = Paths::with_root(root.path());
        assert!(config_files(&paths).included);
        let found = || -> Vec<_> {
            let files = config_files(&paths).files.into_iter();
            files.map(|file| file.path.display().to_string()).collect()
        };
        assert_eq!(
            found(),
            ["/etc/dnsmasq.conf", "/etc/more/a.conf", "/srv/deep"]
        );
        let line = config_files(&paths).files[1].lines().last().map(|(n, _)| n);
        assert_eq!(line, Some(3));

        write(
            "etc/default/dnsmasq",
            "#CONFIG_DIR=/x\nCONFIG_DIR=/etc/dnsmasq.d,.dpkg-dist,.dpkg-old\n",
        );
        assert_eq!(found()[1], "/etc/dnsmasq.d/x.conf");
        assert_eq!(found().len(), 4);

        write("etc/dnsmasq.conf", "");
        assert!(!config_files(&paths).included);
        write(
            "etc/default/dnsmasq",
            "CONFIG_DIR=/etc/dnsmasq.d/dns-manager\n",
        );
        assert!(config_files(&paths).included);
    }
}
