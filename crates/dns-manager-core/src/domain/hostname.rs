//! Canonical hostname parsing and validation.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

const MAX_NAME: usize = 253;
pub(super) const MAX_LABEL: usize = 63;

/// A lowercase DNS name with at least two labels.
///
/// Holding one is proof that the name contains only `a-z`, `0-9`, `-`, and `.`, so it can be
/// written into generated configuration without escaping.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Hostname(String);

impl Hostname {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Refuses a label that starts with `xn--` and is not the encoding of a name. Caddy loads no
    /// configuration that serves such a name, so it must not become a Route or a Zone.
    ///
    /// Not a rule of parsing: a state that already holds such a name still has to load.
    pub fn check_idna(&self) -> Result<(), HostnameError> {
        let undecodable =
            |label: &str| label.starts_with("xn--") && idna::domain_to_unicode(label).1.is_err();
        if self.0.split('.').any(undecodable) {
            return Err(HostnameError::UndecodableLabel);
        }
        Ok(())
    }
}

/// Why a name is not a valid [`Hostname`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HostnameError {
    #[error("must not be empty")]
    Empty,
    #[error("must be at most {MAX_NAME} characters")]
    TooLong,
    #[error("must have at least two labels, such as `myapp.test`")]
    SingleLabel,
    #[error("must not contain an empty label")]
    EmptyLabel,
    #[error("each label must be at most {MAX_LABEL} characters")]
    LabelTooLong,
    #[error("labels must not start or end with a hyphen")]
    EdgeHyphen,
    #[error("only letters, digits, hyphens, and dots are allowed")]
    InvalidCharacter,
    #[error("the last label must not be all digits")]
    NumericTopLevel,
    #[error("a label that starts with `xn--` must be a valid encoding of a name")]
    UndecodableLabel,
}

impl FromStr for Hostname {
    type Err = HostnameError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        if name.is_empty() {
            return Err(HostnameError::Empty);
        }
        if name.len() > MAX_NAME {
            return Err(HostnameError::TooLong);
        }
        for label in name.split('.') {
            validate_label(label)?;
        }
        let (_, last) = name.rsplit_once('.').ok_or(HostnameError::SingleLabel)?;
        // Otherwise `192.168.1.1` would be a name.
        if last.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(HostnameError::NumericTopLevel);
        }
        Ok(Self(name.to_ascii_lowercase()))
    }
}

fn validate_label(label: &str) -> Result<(), HostnameError> {
    if label.is_empty() {
        return Err(HostnameError::EmptyLabel);
    }
    if !label
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(HostnameError::InvalidCharacter);
    }
    if label.len() > MAX_LABEL {
        return Err(HostnameError::LabelTooLong);
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(HostnameError::EdgeHyphen);
    }
    Ok(())
}

impl fmt::Display for Hostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Hostname {
    type Error = HostnameError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        name.parse()
    }
}

impl From<Hostname> for String {
    fn from(name: Hostname) -> Self {
        name.0
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn names_are_lowercased() {
        assert_eq!(
            "API.MyApp.Test".parse::<Hostname>().unwrap().as_str(),
            "api.myapp.test"
        );
    }

    #[test]
    fn invalid_names_are_rejected_with_the_reason() {
        let long_label = format!("{}.test", "a".repeat(64));
        let long_name = format!("{}test", "abcdefg.".repeat(32));
        for (name, expected) in [
            ("", HostnameError::Empty),
            ("localhost", HostnameError::SingleLabel),
            ("a..test", HostnameError::EmptyLabel),
            ("a.test.", HostnameError::EmptyLabel),
            (".test", HostnameError::EmptyLabel),
            ("-a.test", HostnameError::EdgeHyphen),
            ("a-.test", HostnameError::EdgeHyphen),
            ("a_b.test", HostnameError::InvalidCharacter),
            ("a/b.test", HostnameError::InvalidCharacter),
            ("a.test\nserver=6.6.6.6", HostnameError::InvalidCharacter),
            ("é.test", HostnameError::InvalidCharacter),
            ("192.168.1.1", HostnameError::NumericTopLevel),
            (&long_label, HostnameError::LabelTooLong),
            (&long_name, HostnameError::TooLong),
        ] {
            assert_eq!(name.parse::<Hostname>(), Err(expected), "{name:?}");
        }
    }

    #[test]
    fn an_xn_label_has_to_decode() {
        for (name, decodes) in [
            ("xn--mnchen-3ya.test", true),
            ("api.xn--ls8h.test", true),
            ("ab--cd.test", true),
            ("xn--zzzzzzzz.test", false),
            ("api.xn--99999999999.test", false),
            ("xn--a.test", false),
        ] {
            let name: Hostname = name.parse().unwrap();
            assert_eq!(name.check_idna().is_ok(), decodes, "{name}");
        }
    }

    proptest! {
        #[test]
        fn accepted_names_hold_only_safe_characters(name in "\\PC{0,80}|[a-zA-Z0-9.\\-_/\n ]{0,80}") {
            if let Ok(hostname) = name.parse::<Hostname>() {
                prop_assert!(hostname
                    .as_str()
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.')));
                prop_assert_eq!(hostname.as_str().parse::<Hostname>().unwrap(), hostname);
            }
        }
    }
}
