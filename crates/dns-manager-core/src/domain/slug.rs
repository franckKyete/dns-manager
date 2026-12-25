//! Deriving a hostname label from any text, such as a branch name (FR-4).

use sha2::{Digest, Sha256};

use super::hostname::MAX_LABEL;

/// Hex characters of the hash that tells apart labels that had to be cut.
const HASH_LENGTH: usize = 8;

/// The text has no ASCII letter or digit, so no label can be made from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the text has no letter or digit to make a label from")]
pub struct NoUsableCharacter;

/// Turns text into a valid hostname label: lowercase, with one hyphen for each run of anything
/// but ASCII letters and digits, and none at the ends.
///
/// A label that would be too long is cut, and ends in a hash of the whole text, so that texts
/// with the same beginning still differ. The same text always gives the same label.
pub fn slug(text: &str) -> Result<String, NoUsableCharacter> {
    let mut label = text
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    if label.is_empty() {
        return Err(NoUsableCharacter);
    }
    if label.len() > MAX_LABEL {
        label.truncate(MAX_LABEL - HASH_LENGTH - 1);
        if label.ends_with('-') {
            label.pop();
        }
        label.push('-');
        label.push_str(&hex::encode(Sha256::digest(text))[..HASH_LENGTH]);
    }
    Ok(label)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::domain::hostname::Hostname;

    #[test]
    fn text_becomes_a_label() {
        for (text, label) in [
            ("feature/Login_Page", "feature-login-page"),
            ("  Fix: the (old) bug!  ", "fix-the-old-bug"),
            ("a--b -- c", "a-b-c"),
            ("--x--", "x"),
            ("Été 2026", "t-2026"),
            ("123", "123"),
        ] {
            assert_eq!(slug(text).as_deref(), Ok(label), "{text:?}");
        }
    }

    #[test]
    fn text_without_a_usable_character_is_refused() {
        for text in ["", "///", " - _ ", "é✓"] {
            assert_eq!(slug(text), Err(NoUsableCharacter), "{text:?}");
        }
    }

    #[test]
    fn only_a_label_that_is_too_long_is_cut() {
        let fits = "a".repeat(63);
        assert_eq!(slug(&fits), Ok(fits.clone()));

        // The hashes are those `sha256sum` prints for the texts.
        assert_eq!(
            slug(&"a".repeat(64)).unwrap(),
            format!("{}-ffe054fe", "a".repeat(54))
        );
        // A cut right after a hyphen does not leave two.
        let text = format!("{}/{}", "a".repeat(53), "b".repeat(20));
        let label = slug(&text).unwrap();
        assert_eq!(label.len(), 62);
        assert!(label.starts_with(&format!("{}-", "a".repeat(53))));
        assert!(!label.contains("--"), "{label}");
    }

    #[test]
    fn long_texts_with_the_same_beginning_differ() {
        let beginning = "feature/".repeat(10);
        let [first, second] = ["one", "two"].map(|end| slug(&format!("{beginning}{end}")).unwrap());
        assert_ne!(first, second);
        assert_eq!(first[..54], second[..54]);
        assert_eq!(slug(&format!("{beginning}one")), Ok(first));
    }

    proptest! {
        #[test]
        fn every_result_is_a_valid_label(text in "\\PC{0,200}|[a-zA-Z0-9/_. \\-]{0,200}") {
            match slug(&text) {
                Ok(label) => {
                    // As a label of a name, it is accepted and left as it is.
                    let name = format!("{label}.test");
                    let parsed = name.parse::<Hostname>();
                    prop_assert_eq!(parsed.as_ref().map(Hostname::as_str), Ok(name.as_str()));
                    prop_assert!(!label.contains('.'));
                    prop_assert_eq!(slug(&text), Ok(label));
                }
                Err(NoUsableCharacter) => {
                    prop_assert!(!text.bytes().any(|byte| byte.is_ascii_alphanumeric()));
                }
            }
        }
    }
}
