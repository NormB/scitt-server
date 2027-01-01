// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Subjects that look like the number or the address of a person. An entry is
//! public for ever, so nothing is signed about one unless the user allows it.
//!
//! This is a guess by the form of the text. It misses a name, and a number that is
//! written like any other.

use std::borrow::Cow;

use crate::report::{Exit, Failure};

/// The word for programs.
pub(crate) const PERSONAL: &str = "personal-subject";

/// What a subject looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Personal {
    Telephone,
    Email,
    Sip,
}

impl Personal {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Telephone => "a telephone number",
            Self::Email => "an email address",
            Self::Sip => "a SIP address",
        }
    }
}

const TIME_IN_UUID: &str = "The subject has a UUID that holds the time at which it was made, and \
    what is registered is public for ever. If it is about a call, everybody can read when that \
    was. A random UUID, of version 4, does not say it.";

const MAYBE_TIME_IN_UUID: &str = "The subject has a UUID of version 8, which can hold the time at \
    which it was made, as those of vCons do, and what is registered is public for ever. If it is \
    about a call, everybody can read when that was. A random UUID, of version 4, does not say it.";

const SIGNED_PERSONAL: &str = "The subject looks like a telephone number, an email address or a \
    SIP address, and what is registered is public for ever. Next time take one that says nothing \
    about a person, such as a random UUID.";

/// What there is to say about the subject of a statement that is signed already, also by
/// another program. It is no reason to refuse it: sign is where that is decided.
pub(crate) fn warnings(subject: &str) -> impl Iterator<Item = &'static str> {
    let personal = find(subject).map(|_| SIGNED_PERSONAL);
    personal.into_iter().chain(time_warning(subject))
}

/// What there is to say about a time in a UUID of the subject. For a release such a
/// UUID does no harm, so this refuses nothing.
pub(crate) fn time_warning(subject: &str) -> Option<&'static str> {
    if uuid_versions(subject).any(|version| b"167".contains(&version)) {
        Some(TIME_IN_UUID)
    } else if uuid_versions(subject).any(|version| version == b'8') {
        Some(MAYBE_TIME_IN_UUID)
    } else {
        None
    }
}

/// The version, as a digit, of each UUID in the text that has the variant of
/// [RFC 9562 section 4.1](https://www.rfc-editor.org/rfc/rfc9562.html#section-4.1).
fn uuid_versions(text: &str) -> impl Iterator<Item = u8> + '_ {
    let bytes = text.as_bytes();
    let is_apart = |byte: &u8| !byte.is_ascii_alphanumeric();
    bytes.windows(36).enumerate().filter_map(move |(at, found)| {
        let is_whole = bytes[..at].last().is_none_or(is_apart)
            && bytes.get(at + found.len()).is_none_or(is_apart);
        let has_form = found.iter().enumerate().all(|(place, byte)| match place {
            8 | 13 | 18 | 23 => *byte == b'-',
            19 => b"89abAB".contains(byte),
            _ => byte.is_ascii_hexdigit(),
        });
        (is_whole && has_form).then(|| found[14])
    })
}

/// Refuses a subject that looks personal. The message does not repeat it: messages
/// end up in logs.
pub(crate) fn check(subject: &str, is_allowed: bool) -> Result<(), Failure> {
    match find(subject) {
        Some(found) if !is_allowed => {
            let message = format!(
                "the subject looks like {}, and what is registered is public for ever. Take one \
                 that says nothing about a person, such as a random UUID, or allow this one with \
                 --allow-personal-subject",
                found.as_str()
            );
            Err(Failure::new(Exit::Input, PERSONAL, message))
        }
        _ => Ok(()),
    }
}

/// What the subject looks like, if that is personal.
pub(crate) fn find(subject: &str) -> Option<Personal> {
    let text = decoded(subject).to_lowercase();
    by_scheme(&text)
        .or_else(|| has_email(&text).then_some(Personal::Email))
        .or_else(|| has_number(&text).then_some(Personal::Telephone))
}

/// The text without the percent-encoding of the characters that matter here.
fn decoded(subject: &str) -> Cow<'_, str> {
    if !subject.contains('%') {
        return Cow::Borrowed(subject);
    }
    let mut out = subject.to_owned();
    for (code, character) in
        [("%40", "@"), ("%2B", "+"), ("%2b", "+"), ("%3A", ":"), ("%3a", ":"), ("%20", " ")]
    {
        out = out.replace(code, character);
    }
    Cow::Owned(out)
}

/// By the scheme of a URI: at the start always, and further on if an address follows,
/// because `urn:example:sip:2.1` can be a release.
fn by_scheme(text: &str) -> Option<Personal> {
    for (scheme, found) in [
        ("tel:", Personal::Telephone),
        ("sip:", Personal::Sip),
        ("sips:", Personal::Sip),
        ("mailto:", Personal::Email),
    ] {
        for (at, _) in text.match_indices(scheme) {
            if at == 0 {
                return Some(found);
            }
            if text[..at].ends_with(char::is_alphanumeric) {
                continue;
            }
            let rest = &text[at + scheme.len()..];
            let is_address = match found {
                Personal::Telephone => {
                    let number = rest.strip_prefix('+').unwrap_or(rest);
                    number.bytes().take_while(u8::is_ascii_digit).count() >= 3
                }
                Personal::Sip => {
                    rest.split(['/', '?', '#', ' ']).next().is_some_and(|part| part.contains('@'))
                }
                // `has_email` looks at what follows.
                Personal::Email => false,
            };
            if is_address {
                return Some(found);
            }
        }
    }
    None
}

/// Whether there is a text like `name@example.org`.
fn has_email(text: &str) -> bool {
    // In a package URL the version comes after the `@`.
    if text.starts_with("pkg:") {
        return false;
    }
    text.match_indices('@').any(|(at, _)| {
        let is_local = |c: char| c.is_alphanumeric() || "._%+-'".contains(c);
        let before = &text[..at];
        let local = &before[before.trim_end_matches(is_local).len()..];
        let after = &text[at + 1..];
        let is_domain = |c: char| c.is_alphanumeric() || c == '.' || c == '-';
        let domain = &after[..after.len() - after.trim_start_matches(is_domain).len()];
        // `git@` is how a repository is reached, and no person.
        !local.is_empty() && local != "git" && is_mail_domain(domain.trim_end_matches('.'))
    })
}

/// Whether this is the name of a host, and not a version such as `1.0.0-rc` or
/// `v1.2.3.tar.gz`, or the size of a picture as in `@2x.png`.
fn is_mail_domain(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    let [first, .., last] = labels[..] else { return false };
    let is_number =
        |label: &str| !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit());
    let is_version = is_number(first.strip_prefix('v').unwrap_or(first)) && is_number(labels[1]);
    let is_size = labels.len() == 2 && first.strip_suffix('x').is_some_and(is_number);
    let is_top = last.starts_with("xn--")
        || (last.chars().count() >= 2 && last.chars().all(char::is_alphabetic));
    is_top && !is_version && !is_size && labels.iter().all(|label| !label.is_empty())
}

/// Whether there is a telephone number: one with `+` and the code of a country, one
/// grouped as in North America, or a subject that is nothing but 10 to 15 digits and no
/// date and time.
fn has_number(text: &str) -> bool {
    let is_only_digits = text.bytes().all(|byte| byte.is_ascii_digit());
    if is_only_digits && (10..=15).contains(&text.len()) {
        return !is_date_and_time(text);
    }
    let is_part = |c: char| c.is_ascii_digit() || " -.()".contains(c);
    // With a letter or a digit before it, the `+` begins the build of a version.
    let is_international = text.match_indices('+').any(|(at, _)| {
        let after = &text[at + 1..];
        let end = after.len() - after.trim_start_matches(is_part).len();
        let digits = after[..end].bytes().filter(u8::is_ascii_digit).count();
        !text[..at].ends_with(char::is_alphanumeric)
            && after.starts_with(|c: char| ('1'..='9').contains(&c))
            && (7..=15).contains(&digits)
            && !after[end..].starts_with(char::is_alphanumeric)
    });
    is_international
        || text.split(|c: char| !is_part(c) && !c.is_alphanumeric() && c != '_').any(is_grouped)
}

/// Whether these digits are a time from 2000 to 2099, `YYYYMMDDhhmm` with or without the
/// seconds. Builds have such names.
fn is_date_and_time(digits: &str) -> bool {
    let pairs = (0..digits.len()).step_by(2);
    let pairs = pairs.map(|at| digits.get(at..at + 2)?.parse().ok()).collect::<Option<Vec<u8>>>();
    let Some(&[20, year, month, day, hour, minute, ref seconds @ ..]) = pairs.as_deref() else {
        return false;
    };
    let days = match month {
        2 => 28 + u8::from(year % 4 == 0),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return false,
    };
    (1..=days).contains(&day) && hour < 24 && minute < 60 && seconds.iter().all(|&s| s < 60)
}

/// Whether this is a number such as `(555) 010-0199` or `1-555-010-0199`.
fn is_grouped(part: &str) -> bool {
    let is_separator = |c: char| " -.()".contains(c);
    let groups = part.split(is_separator).filter(|group| !group.is_empty());
    let mut lengths = Vec::with_capacity(4);
    for (at, group) in groups.enumerate() {
        if at == 4 || !group.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        // The code of the country.
        if at == 0 && group == "1" {
            continue;
        }
        lengths.push(group.len());
    }
    lengths == [3, 3, 4]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_addresses_are_found() {
        for (subject, found) in [
            ("tel:+15550100199", Personal::Telephone),
            ("TEL:5550199", Personal::Telephone),
            ("urn:example:tel:5550199", Personal::Telephone),
            ("+15550100199", Personal::Telephone),
            ("urn:example:call:+44 20 7946 0958", Personal::Telephone),
            ("https://example.org/calls/%2B442079460958", Personal::Telephone),
            ("call to +49 (0)30 901820", Personal::Telephone),
            ("15550100199", Personal::Telephone),
            ("1798000000", Personal::Telephone),
            // No month 13, no 29 February in 2027, no hour 24, no 60 minutes or seconds,
            // another century, and half a second.
            ("202613281015", Personal::Telephone),
            ("20270229101500", Personal::Telephone),
            ("202612282415", Personal::Telephone),
            ("202612281060", Personal::Telephone),
            ("20261228101560", Personal::Telephone),
            ("212612281015", Personal::Telephone),
            ("2026122810150", Personal::Telephone),
            ("urn:example:555-010-0199", Personal::Telephone),
            ("(555) 010-0199", Personal::Telephone),
            ("1.555.010.0199", Personal::Telephone),
            ("sip:alice@example.org", Personal::Sip),
            ("SIPS:alice@example.org", Personal::Sip),
            ("sip:conference.example.org", Personal::Sip),
            ("urn:example:sip:alice@192.0.2.1", Personal::Sip),
            ("https://example.org/?to=sip%3Aalice%40pbx", Personal::Sip),
            ("mailto:alice@example.org", Personal::Email),
            ("alice@example.org", Personal::Email),
            ("Alice.B+tag@mail.example.org", Personal::Email),
            ("urn:example:consent:alice@example.org", Personal::Email),
            ("urn:example:consent:alice%40example.org", Personal::Email),
            ("Alice <alice@example.org>", Personal::Email),
            ("jürgen@exämple.org", Personal::Email),
            ("alice@163.example", Personal::Email),
            ("alice@x.example", Personal::Email),
            ("https://alice@example.org/repo", Personal::Email),
        ] {
            assert_eq!(find(subject), Some(found), "{subject}");
        }
    }

    #[test]
    fn names_that_only_look_like_one_are_not() {
        for subject in [
            "urn:example:release:2.1",
            "urn:example:release:1.20.300",
            "app 1.0.0+20261228101500",
            "urn:example:build:20261228",
            "urn:example:build:1798000000",
            "20261228",
            "202612281015",
            "20261228101500",
            "20280229235959",
            "2026-12-28",
            "2026-12-28T10:15:00+01:00",
            "urn:uuid:9f0c1b52-6d3e-4c58-8a37-0d5b1f7e2a64",
            "urn:uuid:12345678-1234-4123-8123-123456789012",
            "urn:isbn:978-3-16-148410-0",
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "registry.example/app@sha256:9f86d081884c7d659a2feaa0c55ad015",
            "registry.example:5000/app:2.1",
            "pkg:npm/%40scope/name@1.2.3",
            "pkg:npm/name@1.0.0-beta.example",
            "pkg:deb/debian/curl@7.50.3-1?arch=i386",
            "name@1.0.0-beta.example",
            "module@v1.2.3",
            "module@v1.2.3-beta.example",
            "https://example.org/files/tool@v1.2.3.tar.example",
            "pkg:docker/app@sha256:9f86d081884c7d659a2feaa0c55ad015",
            "@scope/name",
            "icon@2x.example",
            "git@example.org:team/app.git",
            "ssh://git@example.org/team/app",
            "https://example.org/@team/app",
            "urn:example:sip:2.1",
            "urn:example:hotel:12345",
            "urn:example:gossip:a@b",
            "telephone",
            "203.0.113.200",
            "555_010_0199",
            "",
        ] {
            assert_eq!(find(subject), None, "{subject}");
        }
    }

    #[test]
    fn a_time_in_a_uuid_is_told() {
        for (subject, warning) in [
            // The examples of RFC 9562, appendix A and B.
            ("urn:uuid:C232AB00-9414-11EC-B3C8-9F6BDECED846", Some(TIME_IN_UUID)),
            ("urn:uuid:1EC9414C-232A-6B00-B3C8-9F6BDECED846", Some(TIME_IN_UUID)),
            ("urn:uuid:017F22E2-79B0-7CC3-98C4-DC0C0C07398F", Some(TIME_IN_UUID)),
            ("urn:uuid:2489E9AD-2EE2-8E00-8EC9-32D5F69181C0", Some(MAYBE_TIME_IN_UUID)),
            ("urn:uuid:919108f7-52d1-4320-9bac-f847db4148a8", None),
            ("urn:uuid:2ed6657d-e927-568b-95e1-2665a8aea6a2", None),
            ("urn:uuid:5df41881-3aed-3515-88a7-2f4a814cf09e", None),
            // Alone, in the middle, with each variant, and after one that is random.
            ("017f22e2-79b0-7cc3-88c4-dc0c0c07398f", Some(TIME_IN_UUID)),
            ("https://example.org/017f22e2-79b0-7cc3-a8c4-dc0c0c07398f/1", Some(TIME_IN_UUID)),
            ("é017f22e2-79b0-7cc3-b8c4-dc0c0c07398fé", Some(TIME_IN_UUID)),
            (
                "919108f7-52d1-4320-9bac-f847db4148a8/017f22e2-79b0-7cc3-98c4-dc0c0c07398f",
                Some(TIME_IN_UUID),
            ),
            (
                "2489e9ad-2ee2-8e00-8ec9-32d5f69181c0/017f22e2-79b0-7cc3-98c4-dc0c0c07398f",
                Some(TIME_IN_UUID),
            ),
            // Another variant, a part of something longer, and no UUID.
            ("urn:uuid:017f22e2-79b0-7cc3-c8c4-dc0c0c07398f", None),
            ("urn:uuid:017f22e2-79b0-7cc3-78c4-dc0c0c07398f", None),
            ("a017f22e2-79b0-7cc3-98c4-dc0c0c07398f", None),
            ("017f22e2-79b0-7cc3-98c4-dc0c0c07398fa", None),
            ("017f22e2-79b0-7cc3-98c4-dc0c0c07398", None),
            ("017f22e2-79b0-7cc3-98c4-dc0c0c07398g", None),
            ("017f22e2:79b0-7cc3-98c4-dc0c0c07398f", None),
            ("017f22e2-79b0-7cc3-98c4:dc0c0c07398f", None),
            ("urn:example:release:2.1", None),
            ("", None),
        ] {
            assert_eq!(time_warning(subject), warning, "{subject}");
        }
    }

    #[test]
    fn the_message_does_not_repeat_the_subject() {
        let failure = check("urn:example:alice@example.org", false).expect_err("an address");
        assert!(!format!("{failure:?}").contains("alice"));
        assert!(check("urn:example:alice@example.org", true).is_ok());
    }
}
