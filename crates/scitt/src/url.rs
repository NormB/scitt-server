// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! The part of RFC 3986 that a client of one service needs: its base URL, and
//! a `Location` resolved against it.
//!
//! What is accepted is narrow on purpose. The caller hands the text to an HTTP
//! library with a parser of its own, and the two must not see different hosts
//! in it.

/// An `http` or `https` URL without user information and fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url {
    scheme: Scheme,
    /// Host and port as written.
    authority: String,
    /// The path, which starts with `/` if it is not empty, and the query.
    target: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    Http,
    Https,
}

impl Scheme {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

impl Url {
    /// Reads an absolute URL. A fragment is dropped.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (scheme, rest) = text.split_once("://")?;
        let scheme = if scheme.eq_ignore_ascii_case("https") {
            Scheme::Https
        } else if scheme.eq_ignore_ascii_case("http") {
            Scheme::Http
        } else {
            return None;
        };
        let (rest, _) = rest.split_once('#').unwrap_or((rest, ""));
        let (authority, target) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        host_and_port(authority)?;
        if !is_target(target) {
            return None;
        }
        let target = remove_dot_segments(target);
        Some(Self { scheme, authority: authority.to_owned(), target })
    }

    /// `reference` as seen from this URL: RFC 3986 section 5.2.
    pub(crate) fn resolve(&self, reference: &str) -> Option<Self> {
        let scheme = self.scheme.as_str();
        let authority = &self.authority;
        let (path, query) = self.path_and_query();
        let absolute = if has_scheme(reference) {
            return Self::parse(reference);
        } else if reference.starts_with("//") {
            format!("{scheme}:{reference}")
        } else if reference.starts_with('/') {
            format!("{scheme}://{authority}{reference}")
        } else if reference.is_empty() || reference.starts_with('#') {
            format!("{scheme}://{authority}{path}{query}")
        } else if reference.starts_with('?') {
            format!("{scheme}://{authority}{path}{reference}")
        } else {
            let (directory, _) = path.rsplit_once('/').unwrap_or_default();
            format!("{scheme}://{authority}{directory}/{reference}")
        };
        Self::parse(&absolute)
    }

    /// True if both have the same scheme, host and port.
    pub(crate) fn has_origin_of(&self, other: &Self) -> bool {
        let port = |url: &Self| {
            let (host, port) = host_and_port(&url.authority)?;
            Some((host.to_ascii_lowercase(), port.unwrap_or(url.scheme.default_port())))
        };
        self.scheme == other.scheme && port(self) == port(other)
    }

    pub(crate) const fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The path, and the query with its `?`.
    pub(crate) fn path_and_query(&self) -> (&str, &str) {
        self.target.split_at(self.target.find('?').unwrap_or(self.target.len()))
    }

    /// This URL with `name=value` as the last part of its query, in place of
    /// every part with that name. The others stay as they are.
    pub(crate) fn with_parameter(&self, name: &str, value: &str) -> Self {
        let (path, query) = self.path_and_query();
        let mut target = format!("{path}?");
        if let Some(query) = query.strip_prefix('?').filter(|query| !query.is_empty()) {
            let has_name = |part: &str| part.split_once('=').map_or(part, |(name, _)| name) == name;
            for part in query.split('&').filter(|part| !has_name(part)) {
                target.push_str(part);
                target.push('&');
            }
        }
        target.push_str(name);
        target.push('=');
        target.push_str(value);
        Self { target, ..self.clone() }
    }

    /// This URL with another path and no query.
    pub(crate) fn with_path(&self, path: &str) -> Self {
        Self { target: path.to_owned(), ..self.clone() }
    }
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}{}", self.scheme.as_str(), self.authority, self.target)
    }
}

/// True if a colon comes before any `/`, `?` and `#`.
fn has_scheme(reference: &str) -> bool {
    reference.find([':', '/', '?', '#']).is_some_and(|at| reference[at..].starts_with(':'))
}

/// The host and the port, if there is one. The host is a name, an IPv4 address
/// or an IPv6 address in brackets. A `%` in it is refused.
fn host_and_port(authority: &str) -> Option<(&str, Option<u16>)> {
    let end = if authority.starts_with('[') {
        authority.find(']')? + 1
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let (host, port) = authority.split_at(end);
    let host_ok = match host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        Some(address) => address.parse::<std::net::Ipv6Addr>().is_ok(),
        None => {
            !host.is_empty()
                && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        }
    };
    let port = match port.strip_prefix(':') {
        None if port.is_empty() => None,
        Some(digits) if digits.bytes().all(|b| b.is_ascii_digit()) => Some(digits.parse().ok()?),
        _ => return None,
    };
    host_ok.then_some((host, port))
}

/// True if only characters are in it that a path and a query can have.
fn is_target(target: &str) -> bool {
    let mut bytes = target.bytes();
    while let Some(byte) = bytes.next() {
        let ok = match byte {
            b'%' => (0..2).all(|_| bytes.next().is_some_and(|b| b.is_ascii_hexdigit())),
            _ => byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&byte),
        };
        if !ok {
            return false;
        }
    }
    true
}

/// The path without `.` and `..` segments (RFC 3986 section 5.2.4), and the
/// query as it is.
fn remove_dot_segments(target: &str) -> String {
    let (path, query) = target.split_at(target.find('?').unwrap_or(target.len()));
    let mut kept: Vec<&str> = Vec::new();
    let mut segments = path.split('/').skip(1).peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        match segment {
            "." | ".." => {
                if segment == ".." {
                    kept.pop();
                }
                if last {
                    kept.push("");
                }
            }
            _ => kept.push(segment),
        }
    }
    let mut out = String::with_capacity(target.len());
    for segment in kept {
        out.push('/');
        out.push_str(segment);
    }
    out + query
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolved(base: &str, reference: &str) -> Option<String> {
        Url::parse(base).expect("a base URL").resolve(reference).map(|url| url.to_string())
    }

    /// The examples of RFC 3986 section 5.4, without fragments.
    #[test]
    fn references_are_resolved_as_in_the_rfc() {
        for (reference, expected) in [
            ("g", "http://a/b/c/g"),
            ("./g", "http://a/b/c/g"),
            ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"),
            ("//g", "http://g"),
            ("?y", "http://a/b/c/d;p?y"),
            ("g?y", "http://a/b/c/g?y"),
            ("#s", "http://a/b/c/d;p?q"),
            ("g#s", "http://a/b/c/g"),
            (";x", "http://a/b/c/;x"),
            ("", "http://a/b/c/d;p?q"),
            (".", "http://a/b/c/"),
            ("./", "http://a/b/c/"),
            ("..", "http://a/b/"),
            ("../", "http://a/b/"),
            ("../g", "http://a/b/g"),
            ("../..", "http://a/"),
            ("../../g", "http://a/g"),
            ("../../../g", "http://a/g"),
            ("/./g", "http://a/g"),
            ("/../g", "http://a/g"),
            ("g.", "http://a/b/c/g."),
            ("..g", "http://a/b/c/..g"),
            ("./../g", "http://a/b/g"),
            ("g/./h", "http://a/b/c/g/h"),
            ("g/../h", "http://a/b/c/h"),
            ("g;x=1/../y", "http://a/b/c/y"),
            ("g?y/../x", "http://a/b/c/g?y/../x"),
        ] {
            let got = resolved("http://a/b/c/d;p?q", reference);
            assert_eq!(got.as_deref(), Some(expected), "{reference:?}");
        }
        assert_eq!(resolved("http://a", "g").as_deref(), Some("http://a/g"), "no path");
        for other in ["g:h", "mailto:a", "ftp://a/b"] {
            assert_eq!(resolved("http://a/", other), None, "{other} is no web address");
        }
    }

    #[test]
    fn an_origin_is_scheme_host_and_port() {
        let same = |a: &str, b: &str| {
            let (a, b) = (Url::parse(a).expect("a URL"), Url::parse(b).expect("a URL"));
            a.has_origin_of(&b)
        };
        assert!(same("https://log.example/a", "HTTPS://LOG.example:443/b?c"), "port 443");
        assert!(same("http://[::1]:80", "http://[::1]/"), "port 80");
        assert!(!same("https://log.example", "http://log.example"), "scheme");
        assert!(!same("https://log.example", "http://log.example:443"), "scheme, one port");
        assert!(!same("https://log.example", "https://log.example:8443"), "port");
        assert!(!same("https://log.example", "https://log.example.example"), "host");
    }

    #[test]
    fn texts_that_two_parsers_could_read_differently_are_refused() {
        for text in [
            "https:/log.example/",
            "https:///a",
            "https://u@log.example/",
            "https://u:p@log.example/",
            "https://log.example:/",
            "https://log.example:+1/",
            "https://log.example:65536/",
            "https://log.example\\@other.example/",
            "https://log.example/a\\b",
            "https://log%2eexample/",
            "https://l\u{f6}g.example/",
            "https://log.example /",
            "https://log.example/a b",
            "https://log.example/a\tb",
            "https://log.example/%4",
            "https://log.example/%zz",
            "https://log.example/[a]",
            "https://[::1/",
            "https://[a.example]/",
            "https://[::1]x/",
            "log.example/a",
            "",
        ] {
            assert_eq!(Url::parse(text), None, "{text:?}");
        }
    }
}
