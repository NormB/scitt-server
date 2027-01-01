// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
//! Every check, with the requirement that it tests. `docs/spec.md` has the same
//! list in section 22.2.

/// How a document says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    /// MUST, MUST NOT or REQUIRED.
    Must,
    /// SHOULD or RECOMMENDED.
    Should,
    /// The text says that it is so, without one of the words of BCP 14.
    Stated,
}

impl Level {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Must => "MUST",
            Self::Should => "SHOULD",
            Self::Stated => "stated",
        }
    }
}

#[derive(Debug)]
pub(crate) struct Check {
    pub(crate) name: &'static str,
    pub(crate) document: &'static str,
    pub(crate) section: &'static str,
    pub(crate) level: Level,
    /// The requirement in our words.
    pub(crate) requirement: &'static str,
}

macro_rules! checks {
    ($($constant:ident: $name:literal, $document:literal $section:literal, $level:ident, $requirement:literal;)*) => {
        $(pub(crate) static $constant: Check = Check {
            name: $name,
            document: $document,
            section: $section,
            level: Level::$level,
            requirement: $requirement,
        };)*
        /// In the order in which they are printed.
        pub(crate) static ALL: &[&Check] = &[$(&$constant),*];
    };
}

checks! {
    TRANSPORT: "transport", "RFC 10103" "4.4.1.2", Must,
        "The connection is protected against eavesdropping, for example by TLS";
    KEYS_STATUS: "keys-status", "RFC 10103" "2.1", Must,
        "GET /.well-known/scitt-keys answers with the keys";
    KEYS_MEDIA_TYPE: "keys-media-type", "RFC 10103" "2.1", Must,
        "The keys are sent as application/cbor";
    KEYS_SET: "keys-set", "RFC 10103" "2.1", Must,
        "The keys are a COSE Key Set (RFC 9052 section 7): an array of at least one key, each a \
         map with its type, and with a byte string as kid if it has one";
    KEYS_USABLE: "keys-usable", "RFC 10103" "2.1", Stated,
        "The keys can be used to verify receipts: they are whole, and for verifying";
    KEYS_PUBLIC: "keys-public", "RFC 10103" "2.1", Stated,
        "The keys are public keys, without a private part";
    KEYS_THUMBPRINT: "keys-thumbprint", "RFC 10103" "2.2", Should,
        "The kid of a key is its COSE Key Thumbprint (RFC 9679)";
    KEYS_DISTINCT: "keys-distinct", "RFC 10103" "2.2", Must,
        "No URL names two keys: the kid of one is not the base64url form of the kid of another";
    KEY_BASE64URL: "key-base64url", "RFC 10103" "2.2", Must,
        "Each key is found by its kid in base64url without padding";
    KEY_RAW: "key-raw", "RFC 10103" "2.2", Must,
        "A key whose kid is safe in a URL as it is, is found by that, too";
    KEY_MEDIA_TYPE: "key-media-type", "RFC 10103" "2.2", Must,
        "A single key is sent as application/cbor";
    KEY_SAME: "key-same", "RFC 10103" "2.2", Must,
        "The answer is a single COSE Key, the one with this kid";
    KEY_UNKNOWN: "key-unknown", "RFC 10103" "2.2", Must,
        "A kid that no key has is answered with 404";
    REGISTER_STATUS: "register-status", "RFC 10103" "2.3", Stated,
        "A statement that is accepted is answered with 201 or 202";
    REGISTER_LOCATION: "register-location", "RFC 10103" "2.3.1, 2.3.2", Must,
        "That answer has a Location with the URL of the receipt";
    REGISTER_MEDIA_TYPE: "register-media-type", "RFC 10103" "2.3.1", Stated,
        "The receipt in a 201 is sent as application/cose, or as the type of RFC 9943 section 10.2";
    REGISTER_SAME_LOCATION: "register-same-location", "RFC 10103" "2.3.1", Must,
        "A service that answers with 201 and with 202 gives one registered statement the same \
         Location in both";
    RESOLVE_STATUS: "resolve-status", "RFC 10103" "2.4", Stated,
        "GET of the Location answers with 200, or with 204 while registration is in progress";
    RESOLVE_MEDIA_TYPE: "resolve-media-type", "RFC 10103" "2.4.1", Stated,
        "The receipt in a 200 is sent as application/cose, or as the type of RFC 9943 section 10.2";
    RESOLVE_NO_STORE: "resolve-no-store", "RFC 10103" "2.4.2", Should,
        "A 204 has Cache-Control: no-store";
    ENTRY_UNKNOWN: "entry-unknown", "RFC 10103" "2.4.3", Must,
        "An entry ID without a receipt is answered with a 4xx status";
    RECEIPT_TAGGED: "receipt-tagged", "RFC 9942" "4.3", Must,
        "A receipt is a COSE_Sign1 with its tag, 18";
    RECEIPT_HEADERS: "receipt-headers", "RFC 9942" "5.2.1", Must,
        "The protected header of a receipt has the algorithm (1) and the kind of tree (395), both \
         integers";
    RECEIPT_PROOF: "receipt-proof", "RFC 9942" "5.2.1", Must,
        "The unprotected header of a receipt has at least one inclusion proof (396, -1), each a \
         byte string, for the trees 1 (RFC 9162) and 2 (CCF)";
    RECEIPT_CLAIMS: "receipt-claims", "RFC 9943" "6", Must,
        "The protected header of a receipt has CWT claims with an issuer and a subject";
    RECEIPT_KID: "receipt-kid", "RFC 9943" "6", Must,
        "The protected header of a receipt has a kid, if it has no certificate, and the service \
         has that key (RFC 10103 section 2.2)";
    RECEIPT_VERIFIES: "receipt-verifies", "RFC 9943" "5.1", Must,
        "A receipt verifies for the statement (RFC 9942 section 5.2.1) with a key of the service";
    REFUSED_MALFORMED: "refused-malformed", "RFC 10103" "2", Must,
        "What is not a statement is answered with a 4xx or 5xx status";
    REFUSED_SIGNATURE: "refused-signature", "RFC 9943" "6.3", Must,
        "A statement whose signature does not verify is not registered";
    REFUSED_ALGORITHM: "refused-algorithm", "RFC 10103" "2.3.3", Must,
        "A statement with an algorithm that nobody has is refused";
    REFUSED_NO_PAYLOAD: "refused-no-payload", "RFC 10103" "2.3.3", Must,
        "A statement without its payload is refused, if the service did not get it another way";
    REFUSED_HEADERS: "refused-headers", "RFC 9943" "6.3", Must,
        "A statement without the headers of RFC 9943 section 6 is not registered: CWT claims with a \
         subject, and a kid or a certificate";
    REFUSED_4XX: "refused-4xx", "RFC 10103" "2.3.3", Should,
        "A statement that is refused for a fault of the client gets a 4xx status, not a 5xx one";
    PROBLEM_MEDIA_TYPE: "problem-media-type", "RFC 10103" "2", Must,
        "The body of every 4xx and 5xx is sent as application/concise-problem-details+cbor";
    PROBLEM_OBJECT: "problem-object", "RFC 10103" "2", Must,
        "That body is a Concise Problem Details object (RFC 9290): a map in CBOR";
    PROBLEM_TITLE: "problem-title", "RFC 10103" "2", Must,
        "It has a title (-1), a text or a text with its language (tag 38)";
    PROBLEM_DETAIL: "problem-detail", "RFC 10103" "2", Must,
        "It has a detail (-2) of the same kind";
    RETRY_AFTER: "retry-after", "RFC 9110" "10.2.3", Stated,
        "Retry-After, where it is sent, is a number of seconds or an HTTP date";
    RATE_LIMIT: "rate-limit", "RFC 10103" "5.3", Must,
        "A client over the rate limit is answered with 429";
}

/// What no program can see from outside, and why.
pub(crate) const NOT_TESTABLE: &[(&str, Level, &str)] = &[
    (
        "2.1",
        Level::Should,
        "Keys that no longer sign stay available: only somebody who knows the older keys can tell",
    ),
    (
        "2.3",
        Level::Must,
        "The registration policy is applied before anything else is done: the order is not visible",
    ),
    (
        "2.3.3",
        Level::Must,
        "A statement without proof of possession is refused (\"Confirmation Missing\"): no document \
         says where a statement has such a proof",
    ),
    (
        "4.3",
        Level::Must,
        "A service that does not authenticate clients limits their rate, or has another defence: a \
         defence that did not act is not visible",
    ),
    (
        "4.4.2.3",
        Level::Must,
        "Nothing that is not signed, such as a request header, decides about a registration: a \
         test can show that one header does not, never that none does",
    ),
    (
        "5.2",
        Level::Should,
        "The shortest time between two requests fits the service: a matter of its operation",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// The names are options and the specification lists them, so both have to
    /// follow a change here.
    #[test]
    fn the_specification_has_the_same_list() {
        let specification = include_str!("../../../docs/spec.md");
        let start = specification.find("### 22.2 Checks").expect("the section");
        let section = specification[start..].split("\n### ").next().expect("a part");
        let rows = section.lines().filter(|line| line.starts_with("| `"));
        let listed: Vec<_> = rows
            .map(|row| {
                let cells: Vec<_> = row.split('|').map(str::trim).collect();
                (cells[1].trim_matches('`').to_owned(), cells[2].to_owned(), cells[3].to_owned())
            })
            .collect();
        let level = |check: &Check| check.level.as_str().to_owned();
        let ours: Vec<_> = ALL
            .iter()
            .map(|check| {
                let document = check.document.trim_start_matches("RFC ");
                (check.name.to_owned(), format!("{document} {}", check.section), level(check))
            })
            .collect();
        assert_eq!(listed, ours);
    }
}
