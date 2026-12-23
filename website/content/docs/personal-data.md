+++
title = "Personal data and the law"
description = "What a log shows to everybody for ever, why a digest can be personal data too, and what to do instead."
weight = 35

[extra]
group = "concepts"
+++

This page is not legal advice. It says what the log does, and what the sources say
about records that stay.

## What a log holds

| Part of a statement | Who sees it | How long |
|---|---|---|
| Issuer, subject, digest, content type | Everybody who can reach the service | For ever |
| The time it was registered | The same | For ever |
| The file that it is about | Nobody: the log takes its digest only | It is not there |

This version cannot remove a statement. [Removal](@/docs/policy.md#removal) says what
a log can announce for later. Whoever has a copy keeps it in any case.

## What to keep out

- **Names, email addresses, telephone numbers** and anything else about a person,
  in the issuer and in the subject.
- **The bare digest of something that can be guessed,** such as a telephone number or
  a date of birth: whoever tries all of them finds it.
- **The bare digest of a record about a person,** such as a recording of a call. It
  names that record for ever.

## What the sources say

- **RFC 9943, section 8:** issuers "must carefully review the inclusion of private,
  confidential, or Personally Identifiable Information (PII)" in their statements
  ([RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html#section-8)).
- **The European Data Protection Board** writes about blockchains, whose records
  cannot be taken back either. As a rule, personal data should not be stored there. A
  hash of personal data is personal data too, and one without a secret key or salt is
  in general not enough on a public chain. That something cannot be deleted is no
  excuse ([Guidelines 02/2025](https://www.edpb.europa.eu/documents/guideline/guidelines-022025-on-processing-of-personal-data-through-blockchain_en),
  version 2.0 of July 7, 2026, points 48, 50 and 52). A log run by one operator is not
  covered by all of them, but point 13 calls their measures useful there as well.

Other countries have rules of their own.

## What to do instead

1. **Name things, not people:** a release, an artifact, a number of a record that says
   nothing by itself.
2. **If the record is about a person, register the digest of a file that has a long
   random number in it,** and keep that file elsewhere. Once you delete the file and the
   number, nobody can connect the digest with the person by trying.
3. **Decide who can reach the log.** Who may register is in its
   [policy](@/docs/policy.md). Who may read is not: a log for a closed group belongs
   into a network that only the group can reach.
4. **Ask somebody who knows your law** before you register anything about people.

## What about recordings of calls?

`scitt-server` records nothing and stores no recording. If you register statements about
recordings or transcripts, the rules for recording and keeping them hold for you as they
do without a log. [Recording and data-protection law](https://vcon-server.com/docs/recording-law/),
a page of `vcon-server`, lists them by jurisdiction.
