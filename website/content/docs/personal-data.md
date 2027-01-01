+++
title = "Personal data and the law"
description = "What a log shows to everybody for ever, why a digest can be personal data too, and what to do instead."
weight = 45

[extra]
group = "concepts"
+++

What you register can be read by everybody who reaches the service, and it cannot be removed. So decide
before the first statement what must not be in one. The short rule: **no names of people, and no digest of
something about a person unless you add a random number.** An [example](#add-a-random-number) is below.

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
- **The name of a file,** if it was made from a number, a name or a time. Many telephone
  systems name recordings like that.
- **A UUID with a time in it.** Those of the versions 1, 6 and 7 hold the time at which
  they were made, and those of version 8 can. For a call, that is when it began. Take
  random ones, of version 4: the first digit of the third group is then a 4
  ([RFC 9562](https://www.rfc-editor.org/rfc/rfc9562.html)).

`scitt-client` 0.2 signs any subject that you give it. From 0.3 on, `sign` refuses one
that looks like a telephone number, an email address or a SIP address, unless you allow
it. It cannot find a name. From 0.5.1 on, `sign` also warns of a UUID with a time in it,
and signs all the same. `register` warns of both then, also if another program signed the
statement.

**The entry has a time of its own,** which you cannot leave out. Even with a random
subject and digest it says that something happened at about that time. If that is too
much, register later, or many records at once: [one entry for a list of files](@/docs/lists.md).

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
   random number in it,** 32 random bytes, and keep that file elsewhere. Once you delete
   the file and the number, nobody can connect the digest with the person by trying.
3. **Decide who can reach the log.** Who may register is in its
   [policy](@/docs/policy.md). Who may read is not: a log for a closed group belongs
   into a network that only the group can reach.
4. **Ask somebody who knows your law** before you register anything about people.

## Add a random number

Here a record is about a person. The random number goes into the file that is signed, and nobody can guess that
file. You need [`scitt-client`](@/docs/install.md) and a key:

```sh
scitt-client keygen --out issuer.pem >/dev/null
echo "a record about a person" > record.txt
openssl rand -hex 32 > number.txt
cat number.txt record.txt > signed-file.txt
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:record:4711 --out record.statement signed-file.txt >/dev/null
```

Keep `number.txt` with the record, and never publish it. Later both together show what was signed:

```sh
cat number.txt record.txt > check.txt
scitt-client verify --statement record.statement --issuer-key issuer.pem.pub \
  --file check.txt | jq .result
```

```text
"ok"
```

If the record has to go, delete it together with `number.txt` and every file made of them. The digest stays in
the log, and says nothing any more.

## What about recordings of calls?

`scitt-server` records nothing and stores no recording. If you register statements about
recordings or transcripts, the rules for recording and keeping them hold for you as they
do without a log. [Recording and data-protection law](https://vcon-server.com/docs/recording-law/),
a page of `vcon-server`, lists them by jurisdiction. [Captures and vCons](@/docs/captures.md) has the commands.

## Next

- [Policy](@/docs/policy.md#removal): what a log can announce about a later removal.
- [Look inside your first statement](@/docs/first-statement.md): what is public.
