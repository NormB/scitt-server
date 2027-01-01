+++
title = "Captures and vCons"
description = "Show later that a capture file or a vCon is unchanged: sign it, register it, check it without a network, and check the receipts that sipnab keeps."
weight = 16

[extra]
group = "how-to"
+++

You have the recording of a call, a capture file or a [vCon](https://datatracker.ietf.org/wg/vcon/about/), and
later somebody asks: is it still the same file, and did it exist at that time? This page goes from the
file to a checked [receipt](@/docs/glossary.md#receipt).

It goes on from [your first statement](@/docs/first-statement.md): the service runs, and you are in the
same directory.

**Decide first whether it may go into a log.** Nobody can delete an entry. A call is about people, so
read [personal data and the law](@/docs/personal-data.md) before you register anything about one. The
steps below put no name, no number and no plain digest of the call into the log.

## Note the file and a random number

A small text file, the note, stands for the capture. It has a random number and the digest of the capture.
You sign the note, and the log gets the digest of the note only:

```sh
echo "stands for a capture" > call.pcap
{ openssl rand -hex 32; sha256sum call.pcap; } > call.note
```

Use a file name that says nothing about the call: the note keeps it. A vCon is a file like any other,
so the steps are the same for `call.vcon.json`.

## Sign and register it

The subject is a random name, so that it does not say when the call was:

```sh
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject "urn:uuid:$(cat /proc/sys/kernel/random/uuid)" \
  --out call.statement call.note >/dev/null
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out call.receipt call.statement | jq .result
```

```text
"ok"
```

Keep `call.note`, `call.statement` and `call.receipt` with the capture, and give the note to nobody who may
not have the capture. The time of the entry is public: it says that something was registered then.

## Check it

This needs no network. The first command checks the note, the second one the capture:

```sh
scitt-client verify --statement call.statement --issuer-key issuer.pem.pub \
  --file call.note --receipt call.receipt \
  --service-key log/receipt-public-key.pem | jq .result
tail -n 1 call.note | sha256sum --check
```

```text
"ok"
call.pcap: OK
```

Both have to be good. The receipt shows that the file did not change after it was registered. It does not
show that the capture is complete, or that nobody changed it before.

## Delete it

Delete the capture and `call.note`, and every copy of both: the random number is in the note. The entry stays in the log, and without the random number
nobody can find out what it was about by trying.

## Check what sipnab registered

[sipnab](https://sipnab.com/) can register a statement for each vCon that it sends to a store. It writes the
answer to a file beside the vCon, whose name ends in `.scitt`. This is another format than the
`.scitt` files of `scitt-client`: JSON, with each part in base64url. sipnab keeps the receipts and does not
check them.

Before you turn that on: the subject of these statements is the uuid of the vCon, which can hold
[the time of the call](@/docs/personal-data.md#what-to-keep-out), and it stays in the log for ever.

Take the statement, its content and the receipt out of the file, here `call.scitt`:

<!-- docs-test: skip it needs a file that sipnab wrote -->
```sh
part() {
  jq -r --arg part "$1" '.statements[] | select(.event == "vcon_sent") | .[$part]' call.scitt
}
decode() { tr '_-' '/+' | awk '{ while (length($0) % 4) $0 = $0 "="; print }' | base64 -d; }
part statement | decode > sent.statement
part receipt | decode > sent.receipt
part content | tr -d '\n' > sent.json
```

If `sent.receipt` is empty or not to be read, look at `status`, `error` and `pending` in the file: the
statement may be refused, or its receipt was not there yet.

Then check them. `sipnab.pub` is the public key that belongs to the key with which sipnab signs, and
`service.pem` has the keys of the service:

<!-- docs-test: skip it needs a file that sipnab wrote -->
```sh
scitt-client verify --statement sent.statement --issuer-key sipnab.pub \
  --file sent.json --receipt sent.receipt --service-key service.pem | jq .result
jq -r .vcon_hash sent.json
printf 'sha512-%s\n' \
  "$(openssl dgst -sha512 -binary call.vcon.json | base64 -w 0 | tr '/+' '_-' | tr -d =)"
```

The result has to be `"ok"`, and the last two lines have to be the same: they are the digest in the
statement and that of the vCon that you have. Without the second comparison you know only that
sipnab signed something.

- If sipnab signs with a certificate, give `--issuer-root` with its authority in place of `--issuer-key`:
  [issuer certificates](@/docs/issuer-certificates.md).
- If its key is an RSA or an EC key, add `--allow-classical-signatures`:
  [post-quantum](@/docs/post-quantum.md).

## Next

- [Many files in one entry](@/docs/lists.md): for more than a few calls a day.
- [One file with its receipts](@/docs/receipts.md): hand out one file in place of two.
- [Prove it with witnesses](@/docs/proofs.md): that the log shows everybody the same.
- [Personal data and the law](@/docs/personal-data.md): what must not go into a log.
