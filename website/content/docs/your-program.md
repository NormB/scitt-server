+++
title = "Register from your own program"
description = "Make a statement, register it and check the receipt in Python, with every byte explained, so that you can do the same in another language."
weight = 18

[extra]
group = "how-to"
+++

Your program is not in Rust, and you do not want to start [`scitt-client`](@/docs/client.md) from it. This page
makes a statement, registers it and checks the receipt with about 130 lines of Python. The parts are the same in
every language: SHA-256, one signature, a little CBOR and one HTTP request.

If starting a command is good enough, do that: it checks more, and
[its JSON](@/docs/client.md#in-a-script) is made for scripts. In Rust, use the [library](@/docs/library.md).

It goes on from [your first statement](@/docs/first-statement.md): the service runs, and you are in the
same directory.

## What you need

- **A library with ML-DSA-65** ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). For Python that is
  `cryptography` from version 47 on.
- **TLS with [ML-KEM](@/docs/glossary.md#ml-kem).** Python uses the OpenSSL of the system, and that has to be 3.5
  or later. [What to do with an older one](#older-openssl) is below.

```sh
python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
python3 -m venv python
python/bin/pip install --quiet 'cryptography>=47'
```

```text
OpenSSL <version>
```

## A statement

A statement is a COSE_Sign1 ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html)): an array of four with the
tag 18. The first part, the protected header, is a map:

| Label | What | Value |
|---|---|---|
| `1` | Algorithm | `-49`, which is ML-DSA-65 |
| `4` | `kid`, the name of the key | **The thumbprint of the key** ([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html)), 32 bytes. Nothing else is found |
| `15` | Claims | A map: `1` the issuer, `2` the subject, `6` the time in seconds since 1970 |
| `258` | How the payload was hashed | `-16`, which is SHA-256 |

The second part is an empty map, the third the SHA-256 of your file, the fourth the signature. The service
refuses most other labels, because they could hold content.

Three things go wrong most often:

- **The thumbprint** is the SHA-256 of the map `{1: 7, 3: -49, -1: public key}` in CBOR, with the raw 1952 bytes
  of the key. It is not that of the PEM file.
- **The signature** is over the array `["Signature1", protected header, empty bytes, payload]` in CBOR, and not
  over the file. The protected header stands there as the bytes that you send.
- **CBOR** has to be in its shortest form, and the labels in the order of the table.

## The program

Save this as `register.py`:

<!-- docs-test: file register.py -->
```python
"""Registers a file with a transparency service, and checks the receipt."""
import hashlib, ssl, sys, time, urllib.request
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

ML_DSA_65 = -49


def sha256(data):
    return hashlib.sha256(data).digest()


class Tag18(list):
    """An array with the tag of a COSE_Sign1."""


def cbor(value):
    """What a statement needs of CBOR (RFC 8949), in its shortest form."""
    def head(kind, n):
        for size, code in ((1, 24), (2, 25), (4, 26), (8, 27)):
            if n < 24:
                return bytes([kind << 5 | n])
            if n < 256**size:
                return bytes([kind << 5 | code]) + n.to_bytes(size, "big")
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    tag = b"\xd2" if isinstance(value, Tag18) else b""
    return tag + head(4, len(value)) + b"".join(map(cbor, value))


def read_cbor(data):
    """The value at the start of `data`, and the rest."""
    kind, n, data = data[0] >> 5, data[0] & 31, data[1:]
    if kind == 7 and n == 22:
        return None, data
    if n > 23:
        size = {24: 1, 25: 2, 26: 4, 27: 8}[n]
        n, data = int.from_bytes(data[:size], "big"), data[size:]
    if kind < 2:
        return (n if kind == 0 else -1 - n), data
    if kind < 4:
        if len(data) < n:
            raise ValueError("the CBOR ends too early")
        return (data[:n] if kind == 2 else data[:n].decode()), data[n:]
    if kind == 6 and n == 18:
        return read_cbor(data)
    if kind not in (4, 5):
        raise ValueError("CBOR that a receipt does not have")
    items = []
    for _ in range(n * (kind - 3)):
        item, data = read_cbor(data)
        items.append(item)
    return (items if kind == 4 else dict(zip(items[::2], items[1::2]))), data


def thumbprint(key):
    """The name of a public key, RFC 9679."""
    return sha256(cbor({1: 7, 3: ML_DSA_65, -1: key.public_bytes_raw()}))


def signed_bytes(protected, payload):
    return cbor(["Signature1", protected, b"", payload])


def make_statement(key, issuer, subject, content):
    claims = {1: issuer, 2: subject, 6: int(time.time())}
    protected = cbor({1: ML_DSA_65, 4: thumbprint(key.public_key()), 15: claims, 258: -16})
    payload = sha256(content)
    return cbor(Tag18([protected, {}, payload, key.sign(signed_bytes(protected, payload))]))


def root_of(entry, size, index, path):
    """The root of the tree that a proof leads to, RFC 9162 section 2.1.3.2."""
    if not 0 <= index < size:
        raise ValueError("the entry is not in the tree")
    node, last = sha256(b"\0" + entry), size - 1
    for other in path:
        if last == 0:
            raise ValueError("the path is too long")
        if index % 2 or index == last:
            node = sha256(b"\1" + other + node)
            while index % 2 == 0 and index:
                index, last = index // 2, last // 2
        else:
            node = sha256(b"\1" + node + other)
        index, last = index // 2, last // 2
    if last:
        raise ValueError("the path is too short")
    return node


def check_receipt(receipt, statement, service_key):
    """Returns the claims of the receipt. Raises if it is not good."""
    (protected, unprotected, payload, signature), rest = read_cbor(receipt)
    header, _ = read_cbor(protected)
    if rest or payload is not None or (header[1], header[395]) != (ML_DSA_65, 1):
        raise ValueError("another kind of receipt")
    if header[4] != thumbprint(service_key):
        raise ValueError("the receipt is under another key")
    (size, index, path), _ = read_cbor(unprotected[396][-1][0])
    root = root_of(sha256(statement), size, index, path)
    service_key.verify(signature, signed_bytes(protected, root))
    return header[15]


def main(url, ca, key, service_key, issuer, subject, path):
    key = load_pem_private_key(open(key, "rb").read(), None)
    service_key = load_pem_public_key(open(service_key, "rb").read())
    statement = make_statement(key, issuer, subject, open(path, "rb").read())
    request = urllib.request.Request(url + "/entries", statement, {"Content-Type": "application/cose"})
    try:
        with urllib.request.urlopen(request, context=ssl.create_default_context(cafile=ca), timeout=30) as answer:
            status, receipt = answer.status, answer.read()
    except urllib.error.HTTPError as error:
        problem, _ = read_cbor(error.read())
        sys.exit(f"refused: {error.code} {problem[-1]}: {problem[-2]}")
    if status != 201:
        sys.exit(f"no receipt yet: {status}, ask again at {answer.headers['Location']}")
    claims = check_receipt(receipt, statement, service_key)
    open(path + ".statement", "wb").write(statement)
    open(path + ".receipt", "wb").write(receipt)
    print(f"registered: {claims[2]} at {claims[1]}, entry {sha256(statement).hex()}")


main(*sys.argv[1:])
```

Run it:

```sh
echo "made by my program" > mine.txt
python/bin/python register.py https://localhost:8443 tls/ca.pem issuer.pem \
  log/receipt-public-key.pem https://issuer.example urn:example:mine:1 mine.txt
```

```text
registered: urn:example:mine:1 at https://localhost:8443, entry <entry>
```

**Check it with a program that is not yours.** If `scitt-client` agrees, the bytes are right:

```sh
scitt-client verify --statement mine.txt.statement --issuer-key issuer.pem.pub \
  --file mine.txt --receipt mine.txt.receipt \
  --service-key log/receipt-public-key.pem | jq .result
```

```text
"ok"
```

## What it leaves out

- **Try again.** After a lost answer, send the same bytes again: the service gives the same entry and a new
  receipt. So keep the statement before you send it. After 429 and 503 wait as `Retry-After` says.
- **202.** A service that [waits for witnesses](@/docs/witnesses.md#let-receipts-wait) answers without a receipt.
  Ask at `Location` until it is there.
- **Withdrawn keys.** [`verify --keys-statement`](@/docs/change-keys.md#what-users-of-the-service-do) knows them,
  and this program does not.
- **Other algorithms and trees.** It takes receipts of ML-DSA-65 only.

## With an older OpenSSL {#older-openssl}

Python on Ubuntu 24.04 has OpenSSL 3.0, and the connection ends with `handshake failure`. In this order:

1. **Let Python make the statement, and `scitt-client` send it.** It has its own TLS:
   [`scitt-client register`](@/docs/client.md#scitt-client-register) takes the file.
2. **Use a system with OpenSSL 3.5 or later,** such as Debian 13 or Ubuntu 26.04, also as a container.
3. **Ask the operator** for `--allow-classical-tls` with a [classical certificate](@/docs/tls.md#two-certificates).
   Whoever records the connection today can then read it when quantum computers can break it.

## If it is refused

The answer has a title and a reason. [Errors](@/docs/http-api.md#errors) lists all of them.

| Reason begins with | Look at |
|---|---|
| `key` | The `kid` is not the thumbprint of a key that the policy names for this issuer |
| `issuer` | The issuer has to be written exactly as in the policy |
| `signature` | The bytes that you signed: header as sent, empty bytes, then the digest |
| `encoding` | CBOR that is not in its shortest form, or something after the end |

## In another language

- The [specification](@/docs/spec.md) has each rule with its number: statements in section 3, receipts in section 5.
- [Test vectors](https://github.com/NormB/scitt-server/tree/main/docs/vectors) have statements, signed bytes,
  thumbprints and receipts, good and bad. Your program should give the same bytes, and refuse the bad ones.
- [HTTP interface](@/docs/http-api.md) has the addresses.
