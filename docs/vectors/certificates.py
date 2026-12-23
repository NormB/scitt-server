#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Writes certificates.json beside this file: certificates of issuers, and
statements that carry them (docs/spec.md, section 3.6).

OpenSSL 3.5 or later makes every key, certificate and signature, so nothing here
shares code with the Rust crates or with `webpki`. The output is the same on
every run: the keys come from public labels, the dates and serial numbers are
fixed, and ML-DSA (FIPS 204) and ECDSA sign without randomness. They are test
keys: never use them.

    OPENSSL_DIR=/opt/openssl-3.5 python3 -I docs/vectors/certificates.py

Needs Python 3.10 and no package.
"""

import base64
import hashlib
import json
import math
import os
import pathlib
import struct
import subprocess
import tempfile

HERE = pathlib.Path(__file__).parent
OPENSSL = os.path.join(os.environ["OPENSSL_DIR"], "bin", "openssl") if "OPENSSL_DIR" in os.environ else "openssl"

ISS = "https://issuer.example"
SUB = "urn:example:artifact:1"
# 23 December 2026, 04:26:40 UTC.
IAT = 1798000000
PREIMAGE = b"scitt-server test vector preimage\n"


def sha256(data):
    return hashlib.sha256(data).digest()


# --- CBOR and DER ----------------------------------------------------------------


def head(major, n):
    for info, size, code in ((None, 0, ""), (24, 1, ">B"), (25, 2, ">H"), (26, 4, ">I")):
        if info is None and n < 24:
            return bytes([major << 5 | n])
        if info is not None and n < 1 << (8 * size):
            return bytes([major << 5 | info]) + struct.pack(code, n)
    raise ValueError(n)


def enc(v):
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        return head(3, len(v.encode())) + v.encode()
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(map(enc, v))
    return head(5, len(v)) + b"".join(sorted(enc(k) + enc(x) for k, x in v.items()))


def der(tag, *parts):
    content = b"".join(parts)
    size = len(content)
    if size < 128:
        return bytes([tag, size]) + content
    size = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content


def integer(n):
    return der(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def pkcs8(names, content):
    algorithm = der(0x30, *(bytes.fromhex(name) for name in names))
    return der(0x30, integer(0), algorithm, der(4, content))


def rsa_key():
    """The RSA key of keys.json, whose primes follow from its two exponents."""
    keys = json.loads((HERE / "keys.json").read_text(encoding="utf-8"))
    key = keys["rsa_keys"][0]
    cose, d = bytes.fromhex(key["cose_key"]), int(key["private"], 16)
    # A map with 1: 3, -1: n of 256 bytes, -2: e.
    start = cose.index(bytes.fromhex("20590100")) + 4
    n, e = int.from_bytes(cose[start:start + 256], "big"), 65537
    odd, base = e * d - 1, 2
    while odd % 2 == 0:
        odd //= 2
    while True:
        x = pow(base, odd, n)
        while x not in (1, n - 1) and pow(x, 2, n) != 1:
            x = pow(x, 2, n)
        p = math.gcd(x - 1, n)
        if 1 < p < n:
            break
        base += 1
    p, q = max(p, n // p), min(p, n // p)
    numbers = [0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)]
    return pkcs8(["06092a864886f70d010101", "0500"], der(0x30, *map(integer, numbers)))


# --- keys and certificates --------------------------------------------------------

KINDS = {
    "ml-dsa-44": (-48, 0x11), "ml-dsa-65": (-49, 0x12), "ml-dsa-87": (-50, 0x13),
    "p256": (-7, "06082a8648ce3d030107"), "p384": (-35, "06052b81040022"),
    "ed25519": (-19, None), "rsa": (-37, None),
}


class Work:
    """A directory with the files that OpenSSL reads and writes."""

    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.keys, self.certificates, self.serial = {}, {}, 1
        # The key that each certificate is for.
        self.owners = {}

    def openssl(self, *args, data=None):
        run = subprocess.run([OPENSSL, *map(str, args)], input=data, capture_output=True, cwd=self.path, check=False)
        if run.returncode:
            raise SystemExit(f"openssl {args}: {run.stderr.decode()}")
        return run.stdout

    def key(self, name, kind):
        """The file of a key that comes from the label `name`."""
        if name in self.keys:
            assert self.keys[name] == kind
            return f"{name}.key"
        self.keys[name] = kind
        label = f"scitt-server test vector: certificate {name}".encode()
        seed = hashlib.sha384(label).digest() if kind == "p384" else sha256(label)
        if kind == "rsa":
            content = rsa_key()
        elif kind == "ed25519":
            content = pkcs8(["06032b6570"], der(4, seed))
        elif kind in ("p256", "p384"):
            content = pkcs8(["06072a8648ce3d0201", KINDS[kind][1]], der(0x30, integer(1), der(4, seed)))
        else:
            content = pkcs8([f"06096086480165030403{KINDS[kind][1]:02x}"], der(0x80, seed))
        (self.path / f"{name}.key").write_bytes(content)
        self.openssl("pkey", "-inform", "DER", "-in", f"{name}.key", "-pubout", "-out", f"{name}.pub")
        return f"{name}.key"

    def certificate(self, name, issuer=None, *, kind="ml-dsa-65", key=None, subject=None, ca=False, pathlen=None,
                    basic=None, usage=None, purposes=None, names=f"URI:{ISS}", more=(), first="20260101000000Z",
                    last="20280101000000Z", digest=None):
        """Certificate `name`, signed with the key of the certificate `issuer`."""
        key = self.key(key or name, kind)
        signer = issuer or key[:-4]
        if basic is None:
            basic = "critical,CA:TRUE" + (f",pathlen:{pathlen}" if pathlen is not None else "") if ca else "critical,CA:FALSE"
        if usage is None:
            usage = "critical,keyCertSign,cRLSign" if ca else "critical,digitalSignature"
        if purposes is None:
            purposes = "" if ca else "codeSigning"
        lines = [
            ("basicConstraints", basic), ("keyUsage", usage), ("extendedKeyUsage", purposes),
            ("subjectAltName", "" if ca else names), ("subjectKeyIdentifier", "hash"),
            ("authorityKeyIdentifier", "keyid"), *more,
        ]
        text = "".join(f"{label}={value}\n" for label, value in lines if value)
        (self.path / "extensions").write_text(text, encoding="ascii")
        subject = subject or f"/CN=Test vector {name}"
        signing = self.keys[self.owners[issuer] if issuer else signer]
        args = ["x509", "-new", "-subj", subject, "-set_serial", self.serial, "-not_before", first, "-not_after", last]
        args += ["-extfile", "extensions", "-outform", "DER", "-out", f"{name}.der"]
        if issuer:
            args += ["-force_pubkey", f"{key[:-4]}.pub", "-CA", f"{issuer}.der", "-CAkey", f"{self.owners[issuer]}.key"]
        else:
            args += ["-signkey", key]
        if signing.startswith("ml-dsa"):
            args += ["-sigopt", "deterministic:1"]
        elif signing in ("p256", "p384"):
            args += ["-sigopt", "nonce-type:1", f"-{digest or ('sha256' if signing == 'p256' else 'sha384')}"]
        elif signing == "rsa":
            args += [f"-{digest or 'sha256'}"]
        self.openssl(*args)
        self.serial += 1
        self.owners[name] = key[:-4]
        self.certificates[name] = (self.path / f"{name}.der").read_bytes()

    def thumbprint(self, name):
        """The COSE key thumbprint (RFC 9679) of a key for ML-DSA."""
        content = (self.path / f"{name}.pub").read_text(encoding="ascii").split("-----")[2]
        public = base64.b64decode(content)[22:]
        return sha256(enc({1: 7, 3: KINDS[self.keys[name]][0], -1: public}))

    def sign(self, name, message):
        """A signature with the key `name`, as COSE has it."""
        kind = self.keys[name]
        (self.path / "message").write_bytes(message)
        args = ["pkeyutl", "-sign", "-inkey", f"{name}.key", "-rawin", "-in", "message"]
        if kind.startswith("ml-dsa"):
            args += ["-pkeyopt", "deterministic:1"]
        elif kind in ("p256", "p384"):
            args += ["-digest", "sha256" if kind == "p256" else "sha384", "-pkeyopt", "nonce-type:1"]
        signature = self.openssl(*args)
        if kind not in ("p256", "p384"):
            return signature
        size, out, at = 32 if kind == "p256" else 48, b"", signature.index(b"\x02")
        for _ in range(2):
            length = signature[at + 1]
            number = int.from_bytes(signature[at + 2:at + 2 + length], "big")
            out, at = out + number.to_bytes(size, "big"), at + 2 + length
        return out


def make(work):
    c = work.certificate
    # Three certificates, one below the other, and what else is good.
    c("root", ca=True, first="20250101000000Z", last="20350101000000Z")
    c("issuing", "root", ca=True, pathlen=0)
    c("leaf", "issuing", last="20270101000000Z")
    c("leaf-of-root", "root", last="20270101000000Z")
    c("root-87", kind="ml-dsa-87", ca=True)
    c("leaf-87", "root-87", kind="ml-dsa-87")
    c("root-renewed", ca=True, subject="/CN=Test vector root", last="20350101000000Z")
    c("leaf-plain", "root", usage="", purposes="")
    c("leaf-non-repudiation", "root", usage="critical,nonRepudiation")
    c("leaf-vendor", "root", purposes="1.3.6.1.4.1.311.10.3.13")
    c("leaf-two-purposes", "root", purposes="serverAuth,codeSigning")
    c("leaf-two-names", "root", names=f"DNS:issuer.example,URI:https://other.example,URI:{ISS}")
    c("root-dns-only", ca=True, more=[("nameConstraints", "critical,permitted;DNS:issuer.example")])
    c("leaf-dns-only", "root-dns-only")

    # Dates
    c("issuing-old", "root", ca=True, last="20260601000000Z")
    c("leaf-of-issuing-old", "issuing-old")
    c("root-old", ca=True, last="20260601000000Z")
    c("leaf-of-root-old", "root-old")

    # Names
    c("leaf-other-name", "root", names="URI:https://other.example")
    c("leaf-longer-name", "root", names=f"URI:{ISS}/")
    c("leaf-common-name", "root", names="", subject="/CN=" + ISS.replace("/", "\\/"))
    c("leaf-dns-name", "root", names="DNS:issuer.example")

    # Who may issue
    c("issuing-no-ca", "root", basic="critical,CA:FALSE", usage="critical,keyCertSign", names="", purposes="")
    c("leaf-of-no-ca", "issuing-no-ca")
    c("issuing-no-basic", "root", basic="", usage="critical,keyCertSign", names="", purposes="")
    c("leaf-of-no-basic", "issuing-no-basic")
    c("issuing-no-sign", "root", ca=True, usage="critical,digitalSignature,cRLSign")
    c("leaf-of-no-sign", "issuing-no-sign")
    c("leaf-ca", "root", basic="critical,CA:TRUE", usage="critical,digitalSignature,keyCertSign")
    c("issuing-below", "issuing", ca=True)
    c("leaf-of-below", "issuing-below")
    c("root-short", ca=True, pathlen=0)
    c("issuing-of-short", "root-short", ca=True)
    c("leaf-of-short", "issuing-of-short")
    c("leaf-of-root-short", "root-short")
    above = "root"
    for depth in range(1, 9):
        c(f"deep-{depth}", above, ca=True)
        above = f"deep-{depth}"
    for depth in (6, 7, 8):
        c(f"leaf-of-deep-{depth}", f"deep-{depth}")

    # Use of the key
    c("leaf-agreement", "root", usage="critical,cRLSign")
    c("leaf-server", "root", purposes="serverAuth")
    c("leaf-any-purpose", "root", purposes="anyExtendedKeyUsage")
    c("issuing-mail", "root", ca=True, purposes="emailProtection")
    c("leaf-of-mail", "issuing-mail")

    # Extensions
    unknown = [("1.2.3.4", "critical,DER:0500")]
    c("leaf-critical", "root", more=unknown)
    c("issuing-critical", "root", ca=True, more=unknown)
    c("leaf-of-critical", "issuing-critical")
    c("leaf-not-critical", "root", more=[("1.2.3.4", "DER:0500")])
    c("root-uri-only", ca=True, more=[("nameConstraints", "critical,permitted;URI:issuer.example")])
    c("leaf-uri-only", "root-uri-only")

    # Others
    c("other-root", ca=True)
    c("other-leaf", "other-root")
    c("root-44", kind="ml-dsa-44", ca=True)
    c("issuing-44", "root", kind="ml-dsa-44", ca=True)
    c("leaf-of-44", "issuing-44")

    # Classical
    c("root-p256", kind="p256", ca=True)
    c("leaf-p256", "root-p256", kind="p256")
    c("leaf-65-of-p256", "root-p256")
    c("root-p384", kind="p384", ca=True)
    c("leaf-p256-of-p384", "root-p384", kind="p256")
    c("leaf-p384", "root-p384", kind="p384")
    c("leaf-p256-of-root", "root", kind="p256")
    c("root-ed25519", kind="ed25519", ca=True)
    c("leaf-ed25519", "root-ed25519", kind="ed25519")
    c("root-rsa", kind="rsa", key="rsa", ca=True)
    for digest in ("sha256", "sha384", "sha512", "sha1"):
        c(f"leaf-of-rsa-{digest}", "root-rsa", kind="p256", digest=digest)
    c("leaf-p256-sha512", "root-p256", kind="p256", digest="sha512")

    # For tests of the service, which has the clock of the machine.
    long = {"first": "20200101000000Z", "last": "20990101000000Z"}
    c("root-long", ca=True, **long)
    c("leaf-long", "root-long", **long)
    c("leaf-past", "root-long", first="20200101000000Z", last="20210101000000Z")
    c("root-p256-long", kind="p256", ca=True, **long)
    c("leaf-p256-long", "root-p256-long", kind="p256", **long)

    # Name constraints that are evaluated, and those that are not
    dns = [("nameConstraints", "critical,permitted;DNS:issuer.example")]
    c("issuing-dns-only", "root", ca=True, more=dns)
    c("leaf-of-dns-only", "issuing-dns-only")
    c("leaf-other-dns", "root-dns-only", names=f"DNS:other.example,URI:{ISS}")
    c("root-no-uri", ca=True, more=[("nameConstraints", "critical,excluded;URI:other.example")])
    c("leaf-no-uri", "root-no-uri")
    c("root-directory", ca=True, more=[
        ("nameConstraints", "critical,permitted;dirName:directory\n[directory]\nCN=Test vector leaf-directory")])
    c("leaf-directory", "root-directory")

    # The trusted certificate
    c("root-old-renewed", key="root-old", ca=True, subject="/CN=Test vector root-old")
    c("root-mail", ca=True, purposes="emailProtection")
    c("leaf-of-root-mail", "root-mail")
    c("root-new", ca=True, first="20270601000000Z")
    c("leaf-of-root-new", "root-new")

    # Classical ones above, and ML-DSA below
    c("issuing-p256", "root", kind="p256", ca=True)
    c("leaf-of-issuing-p256", "issuing-p256")
    c("leaf-p256-of-issuing-p256", "issuing-p256", kind="p256")
    c("issuing-of-p256", "root-p256", ca=True)
    c("leaf-of-issuing-of-p256", "issuing-of-p256")

    for name, of in (("leaf-changed", "leaf-of-root"), ("leaf-changed-name", "leaf-other-name"),
                     ("leaf-changed-of-old", "leaf-of-root-old"), ("leaf-changed-usage", "leaf-agreement")):
        changed = bytearray(work.certificates[of])
        changed[-1] ^= 1
        work.certificates[name], work.owners[name] = bytes(changed), of


def cases(work):
    out = []

    def case(name, error, note, chain, roots=("root",), *, time=IAT, signer=None, header=None, unprotected=None, **rules):
        certificates = [work.certificates[c] for c in chain]
        signer = signer or work.owners[chain[0]]
        alg = KINDS[work.keys[signer]][0]
        protected = {1: alg, 15: {1: ISS, 2: SUB, 6: IAT}, 258: -16}
        protected[33] = certificates[0] if len(certificates) == 1 else certificates
        protected.update(header or {})
        protected = enc({k: v for k, v in protected.items() if v is not None})
        payload = sha256(PREIMAGE)
        signature = work.sign(signer, enc(["Signature1", protected, b"", payload]))
        parts = enc(protected) + enc(unprotected or {}) + enc(payload) + enc(signature)
        text = (b"\xd2\x84" + parts).hex()
        # Each certificate is there once, in `certificates`.
        for c in dict.fromkeys(chain):
            text = text.replace(work.certificates[c].hex(), f"<{c}>")
        out.append({
            "name": name, "error": error, "note": note, "roots": list(roots), "time": time,
            "allow_classical": rules.get("classical", False), "issuer_in_certificate": rules.get("named", True),
            "purposes": rules.get("purposes"), "post_quantum": rules.get("post_quantum", True), "statement": text,
        })

    old = {"classical": True, "post_quantum": False}
    # Good ones
    case("one", None, "the certificate of the issuer, issued by the root", ["leaf-of-root"])
    case("two", None, "an issuing certificate between them", ["leaf", "issuing"])
    case("root-included", None, "the root comes with them", ["leaf", "issuing", "root"])
    case("issuing-trusted", None, "the policy names the issuing certificate", ["leaf"], ["issuing"])
    case("issuing-trusted-included", None, "it comes with the statement", ["leaf", "issuing"], ["issuing"])
    case("both-trusted", None, "the path uses each certificate, though a shorter one is trusted", ["leaf", "issuing"],
         ["issuing", "root"])
    case("both-trusted-root-included", None, "the longest path", ["leaf", "issuing", "root"], ["issuing", "root"])
    case("ml-dsa-87", None, "ML-DSA-87", ["leaf-87"], ["root-87"])
    case("renewed-root", None, "two roots of one name with different keys", ["leaf-of-root"], ["root-renewed", "root"])
    case("no-usage", None, "no key usage and no extended key usage", ["leaf-plain"])
    case("non-repudiation", None, "key usage nonRepudiation alone", ["leaf-non-repudiation"])
    case("two-purposes", None, "code signing is one of two purposes", ["leaf-two-purposes"])
    case("named-purpose", None, "a purpose that the policy names", ["leaf-vendor"],
         purposes=["1.3.6.1.5.5.7.3.36", "1.3.6.1.4.1.311.10.3.13"])
    case("two-names", None, "the issuer is the last of three names", ["leaf-two-names"])
    case("name-not-asked", None, "another name, and the rule is off", ["leaf-other-name"], named=False)
    case("not-critical", None, "an unknown extension that is not critical", ["leaf-not-critical"])
    case("dns-constraint-kept", None, "a constraint on DNS names, and the rule about the name is off", ["leaf-dns-only"],
         ["root-dns-only"], named=False)
    case("renewed-same-key", None, "a root that expired, and the same renewed with its key", ["leaf-of-root-old"],
         ["root-old", "root-old-renewed"])
    case("path-length-0", None, "a root with path length 0", ["leaf-of-root-short"], ["root-short"])
    case("first-second", None, "the first second of the issuer's certificate", ["leaf-of-root"], time=1767225600)
    case("last-second", None, "the last second", ["leaf-of-root"], time=1798761600)
    case("kid-ignored", None, "a kid that names no key", ["leaf-of-root"], header={4: b"no key"})
    case("kid-named", None, "a kid that is the thumbprint of the root's key", ["leaf-of-root"],
         header={4: work.thumbprint("root")})
    case("with-hash", None, "x5t beside x5chain", ["leaf-of-root"],
         header={34: [-16, sha256(work.certificates["leaf-of-root"])]})
    case("hash-binds-unprotected", None, "x5t signed, x5chain not", ["leaf-of-root"],
         header={33: None, 34: [-16, sha256(work.certificates["leaf-of-root"])]},
         unprotected={33: work.certificates["leaf-of-root"]})
    case("eight", None, "eight certificates with the root", ["leaf-of-deep-6", *(f"deep-{d}" for d in range(6, 0, -1)), "root"])
    case("es256", None, "ECDSA with P-256", ["leaf-p256"], ["root-p256"], **old)
    case("es256-of-p384", None, "P-256 below P-384", ["leaf-p256-of-p384"], ["root-p384"], **old)
    case("es384", None, "ECDSA with P-384", ["leaf-p384"], ["root-p384"], **old)
    case("ed25519", None, "Ed25519", ["leaf-ed25519"], ["root-ed25519"], **old)
    for digest in ("sha256", "sha384", "sha512"):
        case(f"rsa-{digest}", None, "RSA with PKCS #1 v1.5", [f"leaf-of-rsa-{digest}"], ["root-rsa"], **old)
    case("long", None, "dates from 2020 to 2099", ["leaf-long"], ["root-long"])
    case("past", None, "a certificate of the year 2020, in that year", ["leaf-past"], ["root-long"], time=1600000000)
    case("es256-long", None, "the same with ECDSA", ["leaf-p256-long"], ["root-p256-long"], **old)
    case("classical-root", None, "ML-DSA-65 below P-256", ["leaf-65-of-p256"], ["root-p256"], **old)
    case("classical-leaf", None, "P-256 below ML-DSA-65: the path is post-quantum, the statement is not",
         ["leaf-p256-of-root"], classical=True)

    case("classical-issuing", None, "P-256 between two of ML-DSA-65", ["leaf-of-issuing-p256", "issuing-p256"], **old)
    case("classical-issuing-and-leaf", None, "P-256 below ML-DSA-65, twice", ["leaf-p256-of-issuing-p256", "issuing-p256"],
         **old)
    case("classical-above-trusted", None, "the trusted certificate has a classical signature, on which nothing rests",
         ["leaf-of-issuing-of-p256"], ["issuing-of-p256"])
    case("classical-above-trusted-included", None, "it comes with the statement",
         ["leaf-of-issuing-of-p256", "issuing-of-p256"], ["issuing-of-p256"])

    # Dates
    when = "certificate-time"
    case("expired", when, "one second after the issuer's certificate", ["leaf-of-root"], time=1798761601)
    case("not-yet-valid", when, "one second before it", ["leaf-of-root"], time=1767225599)
    case("issuing-expired", when, "the issuing certificate has expired", ["leaf-of-issuing-old", "issuing-old"])
    case("root-expired", when, "the root has expired", ["leaf-of-root-old"], ["root-old"])

    case("root-not-yet-valid", when, "the root begins later", ["leaf-of-root-new"], ["root-new"])
    case("root-expired-same-key", when, "the root that expired comes with the statement, though it was renewed",
         ["leaf-of-root-old", "root-old"], ["root-old", "root-old-renewed"])

    # Name constraints
    held = "name constraints, which are not evaluated for a URI"
    case("dns-constraint", "chain", held, ["leaf-dns-only"], ["root-dns-only"])
    case("dns-constraint-below", "chain", "the same in an issuing certificate", ["leaf-of-dns-only", "issuing-dns-only"])
    case("uri-excluded", "chain", "another URI excluded", ["leaf-no-uri"], ["root-no-uri"])
    case("directory-constraint", "chain", "a constraint on directory names", ["leaf-directory"], ["root-directory"])
    case("uri-excluded-name-off", "chain", "the same without the rule about the name", ["leaf-no-uri"], ["root-no-uri"],
         named=False)
    case("directory-constraint-name-off", "chain", "the same", ["leaf-directory"], ["root-directory"], named=False)
    case("dns-constraint-broken", "chain", "a DNS name that is not permitted", ["leaf-other-dns"], ["root-dns-only"],
         named=False)

    # Two faults: what costs little is looked at before a signature
    case("name-before-signature", "certificate-name", "another name, and a signature that is changed", ["leaf-changed-name"])
    case("dates-before-signature", when, "the root has expired, and a signature that is changed", ["leaf-changed-of-old"],
         ["root-old"])
    case("usage-before-signature", "chain", "key usage cRLSign alone, and a signature that is changed",
         ["leaf-changed-usage"])

    # Roots
    case("other-root", "chain", "a root of another name", ["leaf-of-root"], ["other-root"])
    case("root-of-same-name", "chain", "a root with the same name and another key", ["leaf-of-root"], ["root-renewed"])
    case("no-root", "chain", "no root at all", ["leaf-of-root"], [])
    case("own-root", "chain", "the statement brings a root that nobody trusts", ["other-leaf", "other-root"])

    # Names
    for name, chain in (("wrong-name", "leaf-other-name"), ("name-with-slash", "leaf-longer-name"),
                        ("common-name", "leaf-common-name"), ("dns-name", "leaf-dns-name")):
        case(name, "certificate-name", "the issuer is not among the URI names", [chain])

    # Who may issue
    case("no-ca-flag", "chain", "an issuing certificate with cA false", ["leaf-of-no-ca", "issuing-no-ca"])
    case("no-basic-constraints", "chain", "one without basic constraints", ["leaf-of-no-basic", "issuing-no-basic"])
    case("no-cert-sign", "chain", "one whose key usage has no keyCertSign", ["leaf-of-no-sign", "issuing-no-sign"])
    case("leaf-is-ca", "chain", "the first certificate may issue others", ["leaf-ca"])
    case("path-length", "chain", "path length 0 with one more below", ["leaf-of-below", "issuing-below", "issuing"])
    case("root-path-length", "chain", "the same at the root", ["leaf-of-short", "issuing-of-short"], ["root-short"])

    # Use of the key
    case("root-purpose", "chain", "a root for mail only", ["leaf-of-root-mail"], ["root-mail"])
    case("key-usage", "chain", "key usage cRLSign alone", ["leaf-agreement"])
    case("server-purpose", "chain", "a certificate for TLS servers", ["leaf-server"])
    case("any-purpose", "chain", "anyExtendedKeyUsage", ["leaf-any-purpose"])
    case("issuing-purpose", "chain", "an issuing certificate for mail only", ["leaf-of-mail", "issuing-mail"])
    case("vendor-purpose", "chain", "a purpose that the policy does not name", ["leaf-vendor"])
    case("other-purpose", "chain", "code signing, and the policy names another", ["leaf-of-root"], purposes=["1.3.6.1.5.5.7.3.36"])
    case("purpose-missing", "chain", "no purpose, and the policy names one", ["leaf-plain"], purposes=["1.3.6.1.5.5.7.3.3"])

    # Extensions
    case("critical", "chain", "an unknown critical extension", ["leaf-critical"])
    case("issuing-critical", "chain", "the same in an issuing certificate", ["leaf-of-critical", "issuing-critical"])
    case("uri-constraint", "chain", "a constraint on URI names, which is not supported", ["leaf-uri-only"], ["root-uri-only"])

    # The chain as a whole
    case("wrong-order", "chain", "the root before the issuing certificate", ["leaf", "root", "issuing"])
    case("wrong-order-3", "chain", "two issuing certificates in the wrong order",
         ["leaf-of-below", "issuing", "issuing-below"])
    case("issuing-first", "chain", "the issuing certificate first", ["issuing", "leaf"], signer="leaf")
    case("missing-link", "chain", "the issuing certificate is missing", ["leaf"])
    case("foreign", "chain", "a certificate that is no part of the path", ["leaf-of-root", "other-root"])
    case("twice", "chain", "the issuing certificate twice", ["leaf", "issuing", "issuing"])
    case("above-the-trusted", "chain", "the root above the trusted one", ["leaf", "issuing", "root"], ["issuing"])
    case("too-many", "chain", "nine certificates", ["leaf-of-deep-8", *(f"deep-{d}" for d in range(8, 0, -1))])
    case("too-deep", "chain", "seven issuing certificates", ["leaf-of-deep-7", *(f"deep-{d}" for d in range(7, 0, -1))])
    case("changed", "chain", "the signature of a certificate is changed", ["leaf-changed"])

    # Algorithms
    case("classical", "chain", "ECDSA without the choice for it", ["leaf-p256"], ["root-p256"])
    case("classical-root-alone", "chain", "ML-DSA-65 below P-256, the same", ["leaf-65-of-p256"], ["root-p256"])
    case("ml-dsa-44", "chain", "an issuing certificate with ML-DSA-44", ["leaf-of-44", "issuing-44"])
    case("rsa-sha1", "chain", "RSA with SHA-1", ["leaf-of-rsa-sha1"], ["root-rsa"], **old)
    case("p256-sha512", "chain", "P-256 with SHA-512", ["leaf-p256-sha512"], ["root-p256"], **old)

    # The statement
    case("other-key", "signature", "signed with another key than that of the certificate", ["leaf-of-root"], signer="leaf")
    case("other-key-type", "key", "the algorithm is not one for that key", ["leaf-of-root"], signer="leaf-87")
    case("unbound", "chain", "nobody signed that the certificate belongs to it", ["leaf-of-root"],
         header={33: None, 4: b"kid"}, unprotected={33: work.certificates["leaf-of-root"]})
    return out


def main():
    with tempfile.TemporaryDirectory() as path:
        work = Work(path)
        make(work)
        listed = cases(work)
        no_roots = [
            ("leaf-of-root", "chain", "it may not issue others"),
            ("issuing-no-basic", "chain", "no basic constraints"),
            ("issuing-no-sign", "chain", "no keyCertSign"),
            ("issuing-critical", "chain", "an unknown critical extension"),
            ("root-44", "chain", "ML-DSA-44"),
        ]
        value = {
            "warning": "Test keys. Derived from public labels: never use them.",
            "certificates": {name: found.hex() for name, found in work.certificates.items()},
            "not_roots": [{"name": n, "error": e, "note": note} for n, e, note in no_roots],
            "cases": listed,
        }
    (HERE / "certificates.json").write_text(json.dumps(value, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
