#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Writes the test vectors beside this file, from docs/spec.md alone.

It shares no code with the Rust crates, so the two check each other. Every
output is the same on every run: signatures are Ed25519 (RFC 8032), ECDSA
with the nonce of RFC 6979, and ML-DSA (FIPS 204) without randomness. The keys are test keys, derived from
public labels: never use them.

Needs Python 3.10 and the `cryptography` package.
"""

import base64
import datetime
import email.utils
import hashlib
import hmac
import json
import pathlib
import struct
import urllib.parse

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

HERE = pathlib.Path(__file__).parent
RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sha256(data):
    return hashlib.sha256(data).digest()


# --- CBOR, deterministic (RFC 8949 section 4.2.1) ---------------------------


class Raw(bytes):
    """Bytes already encoded, written as they are."""


def head(major, n):
    major <<= 5
    if n < 24:
        return bytes([major | n])
    for info, size, code in ((24, 1, ">B"), (25, 2, ">H"), (26, 4, ">I"), (27, 8, ">Q")):
        if n < 1 << (8 * size):
            return bytes([major | info]) + struct.pack(code, n)
    raise ValueError(n)


def enc(v, sort=True):
    if isinstance(v, Raw):
        return bytes(v)
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes):
        return head(2, len(v)) + v
    if isinstance(v, str):
        return head(3, len(v.encode())) + v.encode()
    if isinstance(v, (list, tuple)):
        return head(4, len(v)) + b"".join(enc(x, sort) for x in v)
    if isinstance(v, dict):
        pairs = [(enc(k, sort), enc(x, sort)) for k, x in v.items()]
        if sort:
            pairs.sort()
        return head(5, len(pairs)) + b"".join(k + x for k, x in pairs)
    raise TypeError(type(v))


# --- ECDSA with RFC 6979 nonces ----------------------------------------------


class Curve:
    """A curve y^2 = x^3 - 3x + b over the integers modulo p."""

    def __init__(self, p, n, g, digest, size, number):
        self.p, self.n, self.g = p, n, g
        self.digest, self.size, self.number = digest, size, number

    def add(self, a, b):
        p = self.p
        if a is None:
            return b
        if b is None:
            return a
        if a[0] == b[0]:
            if (a[1] + b[1]) % p == 0:
                return None
            s = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, p) % p
        else:
            s = (b[1] - a[1]) * pow(b[0] - a[0], -1, p) % p
        x = (s * s - a[0] - b[0]) % p
        return x, (s * (a[0] - x) - a[1]) % p

    def mul(self, k, point=None):
        point, out = point or self.g, None
        while k:
            if k & 1:
                out = self.add(out, point)
            point = self.add(point, point)
            k >>= 1
        return out

    def sign(self, d, message):
        n, size, name = self.n, self.size, self.digest
        z = int.from_bytes(hashlib.new(name, message).digest(), "big")
        seed = d.to_bytes(size, "big") + (z % n).to_bytes(size, "big")
        v, k = b"\x01" * size, b"\x00" * size
        for tag in (b"\x00", b"\x01"):
            k = hmac.digest(k, v + tag + seed, name)
            v = hmac.digest(k, v, name)
        while True:
            v = hmac.digest(k, v, name)
            nonce = int.from_bytes(v, "big")
            if 0 < nonce < n:
                r = self.mul(nonce)[0] % n
                s = pow(nonce, -1, n) * (z + r * d) % n
                if r and s:
                    return r.to_bytes(size, "big") + s.to_bytes(size, "big")
            k = hmac.digest(k, v + b"\x00", name)
            v = hmac.digest(k, v, name)


P_256 = Curve(
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    (
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    "sha256", 32, 1,
)
P_384 = Curve(
    2**384 - 2**128 - 2**96 + 2**32 - 1,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    (
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    ),
    "sha384", 48, 2,
)

# RFC 6979 appendices A.2.5 and A.2.6, message "sample".
assert P_256.sign(
    0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721, b"sample"
).hex() == (
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
)
assert P_384.sign(
    0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5,
    b"sample",
).hex() == (
    "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46"
    "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"
)

# --- ML-DSA (FIPS 204), deterministic, for test vectors only -------------------

Q = 8380417
ZETAS = [pow(1753, int("{:08b}".format(i)[::-1], 2), Q) for i in range(256)]


def ntt(w):
    w, k, size = list(w), 0, 128
    while size:
        for start in range(0, 256, 2 * size):
            k += 1
            for j in range(start, start + size):
                t = ZETAS[k] * w[j + size] % Q
                w[j + size], w[j] = (w[j] - t) % Q, (w[j] + t) % Q
        size //= 2
    return w


def inverse_ntt(w):
    w, k, size = list(w), 256, 1
    while size < 256:
        for start in range(0, 256, 2 * size):
            k -= 1
            for j in range(start, start + size):
                t = w[j]
                w[j], w[j + size] = (t + w[j + size]) % Q, -ZETAS[k] * (t - w[j + size]) % Q
        size *= 2
    return [x * 8347681 % Q for x in w]


def pack(values, bits):
    n = 0
    for i, v in enumerate(values):
        n |= v << (bits * i)
    return n.to_bytes(len(values) * bits // 8, "little")


def shake(bits, data, size):
    return (hashlib.shake_128 if bits == 128 else hashlib.shake_256)(data).digest(size)


def signed(x):
    return x - Q if x > Q // 2 else x


class MlDsa:
    """One private key. `sign` is ML-DSA.Sign of FIPS 204 with rnd = 0."""

    # number: k, l, eta, tau, gamma1, gamma2, omega, length of c
    SETS = {
        -48: (4, 4, 2, 39, 1 << 17, (Q - 1) // 88, 80, 32),
        -49: (6, 5, 4, 49, 1 << 19, (Q - 1) // 32, 55, 48),
        -50: (8, 7, 2, 60, 1 << 19, (Q - 1) // 32, 75, 64),
    }

    def __init__(self, number, seed):
        self.alg, self.seed = number, seed
        k, l, eta = self.SETS[number][:3]
        h = shake(256, seed + bytes([k, l]), 128)
        rho, rho2, self.big_k = h[:32], h[32:96], h[96:]
        self.a = [[self.uniform(rho + bytes([s, r])) for s in range(l)] for r in range(k)]
        small = [self.bounded(rho2 + struct.pack("<H", r), eta) for r in range(k + l)]
        self.s1, self.s2 = [ntt(p) for p in small[:l]], [ntt(p) for p in small[l:]]
        t = [
            [(x + y) % Q for x, y in zip(inverse_ntt(self.dot(row, self.s1)), s)]
            for row, s in zip(self.a, small[l:])
        ]
        low = [[((x + 4095) & 8191) - 4095 for x in p] for p in t]
        t1 = [[(x - y) >> 13 for x, y in zip(p, q)] for p, q in zip(t, low)]
        self.t0 = [ntt(p) for p in low]
        self.public = rho + b"".join(pack(p, 10) for p in t1)
        self.tr = shake(256, self.public, 64)
        self.cose = {1: 7, 3: number, -1: self.public}

    @staticmethod
    def dot(row, vector):
        return [sum(row[i][j] * p[j] for i, p in enumerate(vector)) % Q for j in range(256)]

    @staticmethod
    def uniform(seed):
        stream, out, at = shake(128, seed, 1344), [], 0
        while len(out) < 256:
            z = stream[at] | stream[at + 1] << 8 | (stream[at + 2] & 127) << 16
            at += 3
            if z < Q:
                out.append(z)
        return out

    @staticmethod
    def bounded(seed, eta):
        out = []
        for byte in shake(256, seed, 1088):
            for z in (byte & 15, byte >> 4):
                if eta == 2 and z < 15:
                    out.append((2 - z % 5) % Q)
                elif eta == 4 and z < 9:
                    out.append((4 - z) % Q)
        return out[:256]

    def challenge(self, seed):
        tau, stream = self.SETS[self.alg][3], shake(256, seed, 1088)
        signs, at, c = int.from_bytes(stream[:8], "little"), 8, [0] * 256
        for i in range(256 - tau, 256):
            while stream[at] > i:
                at += 1
            j = stream[at]
            at += 1
            c[i], c[j] = c[j], (Q - 1 if signs & 1 else 1)
            signs >>= 1
        return c

    def high_low(self, r):
        gamma2 = self.SETS[self.alg][5]
        low = r % (2 * gamma2)
        if low > gamma2:
            low -= 2 * gamma2
        if r - low == Q - 1:
            return 0, low - 1
        return (r - low) // (2 * gamma2), low

    def sign(self, message):
        k, l, eta, tau, gamma1, gamma2, omega, length = self.SETS[self.alg]
        beta, bits = tau * eta, 18 if gamma1 == 1 << 17 else 20
        mu = shake(256, self.tr + b"\x00\x00" + message, 64)
        rho = shake(256, self.big_k + bytes(32) + mu, 64)
        kappa = 0
        while True:
            y = []
            for r in range(l):
                data = int.from_bytes(shake(256, rho + struct.pack("<H", kappa + r), 32 * bits), "little")
                y.append([(gamma1 - (data >> (bits * i) & ((1 << bits) - 1))) % Q for i in range(256)])
            kappa += l
            hat = [ntt(p) for p in y]
            w = [inverse_ntt(self.dot(row, hat)) for row in self.a]
            high = [[self.high_low(x)[0] for x in p] for p in w]
            c_seed = shake(256, mu + b"".join(pack(p, 6 if self.alg == -48 else 4) for p in high), length)
            c = ntt(self.challenge(c_seed))

            def times(vector):
                return [inverse_ntt([x * v % Q for x, v in zip(c, p)]) for p in vector]

            z = [[(a + b) % Q for a, b in zip(p, q)] for p, q in zip(y, times(self.s1))]
            rest = [[(a - b) % Q for a, b in zip(p, q)] for p, q in zip(w, times(self.s2))]
            if max(abs(signed(x)) for p in z for x in p) >= gamma1 - beta:
                continue
            if max(abs(self.high_low(x)[1]) for p in rest for x in p) >= gamma2 - beta:
                continue
            ct0 = times(self.t0)
            if max(abs(signed(x)) for p in ct0 for x in p) >= gamma2:
                continue
            hints = [
                [i for i in range(256) if self.high_low(p[i])[0] != self.high_low((p[i] + q[i]) % Q)[0]]
                for p, q in zip(rest, ct0)
            ]
            if sum(map(len, hints)) > omega:
                continue
            places, ends = [], []
            for row in hints:
                places += row
                ends.append(len(places))
            packed = b"".join(pack([(gamma1 - signed(x)) for x in p], bits) for p in z)
            return c_seed + packed + bytes(places + [0] * (omega - len(places)) + ends)


# --- keys --------------------------------------------------------------------


class Ed25519:
    alg = -19

    def __init__(self, label):
        self.seed = sha256(label.encode())
        self.key = ed25519.Ed25519PrivateKey.from_private_bytes(self.seed)
        self.public = self.key.public_key().public_bytes(*RAW)
        self.cose = {1: 1, -1: 6, -2: self.public}

    def sign(self, message):
        return self.key.sign(message)


class Ecdsa:
    def __init__(self, label, curve=P_256):
        self.curve, self.alg = curve, -7 if curve is P_256 else -35
        self.seed = hashlib.new(curve.digest, label.encode()).digest()
        self.d = int.from_bytes(self.seed, "big")
        assert 0 < self.d < curve.n
        x, y = (v.to_bytes(curve.size, "big") for v in curve.mul(self.d))
        self.cose = {1: 2, -1: curve.number, -2: x, -3: y}

    def sign(self, message):
        return self.curve.sign(self.d, message)


def thumbprint(cose):
    return sha256(enc(cose))  # each `cose` above holds the required members only


# RFC 9679 section 6.
assert thumbprint(
    {
        1: 2,
        -1: 1,
        -2: bytes.fromhex("65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"),
        -3: bytes.fromhex("1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c"),
    }
).hex() == "496bd8afadf307e5b08c64b0421bf9dc01528a344a43bda88fadd1669da253ec"

ISSUER_ED = Ed25519("scitt-server test vector: issuer ed25519")
ISSUER_P256 = Ecdsa("scitt-server test vector: issuer p256")
LOG_P256 = Ecdsa("scitt-server test vector: receipt p256")
LOG_ED = Ed25519("scitt-server test vector: receipt ed25519")
CA = Ed25519("scitt-server test vector: ca ed25519")


def ml_dsa(number, label):
    return MlDsa(number, sha256(("scitt-server test vector: " + label).encode()))


ISSUER_P384 = Ecdsa("scitt-server test vector: issuer p384", P_384)
LOG_P384 = Ecdsa("scitt-server test vector: receipt p384", P_384)
ISSUER_65, ISSUER_87 = ml_dsa(-49, "issuer ml-dsa-65"), ml_dsa(-50, "issuer ml-dsa-87")
LOG_65, LOG_87 = ml_dsa(-49, "receipt ml-dsa-65"), ml_dsa(-50, "receipt ml-dsa-87")

# RFC 9964 appendix A.2: the keys with a seed of zeros. Thumbprint, and the
# SHA-256 of the signature given there.
for number, kid, digest in (
    (-48, "b8969ab4b37da9f0684e42647eb8a0be8b5b661ebf5d76f0583bf5b8d3a8059a", "70322443c0af44300780ef1cbd5430f2b9a6d8e7b851f3afd25c36c36087d584"),
    (-49, "b788acf242f1f1d6532926d816e76e1636874267f2a48c84c4e65789ab80cc02", "c2bc88f954417f756f94b9ae60d7de54b8700348c5b941488e191047bf32d25b"),
    (-50, "d9bc439f97bd6d4093e68f0f3fcf09c9a97adf888ed7308dd565247a166cb4fa", "c788e2ed7d023ec2244076f0b656a68270a6865a65e74dbd698bae7dc782bbe6"),
):
    zero = MlDsa(number, bytes(32))
    header = enc({1: number, 4: thumbprint(zero.cose)})
    assert thumbprint(zero.cose).hex() == kid
    message = enc(["Signature1", header, b"", b"hello post quantum signatures"])
    assert sha256(zero.sign(message)).hex() == digest

KEYS = {
    "issuer-ed25519": ISSUER_ED,
    "issuer-p256": ISSUER_P256,
    "receipt-p256": LOG_P256,
    "receipt-ed25519": LOG_ED,
    "ca-ed25519": CA,
    "issuer-p384": ISSUER_P384,
    "receipt-p384": LOG_P384,
    "issuer-pq65": ISSUER_65,
    "issuer-pq87": ISSUER_87,
    "receipt-pq65": LOG_65,
    "receipt-pq87": LOG_87,
}

# --- COSE --------------------------------------------------------------------


def to_be_signed(protected, payload):
    return enc(["Signature1", protected, b"", payload])


def sign1(protected, unprotected, payload, signature):
    return b"\xd2" + enc([protected, unprotected, payload, signature])


def certificates():
    """A P-256 leaf and its Ed25519 root, with fixed serials and times."""

    def name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    x, y = (int.from_bytes(ISSUER_P256.cose[i], "big") for i in (-2, -3))
    leaf_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()

    def build(subject, key, serial, ca, extra):
        b = (
            x509.CertificateBuilder()
            .subject_name(name(subject))
            .issuer_name(name("Test vector root"))
            .public_key(key)
            .serial_number(serial)
            .not_valid_before(datetime.datetime(2026, 1, 1))
            .not_valid_after(datetime.datetime(2046, 1, 1))
            .add_extension(x509.BasicConstraints(ca, None), critical=True)
        )
        for e in extra:
            b = b.add_extension(e, critical=False)
        return b.sign(CA.key, None).public_bytes(serialization.Encoding.DER)

    san = x509.SubjectAlternativeName([x509.UniformResourceIdentifier("https://issuer.example")])
    return build("Test vector issuer", leaf_key, 2, False, [san]), build(
        "Test vector root", CA.key.public_key(), 1, True, []
    )


ISS = "https://issuer.example"
SUB = "urn:example:artifact:1"
IAT = 1798000000
PREIMAGE = b"scitt-server test vector preimage\n"
LOG_ISS = "https://log.example"


def claims(**over):
    out = {1: ISS, 2: SUB, 6: IAT}
    out.update(over.get("set", {}))
    for k in over.get("drop", ()):
        del out[k]
    return out


def statement(key, *, header=None, drop=(), payload=None, unprotected=None, protected=None):
    phdr = {1: key.alg, 4: thumbprint(key.cose), 15: claims(), 258: -16, 259: "text/plain"}
    phdr.update(header or {})
    for k in drop:
        del phdr[k]
    protected = enc(phdr) if protected is None else protected
    payload = sha256(PREIMAGE) if payload is None else payload
    tbs = to_be_signed(protected, payload)
    return {
        "protected": protected,
        "payload": payload,
        "tbs": tbs,
        "bytes": sign1(protected, unprotected or {}, payload, key.sign(tbs)),
    }


def statement_vectors():
    leaf, root = certificates()
    good, bad = [], []

    def accept(name, key, note, s, profile=None):
        body = s["bytes"]
        registered = body
        if s.get("registered"):
            registered = s["registered"]
        entry = sha256(registered)
        good.append(
            {
                "name": name,
                "note": note,
                "key": key,
                "statement": body,
                "protected": s["protected"],
                "payload": s["payload"],
                "to_be_signed": s["tbs"],
                "registered_form": registered,
                "entry": entry,
                "leaf": sha256(b"\x00" + entry),
                "hash_only_profile": profile or "pass",
            }
        )

    def reject(name, error, note, body):
        bad.append({"name": name, "error": error, "note": note, "statement": body})

    ed, p2 = statement(ISSUER_ED), statement(ISSUER_P256)
    accept("ed25519-kid", "issuer-ed25519", "smallest usual statement", ed)
    accept("es256-kid", "issuer-p256", "the same under ES256", p2)
    accept(
        "es256-x5chain-1",
        "issuer-p256",
        "one certificate: a byte string, not an array",
        statement(ISSUER_P256, header={33: leaf}, drop=[4]),
    )
    accept(
        "es256-x5chain-2",
        "issuer-p256",
        "two certificates, leaf first, with x5t of the leaf",
        statement(ISSUER_P256, header={33: [leaf, root], 34: [-16, sha256(leaf)]}, drop=[4]),
    )
    accept(
        "sha512-digest",
        "issuer-ed25519",
        "payload-hash-alg SHA-512, 64-byte payload",
        statement(ISSUER_ED, header={258: -44}, payload=hashlib.sha512(PREIMAGE).digest()),
    )
    inner = {1: -19, 259: "text/plain", 258: -16, 15: {2: SUB, 1: ISS}, 4: thumbprint(ISSUER_ED.cose)}
    accept(
        "map-order",
        "issuer-ed25519",
        "protected map keys not sorted: accepted, the signed bytes are kept",
        statement(ISSUER_ED, protected=enc(inner, sort=False)),
    )
    with_receipts = dict(ed)
    with_receipts["registered"] = ed["bytes"]
    with_receipts["bytes"] = sign1(
        ed["protected"], {394: [b"\xd2\x84\x40\xa0\xf6\x40"]}, ed["payload"], ISSUER_ED.sign(ed["tbs"])
    )
    accept(
        "transparent-form",
        "issuer-ed25519",
        "receipts (394) in the unprotected header do not change the entry",
        with_receipts,
    )
    accept(
        "embedded-payload",
        "issuer-ed25519",
        "a content payload is a valid statement and fails the hash-only profile",
        statement(ISSUER_ED, header={3: "application/json"}, drop=[258, 259], payload=b'{"a":1}'),
        "content-payload",
    )
    accept(
        "payload-location",
        "issuer-ed25519",
        "label 260 is valid and fails the hash-only profile",
        statement(ISSUER_ED, header={260: "https://issuer.example/file"}),
        "header-not-allowed",
    )
    accept(
        "extra-label",
        "issuer-ed25519",
        "an unknown label is valid and fails the hash-only profile",
        statement(ISSUER_ED, header={"note": "x"}),
        "header-not-allowed",
    )
    accept(
        "extra-claim",
        "issuer-ed25519",
        "a claim other than iss, sub, iat fails the hash-only profile",
        statement(ISSUER_ED, header={15: claims(set={7: b"\x01"})}),
        "claim-not-allowed",
    )
    accept(
        "digest-length",
        "issuer-ed25519",
        "31 bytes under SHA-256 fail the hash-only profile",
        statement(ISSUER_ED, payload=sha256(PREIMAGE)[:31]),
        "digest-length",
    )

    accept("es384-kid", "issuer-p384", "ES384, and a digest of the same strength",
           statement(ISSUER_P384, header={258: -43}, payload=hashlib.sha384(PREIMAGE).digest()))
    accept("esp384-kid", "issuer-p384", "the same signature form under -51", statement(ISSUER_P384, header={1: -51}))
    accept("ml-dsa-65-kid", "issuer-pq65", "ML-DSA-65", statement(ISSUER_65))
    accept("ml-dsa-87-kid", "issuer-pq87", "ML-DSA-87, SHA-512",
           statement(ISSUER_87, header={258: -44}, payload=hashlib.sha512(PREIMAGE).digest()))

    def with_key(name, error, note, key, s):
        bad.append({"name": name, "error": error, "note": note, "key": key, "statement": s})

    with_key("alg-key-ml-dsa", "key", "ML-DSA-65 under an ML-DSA-87 key", "issuer-pq87", statement(ISSUER_65)["bytes"])
    with_key("alg-key-p384", "key", "ES256 under a P-384 key", "issuer-p384", statement(ISSUER_P384, header={1: -7})["bytes"])
    with_key("ml-dsa-44", "unsupported", "ML-DSA-44 is for witnesses only", "issuer-pq65", statement(ISSUER_65, header={1: -48})["bytes"])
    pq = statement(ISSUER_65)
    with_key("short-ml-dsa", "signature", "one byte of the signature is missing", "issuer-pq65",
             sign1(pq["protected"], {}, pq["payload"], ISSUER_65.sign(pq["tbs"])[:-1]))

    body = ed["bytes"]
    sig = ISSUER_ED.sign(ed["tbs"])
    reject("untagged", "encoding", "CBOR tag 18 is required", body[1:])
    reject("wrong-tag", "encoding", "tag 17", b"\xd1" + body[1:])
    reject("trailing-byte", "encoding", "one byte after the item", body + b"\x00")
    reject("truncated", "encoding", "the last byte is missing", body[:-1])
    reject(
        "indefinite-outer",
        "encoding",
        "indefinite-length outer array",
        b"\xd2\x9f" + enc(ed["protected"]) + b"\xa0" + enc(ed["payload"]) + enc(sig) + b"\xff",
    )
    reject(
        "long-payload-head",
        "encoding",
        "payload length not in its shortest form",
        b"\xd2\x84" + enc(ed["protected"]) + b"\xa0\x59\x00\x20" + ed["payload"] + enc(sig),
    )

    def signed(protected, error, name, note, payload=None):
        reject(name, error, note, statement(ISSUER_ED, protected=protected, payload=payload)["bytes"])

    base = {1: -19, 4: thumbprint(ISSUER_ED.cose), 15: claims(), 258: -16}
    signed(enc({**base, 99: Raw(b"\xf9\x3c\x00")}), "encoding", "float", "a float in the protected header")
    signed(enc({**base, 99: Raw(b"\xc1\x00")}), "encoding", "inner-tag", "a tag in the protected header")
    dup = b"\xa5" + enc(base)[1:] + b"\x19\x01\x02\x2f"
    signed(dup, "encoding", "duplicate-label", "label 258 twice")
    signed(enc({**base, 2: [1000], 1000: 1}), "critical", "crit-unknown", "crit names a label not understood")
    signed(enc({**base, 2: [16]}), "critical", "crit-absent", "crit names a label that is not present")
    signed(enc({k: v for k, v in base.items() if k != 1}), "header", "no-alg", "no algorithm")
    signed(enc({k: v for k, v in base.items() if k != 4}), "header", "no-key-hint", "no kid, x5t or x5chain")
    signed(enc({k: v for k, v in base.items() if k != 15}), "claims", "no-claims", "no CWT claims")
    signed(enc({**base, 15: claims(drop=[1])}), "claims", "no-iss", "no issuer")
    signed(enc({**base, 15: claims(drop=[2])}), "claims", "no-sub", "no subject")
    signed(enc({**base, 15: claims(set={1: "issuer.example"}), 33: leaf}), "claims", "x5chain-iss-not-uri", "with x5chain, iss is a URI")
    signed(enc({**base, 3: "text/plain"}), "header", "hash-envelope-content-type", "label 3 beside label 258")
    signed(enc({k: v for k, v in {**base, 259: "text/plain"}.items() if k != 258}), "header", "preimage-type-alone", "label 259 without label 258")
    signed(enc({**base, 33: [leaf]}), "header", "x5chain-array-of-1", "one certificate in an array")
    signed(enc({**base, 33: leaf, 34: [-16, sha256(root)]}), "header", "x5t-mismatch", "x5t is not the first certificate's")
    reject(
        "label-in-both",
        "header",
        "kid in both headers",
        sign1(ed["protected"], {4: b"x"}, ed["payload"], sig),
    )
    reject(
        "unprotected-258",
        "header",
        "label 258 in the unprotected header",
        sign1(enc({k: v for k, v in base.items() if k != 258}), {258: -16}, ed["payload"], sig),
    )
    flipped = bytearray(body)
    flipped[-1] ^= 1
    reject("bad-signature", "signature", "one bit of the signature changed", bytes(flipped))
    changed = sign1(ed["protected"], {}, sha256(b"other"), sig)
    reject("changed-payload", "signature", "another digest under the same signature", changed)
    return {
        "preimage": PREIMAGE,
        "accept": good,
        "reject_key": "issuer-ed25519",
        "reject": bad,
    }


# --- Merkle tree (RFC 9162 section 2.1) --------------------------------------


def split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves):
    if not leaves:
        return sha256(b"")
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


def path(m, leaves):
    if len(leaves) == 1:
        return []
    k = split(len(leaves))
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


def proof(m, leaves, whole=True):
    n = len(leaves)
    if m == n:
        return [] if whole else [mth(leaves)]
    k = split(n)
    if m <= k:
        return proof(m, leaves[:k], whole) + [mth(leaves[k:])]
    return proof(m - k, leaves[k:], False) + [mth(leaves[:k])]


def root_from_path(m, n, leaf, hashes):
    """RFC 9162 section 2.1.3.2, written as its steps; None when it fails."""
    if m >= n:
        return None
    fn, sn, r = m, n - 1, leaf
    for p in hashes:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = sha256(b"\x01" + p + r)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = sha256(b"\x01" + r + p)
        fn, sn = fn >> 1, sn >> 1
    return r if sn == 0 else None


def consistent(m, n, first, second, hashes):
    """RFC 9162 section 2.1.4.2, written as its steps."""
    if not hashes:
        return False
    if m & (m - 1) == 0:
        hashes = [first] + hashes
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = hashes[0]
    for c in hashes[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = sha256(b"\x01" + c + fr), sha256(b"\x01" + c + sr)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = sha256(b"\x01" + sr + c)
        fn, sn = fn >> 1, sn >> 1
    return fr == first and sr == second and sn == 0


ENTRIES = [sha256(b"scitt-server test vector entry %d" % i) for i in range(1000)]
LEAVES = [sha256(b"\x00" + e) for e in ENTRIES]


def tile_path(level, n):
    parts = []
    while True:
        parts.insert(0, "%03d" % (n % 1000))
        n //= 1000
        if not n:
            break
    return "tile/%s/%s" % (level, "/".join(["x" + p for p in parts[:-1]] + parts[-1:]))


def tree_vectors():
    sizes = list(range(0, 18)) + [255, 256, 257, 511, 512, 513, 1000]
    inclusion = [
        {"size": n, "index": m, "path": path(m, LEAVES[:n])} for n in range(1, 10) for m in range(n)
    ] + [
        {"size": n, "index": m, "path": path(m, LEAVES[:n])}
        for n, m in ((257, 0), (257, 255), (257, 256), (1000, 0), (1000, 511), (1000, 512), (1000, 999))
    ]
    consistency = [
        {"first": m, "second": n, "path": proof(m, LEAVES[:n])} for n in range(2, 10) for m in range(1, n)
    ] + [
        {"first": m, "second": n, "path": proof(m, LEAVES[:n])}
        for m, n in ((255, 256), (256, 257), (256, 1000), (257, 1000), (512, 1000), (999, 1000))
    ]
    for v in inclusion:
        n, m = v["size"], v["index"]
        assert root_from_path(m, n, LEAVES[m], v["path"]) == mth(LEAVES[:n])
    for v in consistency:
        m, n = v["first"], v["second"]
        assert consistent(m, n, mth(LEAVES[:m]), mth(LEAVES[:n]), v["path"])
    return {
        "entry_rule": "entry i = SHA-256 of the ASCII text 'scitt-server test vector entry <i>'",
        "entries_first_4": ENTRIES[:4],
        "leaves_first_4": LEAVES[:4],
        "roots": [{"size": n, "root": mth(LEAVES[:n])} for n in sizes],
        "inclusion": inclusion,
        "consistency": consistency,
        "tile_paths": [
            {"level": lv, "index": n, "path": tile_path(lv, n)}
            for lv, n in ((0, 0), (0, 999), (0, 1000), (1, 1234067), ("entries", 67))
        ],
        "tiles_at_size_1000": [
            {"path": "tile/0/003.p/232", "sha256": sha256(b"".join(LEAVES[768:1000]))},
            {"path": "tile/0/000", "sha256": sha256(b"".join(LEAVES[:256]))},
            {"path": "tile/1/000.p/3", "data": b"".join(mth(LEAVES[i * 256 : (i + 1) * 256]) for i in range(3))},
            {
                "path": "tile/entries/000",
                "sha256": sha256(b"".join(b"\x00\x20" + e for e in ENTRIES[:256])),
            },
        ],
    }


# --- receipts ----------------------------------------------------------------


def receipt_vectors(entry):
    good, bad = [], []

    def leaves(n, index, entry=entry):
        out = LEAVES[:n]
        out[index] = sha256(b"\x00" + entry)
        return out

    def make(key, n=7, index=4, *, phdr=None, drop=(), proofs=None, vdp=None, payload=None, protected=None,
             unprotected=None, sign_root=None, of=entry):
        tree = leaves(n, index, of)
        header = {1: key.alg, 4: thumbprint(key.cose), 15: {1: LOG_ISS, 2: SUB, 6: IAT + 60}, 395: 1}
        header.update(phdr or {})
        for k in drop:
            del header[k]
        protected = enc(header) if protected is None else protected
        proofs = [enc([n, index, path(index, tree)])] if proofs is None else proofs
        root = mth(tree) if sign_root is None else sign_root
        sig = key.sign(to_be_signed(protected, root))
        uhdr = {396: {-1: proofs} if vdp is None else vdp}
        uhdr.update(unprotected or {})
        return sign1(protected, uhdr, payload, sig), root

    def accept(name, key, note, made, size, index, entry=entry):
        n, m = size, index
        hashes = path(4, leaves(7, 4)) if name == "size-edited" else path(m, leaves(n, m, entry))
        assert root_from_path(m, n, sha256(b"\x00" + entry), hashes) == made[1]
        good.append(
            {"name": name, "note": note, "key": key, "entry": entry, "receipt": made[0], "root": made[1],
             "stated_size": size, "stated_index": index}
        )

    def reject(name, error, note, made, key="receipt-p256"):
        bad.append({"name": name, "error": error, "note": note, "key": key, "receipt": made[0]})

    tree = leaves(7, 4)
    accept("es256", "receipt-p256", "entry 4 of 7", make(LOG_P256), 7, 4)
    accept("ed25519", "receipt-ed25519", "the same under Ed25519", make(LOG_ED), 7, 4)
    accept("last-of-7", "receipt-p256", "entry 6 of 7, whose path skips a level", make(LOG_P256, 7, 6), 7, 6)
    accept("two-entries", "receipt-p256", "the smallest log a receipt is issued for", make(LOG_P256, 2, 0), 2, 0)
    accept(
        "single-entry", "receipt-p256",
        "a log with one entry: empty path (RFC 9942 erratum 9386); accepted, never issued",
        make(LOG_P256, 1, 0), 1, 0,
    )
    accept(
        "size-edited", "receipt-p256",
        "the unsigned tree size changed from 7 to 8: still verifies, so the size is not proven (erratum 9316)",
        make(LOG_P256, proofs=[enc([8, 4, path(4, tree)])]), 8, 4,
    )
    accept("eddsa-polymorphic", "receipt-ed25519", "alg -8 with an Ed25519 key", make(LOG_ED, phdr={1: -8}), 7, 4)
    accept("esp256", "receipt-p256", "alg -9 with a P-256 key", make(LOG_P256, phdr={1: -9}), 7, 4)
    accept("es384", "receipt-p384", "ES384", make(LOG_P384), 7, 4)
    accept("ml-dsa-65", "receipt-pq65", "an Ed25519 statement with an ML-DSA-65 receipt", make(LOG_65), 7, 4)
    accept("ml-dsa-87", "receipt-pq87", "the same with ML-DSA-87", make(LOG_87), 7, 4)
    pq = sha256(statement(ISSUER_65)["bytes"])
    accept("es256-of-ml-dsa-65", "receipt-p256", "an ML-DSA-65 statement (ml-dsa-65-kid) with an ES256 receipt",
           make(LOG_P256, of=pq), 7, 4, pq)
    accept("no-claims", "receipt-p256", "no CWT claims: verifies, the result says they are absent",
           make(LOG_P256, drop=[15]), 7, 4)
    accept("iat-only", "receipt-p256", "CWT claims without iss and sub: verifies, the result says they are absent",
           make(LOG_P256, phdr={15: {6: IAT}}), 7, 4)
    other = enc([7, 1, path(1, tree)])
    accept("two-proofs", "receipt-p256", "a proof for another entry comes first",
           make(LOG_P256, proofs=[other, enc([7, 4, path(4, tree)])]), 7, 4)
    accept("unknown-unprotected", "receipt-p256", "an unknown unprotected label is ignored",
           make(LOG_P256, unprotected={1000: "x"}), 7, 4)

    p = path(4, tree)
    tampered = [p[0], bytes([p[1][0] ^ 1]) + p[1][1:], p[2]]
    reject("changed-path", "signature", "one bit of the path changed", make(LOG_P256, proofs=[enc([7, 4, tampered])]))
    reject("wrong-index", "signature", "another index with a path of the same length",
           make(LOG_P256, proofs=[enc([7, 5, p])]))
    reject("index-equals-size", "proof", "index 7 of 7", make(LOG_P256, proofs=[enc([7, 7, p])]))
    reject("size-zero", "proof", "tree size 0", make(LOG_P256, proofs=[enc([0, 0, []])]))
    reject("path-too-short", "proof", "one hash missing", make(LOG_P256, proofs=[enc([7, 4, p[:-1]])]))
    reject("path-too-long", "proof", "one hash too many", make(LOG_P256, proofs=[enc([7, 4, p + [p[0]]])]))
    reject("path-hash-31", "proof", "a path hash of 31 bytes", make(LOG_P256, proofs=[enc([7, 4, [p[0], p[1], p[2][:31]]])]))
    reject("second-proof-bad", "proof", "a later proof that cannot fit its tree",
           make(LOG_P256, proofs=[enc([7, 4, p]), enc([7, 9, p])]))
    reject("no-proofs", "proof", "an empty proof array", make(LOG_P256, proofs=[]))
    reject("proof-not-wrapped", "proof", "the proof is an array, not a byte string", make(LOG_P256, proofs=[[7, 4, p]]))
    reject("proof-long-integer", "encoding", "a tree size not in its shortest form",
           make(LOG_P256, proofs=[b"\x83\x18\x07\x04" + enc(p)]))
    reject("path-not-array", "proof", "the path as one byte string, as SCRAPI's examples print it",
           make(LOG_P256, 2, 0, proofs=[enc([2, 0, LEAVES[1]])]))
    reject("extra-proof-type", "proof", "a consistency proof (-2) beside the inclusion proof",
           make(LOG_P256, vdp={-1: [enc([7, 4, p])], -2: [enc([4, 7, []])]}))
    reject("attached-root", "header", "the root attached as the payload", make(LOG_P256, payload=mth(tree)))
    reject("attached-empty", "header", "an empty byte string is not a detached payload", make(LOG_P256, payload=b""))
    reject("no-vds", "header", "no tree algorithm", make(LOG_P256, drop=[395]))
    reject("unknown-vds", "unsupported", "tree algorithm 99", make(LOG_P256, phdr={395: 99}))
    reject("no-alg", "header", "no algorithm", make(LOG_P256, drop=[1]))
    reject("unknown-alg", "unsupported", "algorithm -999", make(LOG_P256, phdr={1: -999}))
    reject("alg-of-other-key", "key", "alg -19 with a P-256 key", make(LOG_P256, phdr={1: -19}))
    reject("ml-dsa-other-set", "key", "alg -49 with an ML-DSA-87 key", make(LOG_65), key="receipt-pq87")
    reject("wrong-key", "signature", "signed by another key", make(LOG_ED), key="issuer-ed25519")
    reject("kid-text", "header", "kid as text, as SCRAPI's examples print it", make(LOG_P256, phdr={4: "kid1"}))
    reject("iss-not-text", "claims", "iss as a byte string", make(LOG_P256, phdr={15: {1: b"x", 2: SUB}}))
    reject("iat-float", "encoding", "iat as a float", make(LOG_P256, phdr={15: {1: LOG_ISS, 2: SUB, 6: Raw(b"\xf9\x3c\x00")}}))
    reject("crit-unknown", "critical", "crit names a label not understood", make(LOG_P256, phdr={2: [1000], 1000: 1}))
    whole = make(LOG_P256)[0]
    reject("untagged", "encoding", "CBOR tag 18 is required", (whole[1:],))
    reject("statement-bytes-entry", "signature",
           "the tree was built over the statement bytes, not over their digest",
           make(LOG_P256, sign_root=mth(LEAVES[:4] + [sha256(b"\x00" + STATEMENT)] + LEAVES[5:7])))
    return {
        "statement": "ed25519-kid in statement.json",
        "entry": entry,
        "accept": good,
        "reject": bad,
    }


STATEMENT = statement(ISSUER_ED)["bytes"]

# --- checkpoints (C2SP signed-note, tlog-checkpoint, tlog-cosignature) -------

ORIGIN = "log.example/tlog/1"
CHECKPOINT = Ed25519("scitt-server test vector: checkpoint ed25519")
WITNESSES = [Ed25519("scitt-server test vector: witness %d" % i) for i in range(1, 4)]


def b64(data):
    return base64.b64encode(data).decode()


def key_id(name, kind, public):
    return sha256(name.encode() + b"\n" + bytes([kind]) + public)[:4]


def vkey(name, kind, public):
    return "%s+%s+%s" % (name, key_id(name, kind, public).hex(), b64(bytes([kind]) + public))


def body_of(size, root, extra=()):
    return "".join(x + "\n" for x in (ORIGIN, str(size), b64(root), *extra))


def log_line(body, key=CHECKPOINT, name=ORIGIN):
    return "\u2014 %s %s\n" % (name, b64(key_id(name, 1, key.public) + key.sign(body.encode())))


def witness_line(i, body, when):
    name, key = "witness%d.example" % (i + 1), WITNESSES[i]
    message = "cosignature/v1\ntime %d\n%s" % (when, body)
    return "\u2014 %s %s\n" % (
        name,
        b64(key_id(name, 4, key.public) + struct.pack(">Q", when) + key.sign(message.encode())),
    )


# The example of c2sp.org/signed-note: key id and signature.
assert key_id("example.com/foo", 1, base64.b64decode("AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k")[1:]).hex() == "530d903a"
ed25519.Ed25519PublicKey.from_public_bytes(
    base64.b64decode("AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k")[1:]
).verify(
    base64.b64decode(
        "Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM="
    )[4:],
    b"This is an example message.\n",
)


WITNESS_44 = ml_dsa(-48, "witness 4")
CHECKPOINT_44 = ml_dsa(-48, "checkpoint ml-dsa-44")


def ml_dsa_line(name, key, size, root, when):
    def text(v):
        return bytes([len(v)]) + v.encode()

    message = b"subtree/v1\n\x00" + text(name) + struct.pack(">Q", when) + text(ORIGIN)
    message += struct.pack(">QQ", 0, size) + root
    return "\u2014 %s %s\n" % (
        name, b64(key_id(name, 6, key.public) + struct.pack(">Q", when) + key.sign(message)),
    )


def checkpoint_vectors(entry):
    tree = LEAVES[:7]
    tree[4] = sha256(b"\x00" + entry)
    root = mth(tree)
    body = body_of(7, root)
    plain = body + "\n" + log_line(body)
    when = IAT + 120
    two = plain + witness_line(0, body, when) + witness_line(1, body, when + 1)
    good = [
        {"name": "log-only", "note": plain, "witnesses": []},
        {"name": "two-witnesses", "note": two, "witnesses": [[1, when], [2, when + 1]]},
        {
            "name": "unknown-signer",
            "note": two + log_line(body, WITNESSES[2], "other.example"),
            "witnesses": [[1, when], [2, when + 1]],
        },
    ]
    ext = body_of(7, root, ["extension"])
    good.append(
        {"name": "extension-line", "note": ext + "\n" + log_line(ext) + witness_line(0, ext, when), "witnesses": [[1, when]]}
    )
    fourth = "witness4.example"
    good.append({
        "name": "ml-dsa-witness", "witnesses": [[1, when], [4, when + 2]],
        "note": plain + witness_line(0, body, when) + ml_dsa_line(fourth, WITNESS_44, 7, root, when + 2),
    })
    good.append({
        "name": "log-signs-twice", "witnesses": [],
        "note": plain + ml_dsa_line(ORIGIN, CHECKPOINT_44, 7, root, when),
    })
    for g in good:
        g.update(size=7, root=root)
    bad = [
        ("no-log-signature", "signature", body + "\n" + witness_line(0, body, when)),
        ("wrong-signature", "signature", body_of(8, root) + "\n" + log_line(body)),
        ("bad-cosignature", "signature", plain + witness_line(0, body_of(8, root), when)),
        ("bad-ml-dsa-cosignature", "signature", plain + ml_dsa_line(fourth, WITNESS_44, 8, root, when)),
        ("other-origin", "issuer", plain.replace(ORIGIN, "other.example/tlog/1")),
        ("empty-log-other-root", "note", body_of(0, root) + "\n" + log_line(body_of(0, root))),
        ("leading-zero", "note", plain.replace("\n7\n", "\n07\n")),
        ("no-blank-line", "note", body + log_line(body)),
        ("no-final-newline", "note", plain[:-1]),
        ("carriage-return", "note", plain.replace("\n", "\r\n")),
        ("root-31-bytes", "note", plain.replace(b64(root), b64(root[:31]))),
        ("root-not-canonical", "note", plain.replace(b64(root), b64(root)[:-2] + chr(ord(b64(root)[-2]) + 1) + "=")),
        ("same-signature-twice", "note", plain + log_line(body)),
    ]
    n = 7
    first = mth(LEAVES[:4])
    names = ["witness%d.example" % (i + 1) for i in range(3)]
    keys = [vkey(name, 4, w.public) for name, w in zip(names, WITNESSES)]
    return {
        "origin": ORIGIN,
        "log_vkey": vkey(ORIGIN, 1, CHECKPOINT.public),
        "log_vkey_ml_dsa": vkey(ORIGIN, 6, CHECKPOINT_44.public),
        "witness_vkeys": keys + [vkey(fourth, 6, WITNESS_44.public)],
        "accept": good,
        "reject": [{"name": a, "error": b, "note": c} for a, b, c in bad],
        "policy_2_of_3": "log %s\n" % vkey(ORIGIN, 1, CHECKPOINT.public)
        + "".join("witness w%d %s\n" % (i + 1, k) for i, k in enumerate(keys))
        + "group all3 2 w1 w2 w3\nquorum all3\n",
        "quorum": {"log-only": False, "two-witnesses": True, "unknown-signer": True, "extension-line": False,
                   "ml-dsa-witness": False, "log-signs-twice": False},
        "add_checkpoint_request": {
            "old": 4,
            "old_root": first,
            "note": "checkpoint 'log-only'; the tree's first four entries are those of tree.json",
            "body": "old 4\n" + "".join(b64(x) + "\n" for x in proof(4, tree)) + "\n" + plain,
        },
        "tlog_proof": {
            "entry": entry,
            "index": 4,
            "text": "c2sp.org/tlog-proof@v1\nindex 4\n" + "".join(b64(x) + "\n" for x in path(4, tree)) + "\n" + two,
        },
    }

# --- the client's state machine (spec section 7) -----------------------------

BASE = "https://log.example"
START_UNIX = 1798000000


class Client:
    """A model of section 7: events in, one action out. Times in milliseconds."""

    def __init__(self, base=BASE, repeatable=False, draft_09=False, deadline=60000, jitter=255, resume=None):
        self.base, self.repeatable, self.draft_09 = base, repeatable, draft_09
        self.deadline, self.jitter = deadline, jitter
        self.location, self.sent, self.waits = resume, 0, 0
        self.doubt = False

    def start(self, now):
        return self.send()

    def timer(self, now):
        return self.send()

    def send(self):
        self.sent += 1
        if self.location:
            return {"send": "GET", "url": self.location}
        return {"send": "POST", "url": self.base + "/entries"}

    def end(self, outcome, **more):
        if self.location and "location" not in more:
            more["location"] = self.location
        return {"end": outcome, **more}

    def again(self, now, headers, why):
        limit = 16 if self.location else 4
        full = min(250 << self.waits, 30000)
        wait = full // 2 + full * self.jitter // 510
        self.waits += 1
        after = self.retry_after(now, headers)
        wait = wait if after is None else after
        if self.sent >= limit or now + wait >= self.deadline:
            return self.end("pending" if self.location else "unknown" if self.doubt else why)
        return {"wait": wait}

    @staticmethod
    def retry_after(now, headers):
        v = headers.get("retry-after")
        if v is None:
            return None
        if v.isascii() and v.isdigit():
            return int(v) * 1000
        try:
            at = int(email.utils.parsedate_to_datetime(v).timestamp())
        except (TypeError, ValueError):
            return None
        return max(0, at * 1000 - (START_UNIX * 1000 + now))

    def goto(self, now, headers):
        text = headers.get("location")
        if text is None:
            return self.end("protocol", reason="no-location")
        url = urllib.parse.urljoin(self.base + "/entries", text)
        a, b = urllib.parse.urlsplit(url), urllib.parse.urlsplit(self.base)
        port = {"https": 443, "http": 80}
        if (a.scheme, (a.hostname or "").lower(), a.port or port.get(a.scheme)) != (
            b.scheme, b.hostname.lower(), b.port or port[b.scheme]
        ) or a.username is not None:
            return self.end("protocol", reason="location-origin")
        self.location, self.sent, self.waits = url, 0, 0
        return None

    def receipt(self, headers, body):
        kind = headers.get("content-type", "application/cose").split(";")[0].strip().lower()
        if kind not in ("application/cose", "application/scitt-receipt+cose") or not body:
            return self.end("protocol", reason="not-a-receipt")
        return self.end("registered", receipt=body)

    def response(self, now, status, headers, body):
        polling = self.location is not None
        if polling:
            if status == 200:
                return self.receipt(headers, body)
            if status in (202, 204) or (status == 302 and self.draft_09):
                return self.again(now, headers, None)
            if status in (408, 429) or status >= 500:
                return self.again(now, headers, None)
            if 400 <= status < 500:
                return self.end("failed", status=status)
            return self.end("protocol", reason="status")
        if status in (200, 201):
            if "location" in headers:
                self.goto(now, headers)  # a bad one is dropped: the receipt is here
            return self.receipt(headers, body)
        if status == 202 or (status == 303 and self.draft_09):
            return self.goto(now, headers) or self.again(now, headers, None)
        if status in (429, 503):
            return self.again(now, headers, "not-registered")
        if status == 408 or status >= 500:
            return self.unclear(now, headers)
        if 400 <= status < 500:
            return self.end("refused", status=status)
        return self.end("protocol", reason="status")

    def unclear(self, now, headers):
        self.doubt = True
        if self.repeatable:
            return self.again(now, headers, "unknown")
        return self.end("unknown")

    def io_error(self, now):
        if self.location:
            return self.again(now, {}, None)
        return self.unclear(now, {})


def client_vectors():
    out = []
    receipt, there = "d284", {"location": "/entries/ab"}

    def run(name, *events, **options):
        client, now = Client(**options), 0
        steps = [{"at": 0, "event": "start", "action": client.start(0)}]
        for e in events:
            if "wait" in steps[-1]["action"]:
                now += steps[-1]["action"]["wait"]
                steps.append({"at": now, "event": "timer", "action": client.timer(now)})
            now += 10
            if e == "io-error":
                action = client.io_error(now)
                step = {"at": now, "event": e}
            else:
                status, headers, *body = e
                body = body[0] if body else ""
                action = client.response(now, status, headers, body)
                step = {"at": now, "event": "response", "status": status, "headers": headers, "body": body}
            steps.append({**step, "action": action})
        out.append({"name": name, "options": options, "steps": steps})

    run("created", (201, {**there, "content-type": "application/cose"}, receipt))
    run("created-no-location", (201, {}, receipt))
    run("accepted-then-receipt", (202, there), (204, {}), (204, {}), (200, {}, receipt))
    run("retry-after-seconds", (202, {**there, "retry-after": "2"}), (204, {"retry-after": "1"}), (200, {}, receipt))
    run("retry-after-date", (202, {**there, "retry-after": email.utils.formatdate(START_UNIX + 5, usegmt=True)}), (200, {}, receipt))
    run("retry-after-past-deadline", (202, {**there, "retry-after": "60"}))
    run("retry-after-nonsense", (202, {**there, "retry-after": "soon"}), (200, {}, receipt))
    run("registration-failed", (202, there), (404, {}))
    run("refused", (400, {}))
    run("busy-then-created", (503, {"retry-after": "1"}), (429, {}), (201, there, receipt))
    run("busy-four-times", (429, {}), (429, {}), (429, {}), (429, {}))
    run("poll-survives-errors", (202, there), "io-error", (500, {}), (429, {}), (200, {}, receipt))
    run("post-lost", "io-error")
    run("post-lost-repeatable", "io-error", (201, there, receipt), repeatable=True)
    run("post-500", (500, {}))
    run("post-500-repeatable", (500, {}), (201, there, receipt), repeatable=True)
    run("lost-then-busy", "io-error", (429, {}), (429, {}), (429, {}), repeatable=True)
    run("created-elsewhere", (201, {"location": "https://other.example/entries/ab"}, receipt))
    run("location-other-host", (202, {"location": "https://other.example/entries/ab"}))
    run("location-other-scheme", (202, {"location": "http://log.example/entries/ab"}))
    run("location-userinfo", (202, {"location": "https://u@log.example/entries/ab"}))
    run("location-same-port", (202, {"location": "https://LOG.example:443/entries/ab"}), (200, {}, receipt))
    run("accepted-no-location", (202, {}))
    run("html-instead-of-receipt", (200, {"content-type": "text/html"}, "3c"))
    run("redirect-not-followed", (303, there))
    run("draft-09", (303, there), (302, there), (200, {}, receipt), draft_09=True)
    run("sixteen-polls", (202, there), *[(204, {"retry-after": "0"})] * 16)
    run("base-path", (202, {"location": "/log/entries/ab"}), (200, {}, receipt), base="https://log.example/log")
    run("jitter-lowest", (202, there), (204, {}), (200, {}, receipt), jitter=0)
    run("resumed", (204, {}), (200, {}, receipt), resume="https://log.example/entries/ab")
    return {"start_unix_time": START_UNIX, "defaults": {
        "base": BASE, "repeatable": False, "draft_09": False, "deadline": 60000, "jitter": 255, "resume": None,
    }, "cases": out}


def main():
    write("keys.json", {
        "warning": "Test keys. Derived from public labels: never use them.",
        "keys": [
            {"name": n, "kind": n.split("-", 1)[1].replace("pq", "ml-dsa-"), "private": k.seed,
             "cose_key": enc(k.cose), "kid": thumbprint(k.cose)}
            for n, k in KEYS.items()
        ],
    })
    write("statement.json", statement_vectors())
    write("tree.json", tree_vectors())
    write("receipt.json", receipt_vectors(sha256(STATEMENT)))
    write("client.json", client_vectors())
    write("checkpoint.json", checkpoint_vectors(sha256(STATEMENT)))


def write(name, value):
    def plain(v):
        if isinstance(v, bytes):
            return v.hex()
        if isinstance(v, dict):
            return {k: plain(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [plain(x) for x in v]
        return v

    (HERE / name).write_text(json.dumps(plain(value), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
