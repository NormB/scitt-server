#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Writes the test vectors beside this file, from docs/spec.md alone.

It shares no code with the Rust crates, so the two check each other. Every
output is the same on every run: signatures are Ed25519 (RFC 8032), ECDSA
with the nonce of RFC 6979, ML-DSA (FIPS 204) without randomness, and RSA,
where PS256 has a fixed salt. The keys are test keys, derived from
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
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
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

    def sign(self, message, context=b""):
        k, l, eta, tau, gamma1, gamma2, omega, length = self.SETS[self.alg]
        beta, bits = tau * eta, 18 if gamma1 == 1 << 17 else 20
        mu = shake(256, self.tr + bytes([0, len(context)]) + context + message, 64)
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
OPERATOR_65 = ml_dsa(-49, "operator ml-dsa-65")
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
    "operator-pq65": OPERATOR_65,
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
    good, bad, cose_level = [], [], []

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
    def tagged(name, note, time):
        """Read at the COSE level only."""
        made = statement(ISSUER_ED, header={15: claims(set={6: Raw(time)})})["bytes"]
        cose_level.append({"name": name, "note": note, "statement": made, "entry": sha256(made)})
        reject(name, "claims", note, made)

    time = b"\x1a" + struct.pack(">I", IAT)
    tagged("iat-tagged", "iat in the tag 1, as some issuers write it", b"\xc1" + time)
    for name, note, value in (
        ("iat-tagged-twice", "two tags around iat", b"\xc1\xc1" + time),
        ("iat-other-tag", "the tag 100 around iat", b"\xd8\x64" + time),
        ("iat-long-tag", "the tag 1 not in its shortest form", b"\xd8\x01" + time),
        ("iat-tagged-long", "iat in a tag, and not in its shortest form", b"\xc1\x1b" + bytes(4) + time[1:]),
        ("iat-tagged-float", "a float in the tag", b"\xc1\xf9\x3c\x00"),
    ):
        signed(enc({**base, 15: claims(set={6: Raw(value)})}), "encoding", name, note)
    signed(enc({**base, 15: claims(set={5: Raw(b"\xc1" + time)})}), "encoding", "nbf-tagged", "a tag around another claim")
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
        "accept_cose_level": cose_level,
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
    reject("path-not-array", "proof", "the path as one byte string, as the drafts of SCRAPI printed it",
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
    reject("kid-text", "header", "kid as text, as the drafts of SCRAPI printed it", make(LOG_P256, phdr={4: "kid1"}))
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


def body_of(size, root, extra=(), origin=ORIGIN):
    return "".join(x + "\n" for x in (origin, str(size), b64(root), *extra))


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


def ml_dsa_line(name, key, size, root, when, origin=ORIGIN):
    def text(v):
        return bytes([len(v)]) + v.encode()

    message = b"subtree/v1\n\x00" + text(name) + struct.pack(">Q", when) + text(origin)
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
    alone = {"name": "log-ml-dsa-only", "witnesses": [], "size": 7, "root": root,
             "note": body + "\n" + ml_dsa_line(ORIGIN, CHECKPOINT_44, 7, root, when)}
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
        "accept_ml_dsa": [alone],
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


# --- a witness (spec section 21) ---------------------------------------------


class Witness:
    """A witness that knows one log by one key and answers by the table of
    section 21.2, each check in its order. The state is a size, a root, a time,
    the text of the checkpoint and the answer."""

    NAME = "witness4.example"

    def __init__(self, name, kind):
        self.name, self.kind = name, kind
        self.state, self.now, self.steps = None, IAT + 1000, []

    def log_signed(self, size, root, body, lines):
        """There is a line by the key of the log that counts, and it is true."""
        for line in lines.splitlines(keepends=True):
            _, name, value = line.split(" ")
            raw = base64.b64decode(value)
            key = CHECKPOINT if self.kind == 1 else CHECKPOINT_44
            if (name, raw[:4]) != (ORIGIN, key_id(ORIGIN, self.kind, key.public)):
                continue
            if self.kind == 1:
                return line == log_line(body)
            return line == ml_dsa_line(ORIGIN, key, size, root, struct.unpack(">Q", raw[4:12])[0])
        return False

    def answer(self, old, hashes, body, lines):
        """Status, body and evidence."""
        origin, size, root, *extensions = body.split("\n")[:-1]
        root = base64.b64decode(root)
        if str(int(old)) != old or str(int(size)) != size or len(hashes) > 63 or int(old) > int(size):
            return 400, None, None
        old, size = int(old), int(size)
        if origin != ORIGIN:
            return 404, None, None
        if extensions and self.kind == 6:
            return 400, None, None
        if not self.log_signed(size, root, body, lines):
            return 403, None, None
        last_size, last_root, last_time, last_body, last_answer = self.state or (0, sha256(b""), None, None, None)
        fork = "fork" if self.state and size == last_size and root != last_root else None
        if old != last_size:
            return 409, "%d\n" % last_size, fork
        if size == 0 and root != sha256(b""):
            return 422, None, None
        if fork:
            return 422, None, fork
        if old in (0, size):
            if hashes:
                return 422, None, None
        elif not consistent(old, size, last_root, root, list(hashes)):
            return 422, None, "suspect"
        if self.state and not last_time <= self.now <= last_time + 366 * 86400:
            return 503, None, None
        if self.now == last_time and body == last_body:
            return 200, last_answer, None
        line = ml_dsa_line(self.NAME, WITNESS_44, size, root, self.now)
        self.state = (size, root, self.now, body, line)
        return 200, line, None

    def ask(self, name, note, old, hashes, body, lines, later=10):
        """Adds a request that comes `later` seconds after the one before."""
        self.now += later
        request = "old %s\n" % old + "".join(b64(x) + "\n" for x in hashes) + "\n" + body + "\n" + lines
        before = self.state
        status, text, evidence = self.answer(str(old), hashes, body, lines)
        step = {"name": name, "note": note, "time": self.now, "request": request, "status": status}
        if text is not None:
            step["body"] = text
        if status == 200 and self.state is before:
            step["again"] = True
        if evidence:
            step["evidence"] = evidence
        self.steps.append(step)


def witness_vectors():
    when, year = IAT + 900, 366 * 86400
    other = [sha256(b"another first leaf"), *LEAVES[1:]]

    def signed(size, root=None, origin=ORIGIN, extra=()):
        """The text of a checkpoint and the ML-DSA line of the log."""
        root = root or mth(LEAVES[:size])
        return body_of(size, root, extra, origin), ml_dsa_line(origin, CHECKPOINT_44, size, root, when, origin)

    three, five, seven, nine, ten = (signed(n) for n in (3, 5, 7, 9, 10))
    to_seven, to_nine = proof(3, LEAVES[:7]), proof(7, LEAVES[:9])
    own = ml_dsa_line(Witness.NAME, WITNESS_44, 8, mth(LEAVES[:8]), when)
    false = signed(9, mth(LEAVES[:8]))[1]
    fork = signed(7, mth(other[:7]))
    no_entries = signed(0, mth(LEAVES[:1]))

    grows = Witness("grows", 6)
    ask = grows.ask
    ask("not-from-0", "the witness has no checkpoint of this log yet: 409 says 0", 3, to_seven, *seven)
    ask("proof-from-0", "a proof where none belongs", 0, [mth(LEAVES[:3])], *three)
    ask("first", "a log that the witness has not cosigned yet", 0, [], *three)
    ask("size-not-known", "the log does not know the last size: 409 says it", 0, [], *seven)
    ask("grow", "from 3 to 7", 3, to_seven, *seven)
    ask("same-later", "nothing new: cosigned again with a new time", 7, [], *seven)
    ask("same-with-proof", "a proof where none belongs", 7, [mth(LEAVES[:7])], *seven)
    ask("fork", "another root of the same size, signed by the log", 7, [], *fork)
    ask("fork-with-proof", "the same with a proof", 7, to_nine, *fork)
    ask("fork-other-old-size", "the old size is wrong, and the two roots are a fork all the same", 3, to_seven, *fork)
    ask("other-first-entry", "a larger tree that does not extend the last one", 7, to_nine, *signed(9, mth(other[:9])))
    ask("old-size-too-small", "a good proof, but not from the last size", 3, proof(3, LEAVES[:9]), *nine)
    ask("older-checkpoint", "an older checkpoint of the log", 3, proof(3, LEAVES[:5]), *five)
    ask("old-size-above-new", "the old size is above that of the checkpoint", 7, [], *five)
    ask("wrong-proof", "a proof from another size", 7, proof(6, LEAVES[:9]), *nine)
    ask("no-proof", "the proof is missing", 7, [], *nine)
    ask("unknown-log", "another origin", 7, to_nine, *signed(9, origin="other.example/log"))
    ask("unknown-key", "the name of the log with a key that is not known",
        7, to_nine, nine[0], ml_dsa_line(ORIGIN, WITNESS_44, 9, mth(LEAVES[:9]), when))
    ask("signature-over-other-root", "a known key and a false signature", 7, to_nine, nine[0], false)
    ask("classical-signature-alone", "a good signature by the Ed25519 key, which does not count beside the ML-DSA one",
        7, to_nine, nine[0], log_line(nine[0]))
    ask("extension-line", "no ML-DSA signature covers it", 7, to_nine, *signed(9, extra=["extension"]))
    ask("old-size-leading-zero", "the old size as 07", "07", to_nine, *nine)
    ask("64-hashes", "one more than the protocol has", 7, [mth(LEAVES[:1])] * 64, *nine)
    ask("clock-back", "the clock is behind the last cosignature", 7, to_nine, *nine, later=-1000)
    # Two faults each: the first in the order of the table gives the answer.
    ask("order-form-then-log", "an old size above the new one, and an unknown log",
        9, [], *signed(7, origin="other.example/log"), later=1000)
    ask("order-log-then-extension", "an unknown log, and an extension line",
        7, to_nine, *signed(9, origin="other.example/log", extra=["extension"]))
    ask("order-extension-then-signature", "an extension line, and a false signature",
        7, to_nine, signed(9, extra=["extension"])[0], false)
    ask("order-signature-then-size", "a false signature, and a wrong old size", 3, to_nine, nine[0], false)
    ask("order-size-then-empty", "a wrong old size, and size 0 with another root", 0, [], *no_entries)
    ask("order-size-then-clock", "a wrong old size, and a clock that is behind", 3, to_nine, *nine, later=-1000)
    ask("order-fork-then-clock", "a fork, and a clock that is behind", 7, [], *fork, later=0)
    ask("order-proof-then-clock", "a wrong proof, and a clock that is behind", 7, [], *nine, later=0)
    ask("clock-far-ahead", "more than 366 days after the last cosignature", 7, to_nine, *nine, later=1000 + year)
    ask("grow-after-refusals", "no refusal changed the state. Lines that do not count are ignored, false or not: one with the "
        "name and key id of the witness, one by the Ed25519 key of the log, one by a key that nobody knows",
        7, to_nine, nine[0], own + nine[1] + log_line(seven[0]) + log_line(nine[0], WITNESSES[2], "other.example"),
        later=-year)
    ask("same-again", "the same in the same second: the answer that is stored", 9, [], *nine, later=0)
    ask("same-again-other-old-size", "the same with a wrong old size", 7, to_nine, *nine, later=0)
    ask("grow-same-second", "the time may stay the same", 9, proof(9, LEAVES[:10]), *ten, later=0)

    empty = Witness("empty", 6)
    ask = empty.ask
    ask("empty-other-root", "size 0 with another root than that of no entries", 0, [], *no_entries)
    ask("empty", "a log without entries", 0, [], *signed(0))
    ask("empty-later", "the same", 0, [], *signed(0))
    ask("empty-other-root-later", "not kept as evidence: no reader takes it", 0, [], *no_entries)
    ask("first-entries", "no proof is needed from size 0", 0, [], *three)
    ask("back-to-empty", "an older checkpoint", 0, [], *signed(0))

    classical = Witness("classical", 1)
    ask = classical.ask
    plain, extended = body_of(3, mth(LEAVES[:3])), body_of(3, mth(LEAVES[:3]), ["extension"])
    ask("classical-first", "a log that has only an Ed25519 key", 0, [], plain, log_line(plain))
    ask("classical-extension", "its signature covers the extension line, so this is another text",
        3, [], extended, log_line(extended), later=0)
    ask("classical-extension-again", "the same text in the same second", 3, [], extended, log_line(extended), later=0)
    ask("classical-extension-false", "an extension line that the log did not sign", 3, [], extended, log_line(plain))

    lines = {6: vkey(ORIGIN, 6, CHECKPOINT_44.public), 1: vkey(ORIGIN, 1, CHECKPOINT.public)}
    return {
        "witness": vkey(Witness.NAME, 6, WITNESS_44.public),
        "runs": [
            {"name": run.name, "logs": [lines[6], lines[1]] if run.kind == 6 else [lines[1]], "steps": run.steps}
            for run in (grows, empty, classical)
        ],
    }


# --- RSA (FIPS 186-5 section 5, RFC 8017) ------------------------------------


def prime(seed, bits):
    """The first prime from a number that `seed` gives, p - 1 prime to 65537."""
    p = int.from_bytes(shake(256, seed, bits // 8), "big") | 3 << (bits - 2) | 1
    small = [n for n in range(3, 2000, 2) if all(n % d for d in range(3, int(n**0.5) + 1, 2))]
    while (
        p % 65537 == 1
        or any(p % n == 0 for n in small)
        or any(pow(a, p - 1, p) != 1 for a in (2, 3, 5, 7, 11))
    ):
        p += 2
    return p


def shortest(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


class Rsa:
    def __init__(self, label, bits=2048):
        seed = ("scitt-server test vector: " + label).encode()
        p, q = prime(seed + b" p", bits // 2), prime(seed + b" q", bits // 2)
        self.alg, self.n = -37, p * q
        self.d = pow(65537, -1, (p - 1) * (q - 1))
        self.size = (self.n.bit_length() + 7) // 8
        self.cose = {1: 3, -1: shortest(self.n), -2: shortest(65537)}

    def raw(self, encoded):
        return pow(int.from_bytes(encoded, "big"), self.d, self.n).to_bytes(self.size, "big")

    def pss(self, message, salt, name="sha256", mgf="sha256"):
        """EMSA-PSS; the salt is given, so the output is fixed."""
        h = hashlib.new(name, bytes(8) + hashlib.new(name, message).digest() + salt).digest()
        block = bytes(self.size - len(salt) - len(h) - 2) + b"\x01" + salt
        mask = b"".join(hashlib.new(mgf, h + struct.pack(">I", i)).digest() for i in range(self.size // 32))
        masked = bytearray(x ^ y for x, y in zip(block, mask))
        masked[0] &= 0xFF >> (8 * self.size - self.n.bit_length() + 1)
        return self.raw(bytes(masked) + h + b"\xbc")

    def pkcs1(self, message, null=True):
        info = "3031300d060960864801650304020105000420" if null else "302f300b06096086480165030402010420"
        info = bytes.fromhex(info) + sha256(message)
        return self.raw(b"\x00\x01" + b"\xff" * (self.size - len(info) - 3) + b"\x00" + info)

    def sign(self, message):
        return self.pss(message, sha256(b"scitt-server test vector: salt"))


HASHES = {-38: hashes.SHA384(), -39: hashes.SHA512()}


class LongerPss(Rsa):
    """The same key, signing as PS384 or PS512."""

    def __init__(self, key, alg):
        self.__dict__.update(key.__dict__)
        self.alg, self.name = alg, HASHES[alg].name

    def sign(self, message):
        salt = hashlib.new(self.name, b"scitt-server test vector: salt").digest()
        return self.pss(message, salt, self.name, self.name)


class Pkcs1(Rsa):
    """The same key, signing as RS256."""

    def __init__(self, key):
        self.__dict__.update(key.__dict__)
        self.alg = -257

    sign = Rsa.pkcs1


def rsa_vectors():
    pss, small = Rsa("issuer rsa"), Rsa("issuer rsa 1024", 1024)
    old = Pkcs1(pss)
    numbers = rsa.RSAPublicNumbers(65537, pss.n).public_key()
    modulus, exponent = pss.cose[-1], pss.cose[-2]
    good, bad, keys = [], [], []

    def accept(name, note, signer, how, **options):
        s = statement(signer, **options)
        numbers.verify(signer.sign(s["tbs"]), s["tbs"], how, HASHES.get(signer.alg, hashes.SHA256()))
        entry = sha256(s["bytes"])
        good.append({
            "name": name, "note": note, "key": "issuer-rsa", "statement": s["bytes"],
            "protected": s["protected"], "payload": s["payload"], "to_be_signed": s["tbs"],
            "registered_form": s["bytes"], "entry": entry, "leaf": sha256(b"\x00" + entry),
            "hash_only_profile": "pass",
        })

    pss_rule = padding.PSS(padding.MGF1(hashes.SHA256()), 32)
    accept("ps256-kid", "PS256 with a salt of 32 bytes", pss, pss_rule)
    accept("rs256-kid", "RS256", old, padding.PKCS1v15())
    longer = {}
    for alg, size in ((-38, 48), (-39, 64)):
        longer[alg] = LongerPss(pss, alg)
        rule = padding.PSS(padding.MGF1(HASHES[alg]), size)
        accept("ps%d-kid" % (8 * size), "PS%d with a salt of %d bytes" % (8 * size, size), longer[alg], rule)

    def reject(name, error, note, body):
        bad.append({"name": name, "error": error, "note": note, "statement": body})

    ps = statement(pss)

    def signed(signature):
        return sign1(ps["protected"], {}, ps["payload"], signature)

    reject("ps256-signed-as-rs256", "signature", "alg says PS256, the signature is RS256", signed(pss.pkcs1(ps["tbs"])))
    reject("ps256-salt-20", "signature", "PS256 with a salt of 20 bytes", signed(pss.pss(ps["tbs"], bytes(20))))
    reject("ps256-short", "signature", "one byte of the signature is missing", signed(pss.sign(ps["tbs"])[:-1]))
    reject("ps256-long", "signature", "a zero byte before the signature", signed(b"\x00" + pss.sign(ps["tbs"])))
    old_form = statement(old)
    reject("rs256-no-null", "signature", "RS256 whose hash algorithm has no parameters, not even NULL",
           sign1(old_form["protected"], {}, old_form["payload"], pss.pkcs1(old_form["tbs"], null=False)))
    reject("es256-under-rsa", "key", "ES256 under an RSA key", statement(pss, header={1: -7})["bytes"])
    for alg, size in ((-38, 48), (-39, 64)):
        s, number, salt = statement(longer[alg]), 8 * size, bytes(size)
        name = "sha%d" % number
        for case, note, signature in (
            ("salt-32", "a salt of 32 bytes", pss.pss(s["tbs"], bytes(32), name, name)),
            ("mgf-sha256", "MGF1 with SHA-256", pss.pss(s["tbs"], salt, name)),
            ("as-ps256", "the signature is PS256", pss.sign(s["tbs"])),
        ):
            reject("ps%d-%s" % (number, case), "signature", "alg says PS%d: %s" % (number, note),
                   sign1(s["protected"], {}, s["payload"], signature))
    for alg in (-258, -259, -65535):
        reject("alg%d" % alg, "unsupported", "another RSA algorithm of COSE", statement(pss, header={1: alg})["bytes"])

    def key(name, note, value):
        keys.append({"name": name, "error": "key", "note": note, "cose_key": enc(value)})

    key("rsa-1024", "a modulus of 1024 bits", small.cose)
    key("rsa-2047", "a modulus of 2047 bits", {**pss.cose, -1: b"\x7f" + modulus[1:]})
    key("rsa-8200", "a modulus of 8200 bits", {**pss.cose, -1: b"\x80" + bytes(1023) + b"\x01"})
    key("rsa-even-modulus", "an even modulus", {**pss.cose, -1: modulus[:-1] + b"\x00"})
    key("rsa-leading-zero", "the modulus not in its shortest form", {**pss.cose, -1: b"\x00" + modulus})
    key("rsa-exponent-3", "a public exponent under 65537", {**pss.cose, -2: b"\x03"})
    key("rsa-exponent-even", "an even public exponent", {**pss.cose, -2: b"\x01\x00\x02"})
    key("rsa-exponent-34-bits", "a public exponent of 2^33 + 1", {**pss.cose, -2: shortest(2**33 + 1)})
    key("rsa-exponent-long", "a public exponent of 257 bits", {**pss.cose, -2: b"\x01" + bytes(31) + b"\x01"})
    key("rsa-no-exponent", "no public exponent", {k: v for k, v in pss.cose.items() if k != -2})
    key("rsa-private", "a private exponent", {**pss.cose, -3: b"\x01"})
    mine = {"name": "issuer-rsa", "kind": "rsa-2048", "private": shortest(pss.d),
            "cose_key": enc(pss.cose), "kid": thumbprint(pss.cose)}
    return {"accept": good, "reject_key": "issuer-rsa", "reject": bad}, mine, keys


# --- refusals that are easy to miss ------------------------------------------

P_25519 = 2**255 - 19
L_25519 = 2**252 + 27742317777372353535851937790883648493
D_25519 = -121665 * pow(121666, -1, P_25519) % P_25519


def edwards_add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = D_25519 * x1 * x2 * y1 * y2
    return (
        (x1 * y2 + x2 * y1) * pow(1 + t, -1, P_25519) % P_25519,
        (y1 * y2 + x1 * x2) * pow(1 - t, -1, P_25519) % P_25519,
    )


def edwards_point(data):
    """RFC 8032 section 5.1.3, without its two refusals."""
    n = int.from_bytes(data, "little")
    y, sign = n % 2**255 % P_25519, n >> 255
    x2 = (y * y - 1) * pow(D_25519 * y * y + 1, -1, P_25519) % P_25519
    x = pow(x2, (P_25519 + 3) // 8, P_25519)
    if (x * x - x2) % P_25519:
        x = x * pow(2, (P_25519 - 1) // 4, P_25519) % P_25519
    if (x * x - x2) % P_25519:
        return None
    return (P_25519 - x) % P_25519 if x & 1 != sign else x, y


def small_order():
    """The eight points of small order, encoded: multiples of one of order 8."""
    y = 2
    while True:
        point = edwards_point(y.to_bytes(32, "little"))
        y += 1
        if point is None:
            continue
        out, base = (0, 1), (0, 1)
        n, power = L_25519, point
        while n:
            if n & 1:
                base = edwards_add(base, power)
            power, n = edwards_add(power, power), n >> 1
        points = []
        for _ in range(8):
            points.append((out[1] | (out[0] & 1) << 255).to_bytes(32, "little"))
            out = edwards_add(out, base)
        if len(set(points)) == 8:
            return sorted(points)


def refusal_vectors():
    leaf, root_ca = certificates()
    statements, receipts, keys = [], [], []

    names = {id(k): n for n, k in KEYS.items()}

    def name_of(key):
        return names.get(id(key), "issuer-rsa")

    def refuse(name, error, note, body, key=ISSUER_ED, **more):
        statements.append({"name": name, "error": error, "note": note, "key": name_of(key), "statement": body, **more})

    # A receipt is not a statement.
    entry = sha256(STATEMENT)
    tree = LEAVES[:7]
    tree[4] = sha256(b"\x00" + entry)
    top = mth(tree)
    header = enc({1: -7, 4: thumbprint(LOG_P256.cose), 15: {1: LOG_ISS, 2: SUB, 6: IAT + 60}, 395: 1})
    proofs = {396: {-1: [enc([7, 4, path(4, tree)])]}}
    signature = LOG_P256.sign(to_be_signed(header, top))
    refuse("receipt-as-statement", "header", "a receipt with its root put in as the payload",
           sign1(header, proofs, top, signature), LOG_P256)
    refuse("receipt-as-statement-bare", "header", "the same with an empty unprotected header",
           sign1(header, {}, top, signature), LOG_P256)

    # x5t
    def with_hash(x5t, protected_chain=True, chain=leaf):
        extra = {34: x5t, **({33: chain} if protected_chain else {})}
        return statement(ISSUER_P256, header=extra, drop=[4], unprotected=None if protected_chain else {33: chain})["bytes"]

    sha384, sha512 = hashlib.sha384(leaf).digest(), hashlib.sha512(leaf).digest()
    other = hashlib.sha512(root_ca).digest()
    refuse("x5t-sha384-mismatch", "header", "x5t with SHA-384 of another certificate",
           with_hash([-43, hashlib.sha384(root_ca).digest()]), ISSUER_P256)
    refuse("x5t-sha512-mismatch", "header", "x5t with SHA-512 of another certificate", with_hash([-44, other]), ISSUER_P256)
    refuse("x5t-unprotected-chain", "header", "the chain in the unprotected header is not the one x5t names",
           with_hash([-44, other], False), ISSUER_P256)
    refuse("x5t-length", "header", "x5t with SHA-512 and one byte", with_hash([-44, b"\x00"], False), ISSUER_P256)
    refuse("x5t-unknown-hash", "unsupported", "x5t with SHA-512/256 beside a chain",
           with_hash([-17, sha256(leaf)]), ISSUER_P256)

    # Detached payload, headers in the wrong place
    ed = statement(ISSUER_ED)
    ed_sig = ISSUER_ED.sign(ed["tbs"])
    detached = sign1(ed["protected"], {}, None, ed_sig)
    refuse("detached", "header", "the payload taken out: valid only with the payload beside it, and another entry",
           detached, entry=sha256(detached))
    phdr = {1: -19, 4: thumbprint(ISSUER_ED.cose), 15: claims(), 258: -16}
    for label, name, error in ((1, "alg", "header"), (15, "claims", "claims"), (4, "kid", "header")):
        inside = enc({k: v for k, v in phdr.items() if k != label})
        refuse(name + "-unprotected", error, "the header is in the unprotected header only",
               sign1(inside, {label: phdr[label]}, ed["payload"], ISSUER_ED.sign(to_be_signed(inside, ed["payload"]))))
    refuse("crit-unprotected", "critical", "crit in the unprotected header", sign1(ed["protected"], {2: [1]}, ed["payload"], ed_sig))

    # Signatures that a library could take
    p2 = statement(ISSUER_P256)
    p2_sig = ISSUER_P256.sign(p2["tbs"])
    order, zero = P_256.n.to_bytes(32, "big"), bytes(32)
    for name, sig in (
        ("ecdsa-r-0", zero + p2_sig[32:]), ("ecdsa-s-0", p2_sig[:32] + zero), ("ecdsa-both-0", zero * 2),
        ("ecdsa-r-n", order + p2_sig[32:]), ("ecdsa-s-n", p2_sig[:32] + order),
    ):
        refuse(name, "signature", "r or s is not from 1 to n - 1", sign1(p2["protected"], {}, p2["payload"], sig), ISSUER_P256)
    big = (int.from_bytes(ed_sig[32:], "little") + L_25519).to_bytes(32, "little")
    refuse("ed25519-s-plus-l", "signature", "S raised by the order of the group",
           sign1(ed["protected"], {}, ed["payload"], ed_sig[:32] + big))
    pq = statement(ISSUER_65)
    refuse("ml-dsa-context", "signature", "ML-DSA with a context that is not empty",
           sign1(pq["protected"], {}, pq["payload"], ISSUER_65.sign(pq["tbs"], b"context")), ISSUER_65)

    # Receipts
    def receipt(protected, unprotected, key=LOG_P256):
        return sign1(protected, unprotected, None, key.sign(to_be_signed(protected, top)))

    def refuse_receipt(name, error, note, body, key=LOG_P256):
        receipts.append({"name": name, "error": error, "note": note, "key": name_of(key), "receipt": body})

    full = {1: -7, 4: thumbprint(LOG_P256.cose), 15: {1: LOG_ISS, 2: SUB, 6: IAT + 60}, 395: 1}
    for label, name in ((1, "alg"), (395, "vds")):
        inside = enc({k: v for k, v in full.items() if k != label})
        refuse_receipt(name + "-unprotected", "header", "the header is in the unprotected header only",
                       receipt(inside, {**proofs, label: full[label]}))
    refuse_receipt("vdp-protected", "header", "the proofs are in the protected header only",
                   receipt(enc({**full, **proofs}), {}))
    signer = Rsa("issuer rsa")
    inside = enc({**full, 1: -37, 4: thumbprint(signer.cose)})
    refuse_receipt("ps256", "unsupported", "RSA is for statements only", receipt(inside, proofs, signer), signer)

    # Keys
    def key(name, note, value):
        keys.append({"name": name, "error": "key", "note": note, "cose_key": enc(value)})

    points = small_order()
    for i, point in enumerate(points):
        key("ed25519-small-order-%d" % (i + 1), "a point of small order", {1: 1, -1: 6, -2: point})
    key("ed25519-y-not-below-p", "y = p + 1, another form of y = 1", {1: 1, -1: 6, -2: (P_25519 + 1).to_bytes(32, "little")})
    key("ed25519-y-18-over-p", "y = p + 18, the largest form not below p", {1: 1, -1: 6, -2: (2**255 - 1).to_bytes(32, "little")})
    key("ed25519-x-0-signed", "x = 0 with the sign bit", {1: 1, -1: 6, -2: (1 | 1 << 255).to_bytes(32, "little")})
    x, y = ISSUER_P256.cose[-2], ISSUER_P256.cose[-3]
    key("p256-not-on-curve", "one bit of y changed", {**ISSUER_P256.cose, -3: y[:-1] + bytes([y[-1] ^ 1])})
    key("p256-31-and-33", "coordinates of 31 and 33 bytes", {**ISSUER_P256.cose, -2: x[:31], -3: x[31:] + y})
    key("p256-compressed", "y as a sign only", {**ISSUER_P256.cose, -3: True})
    key("p256-private", "a private part", {**ISSUER_P256.cose, -4: b"\x01" * 32})
    key("ed25519-private", "a private part", {**ISSUER_ED.cose, -4: b"\x01" * 32})
    key("ml-dsa-private", "a private part", {**ISSUER_65.cose, -2: bytes(32)})
    key("key-ops-sign", "key_ops allows signing only", {**ISSUER_ED.cose, 4: [1]})
    key("key-ops-empty", "key_ops is empty", {**ISSUER_ED.cose, 4: []})
    key("key-ops-not-array", "key_ops is a number", {**ISSUER_ED.cose, 4: 2})

    # Valid at the SCITT level, with a word of the hash-only profile
    def allowed(name, word, note, s, key):
        return {"name": name, "note": note, "key": name_of(key), "statement": s,
                "hash_only_profile": word}

    accepted = [
        allowed("x5t-sha384", "pass", "x5t with SHA-384 of the certificate", with_hash([-43, sha384]), ISSUER_P256),
        allowed("x5t-binds-unprotected-chain", "unprotected-not-allowed",
                "x5t with SHA-512 of a certificate in the unprotected header", with_hash([-44, sha512], False), ISSUER_P256),
        allowed("x5t-other-hash-alone", "hash-algorithm", "x5t with a hash named by text, no chain",
                statement(ISSUER_P256, header={34: ["other", b"x" * 40]})["bytes"], ISSUER_P256),
    ]
    accepted.append({**allowed("crit-258", "header-not-allowed", "crit names payload-hash-alg",
                               statement(ISSUER_ED, header={2: [258]})["bytes"], ISSUER_ED), "cose_level": "critical"})
    accepted.append({**allowed("crit-alg", "header-not-allowed", "crit names alg",
                               statement(ISSUER_ED, header={2: [1]})["bytes"], ISSUER_ED), "cose_level": "accept"})
    return {"statements_accept": accepted, "statements": statements, "receipts_entry": entry,
            "receipts": receipts}, keys


# --- receipts with the tree of the CCF profile (spec section 5.4) ------------


def ccf_leaf(entry, i):
    """The parts of transaction i: internal hash, evidence, hash of the statement."""
    return [sha256(b"scitt-server test vector transaction %d" % i), "ce:2.%d:%s" % (i, sha256(b"%d" % i).hex()), entry]


def ccf_leaf_hash(leaf):
    internal, evidence, data = leaf
    if isinstance(evidence, str):
        evidence = evidence.encode()
    return sha256(internal + sha256(evidence) + data)


def ccf_root(hashes):
    """MTH of the profile: as in RFC 9162, without the bytes 00 and 01."""
    if len(hashes) == 1:
        return hashes[0]
    k = split(len(hashes))
    return sha256(ccf_root(hashes[:k]) + ccf_root(hashes[k:]))


def ccf_path(m, hashes):
    if len(hashes) == 1:
        return []
    k = split(len(hashes))
    if m < k:
        return ccf_path(m, hashes[:k]) + [[False, ccf_root(hashes[k:])]]
    return ccf_path(m - k, hashes[k:]) + [[True, ccf_root(hashes[:k])]]


def ccf_fold(leaf, steps):
    h = ccf_leaf_hash(leaf)
    for left, other in steps:
        h = sha256(other + h if left else h + other)
    return h


def ccf_vectors(entry):
    good, bad = [], []
    key = LOG_P384

    def log(size, index):
        leaves = [ccf_leaf(sha256(b"other statement %d" % i), i) for i in range(size)]
        leaves[index] = ccf_leaf(entry, index)
        hashes = [ccf_leaf_hash(x) for x in leaves]
        steps = ccf_path(index, hashes)
        assert ccf_fold(leaves[index], steps) == ccf_root(hashes)
        return leaves[index], steps

    def make(proofs, root, *, phdr=None, vdp=None, payload=None, signer=key):
        header = {1: signer.alg, 4: thumbprint(signer.cose), 15: {1: LOG_ISS, 2: SUB, 6: IAT}, 395: 2}
        header.update(phdr or {})
        protected = enc(header)
        return sign1(protected, {396: vdp or {-1: proofs}}, payload, signer.sign(to_be_signed(protected, root)))

    def one(leaf, steps):
        return enc({1: leaf, 2: steps})

    def accept(name, note, receipt, root, key="receipt-p384"):
        good.append({"name": name, "note": note, "key": key, "entry": entry, "receipt": receipt, "root": root})

    def reject(name, error, note, receipt, signed_root=False):
        bad.append({"name": name, "error": error, "note": note, "key": "receipt-p384", "receipt": receipt,
                    "signed_root": signed_root})

    leaf, steps = log(7, 4)
    top = ccf_fold(leaf, steps)
    accept("entry-4-of-7", "siblings on both sides", make([one(leaf, steps)], top), top)
    last, last_steps = log(7, 6)
    accept("entry-6-of-7", "siblings on the left only", make([one(last, last_steps)], ccf_fold(last, last_steps)), ccf_fold(last, last_steps))
    alone, _ = log(1, 0)
    accept("single-entry", "an empty path", make([one(alone, [])], ccf_leaf_hash(alone)), ccf_leaf_hash(alone))
    long, long_steps = [leaf[0], "e" * 1024, entry], steps
    accept("evidence-1024", "evidence of the greatest length", make([one(long, long_steps)], ccf_fold(long, long_steps)), ccf_fold(long, long_steps))
    accept("proof-twice", "two proofs with the same root", make([one(leaf, steps)] * 2, top), top)
    accept("es256", "ES256 in place of ES384", make([one(leaf, steps)], top, signer=LOG_P256), top, "receipt-p256")

    # Each of these is signed over the root that a verifier without the check
    # would compute. Only the check refuses it.
    def malformed(name, note, leaf, steps):
        reject(name, "proof", note, make([one(leaf, steps)], ccf_fold(leaf, steps)), True)

    malformed("path-hash-64", "a path hash of 64 bytes", leaf, [[True, steps[0][1] * 2], *steps[1:]])
    malformed("path-hash-31", "a path hash of 31 bytes", leaf, [[False, steps[0][1][:31]], *steps[1:]])
    malformed("internal-hash-33", "an internal hash of 33 bytes", [leaf[0] + b"\x00", leaf[1], entry], steps)
    malformed("internal-hash-31", "an internal hash of 31 bytes", [leaf[0][:31], leaf[1], entry], steps)
    malformed("evidence-empty", "evidence without a character", [leaf[0], "", entry], steps)
    malformed("evidence-1025", "evidence of 1025 bytes", [leaf[0], "e" * 1025, entry], steps)
    malformed("evidence-bytes", "evidence as a byte string", [leaf[0], leaf[1].encode(), entry], steps)
    other = ccf_leaf(sha256(b"another statement"), 4)
    malformed("other-entry", "the leaf is of another statement", other, steps)

    def odd(name, note, value):
        reject(name, "proof", note, make([enc(value)], top), True)

    odd("proof-extra-key", "a third key in the proof", {1: leaf, 2: steps, 3: 0})
    odd("proof-no-path", "no path in the proof", {1: leaf})
    odd("proof-no-leaf", "no leaf in the proof", {2: steps})
    odd("leaf-of-4", "a leaf of four parts", {1: [*leaf, b""], 2: steps})
    odd("step-of-3", "a path element of three parts", {1: leaf, 2: [[*steps[0], 0], *steps[1:]]})
    odd("side-integer", "the side as 0, not as false", {1: leaf, 2: [[0, steps[0][1]], *steps[1:]]})
    odd("rfc9162-proof", "a proof of the other tree type", [7, 4, [x for _, x in steps]])
    reject("roots-differ", "proof", "a second proof with another root",
           make([one(leaf, steps), one(last, last_steps[:-1])], top), True)
    reject("consistency", "unsupported", "a consistency proof beside the inclusion proof",
           make(None, top, vdp={-1: [one(leaf, steps)], -2: [enc({1: top, 2: [[False, top]]})]}), True)
    reject("no-proofs", "proof", "an empty array of proofs", make([], top))
    reject("attached-root", "header", "the root attached as the payload", make([one(leaf, steps)], top, payload=top), True)
    reject("side-changed", "signature", "one sibling on the other side",
           make([one(leaf, [[not steps[0][0], steps[0][1]], *steps[1:]])], top))
    reject("evidence-changed", "signature", "one character of the evidence changed",
           make([one([leaf[0], "x" + leaf[1][1:], entry], steps)], top))
    reject("signed-as-rfc9162", "signature", "the root computed with the bytes 00 and 01 of RFC 9162",
           make([one(leaf, steps)], mth([sha256(b"\x00" + entry)] * 7)))
    return {"statement": "ed25519-kid in statement.json", "entry": entry, "accept": good, "reject": bad}


# --- policy and keys statements (spec sections 11.2 and 11.3) -----------------


def service_vectors():
    """JSON texts. <name> stands for a COSE key of keys.json, in base64url."""
    row = {"iss": ISS, "algorithms": [-49, -50], "keys": ["<issuer-pq65>"]}
    policy = {
        "type": "policy", "version": 3, "number": 1, "previous": None, "name": LOG_ISS, "origin": ORIGIN,
        "entry_rule": "sha-256-of-cose-sign1-empty-unprotected", "receipt_profile": "RFC9162_SHA256",
        "operator_keys": ["<operator-pq65>"], "hash_algorithms": [-16, -43, -44], "extra_headers": [],
        "limits": {"statement": 49152, "iss": 512, "sub": 256, "certificates": 4}, "issuers": [row],
        "witnesses": "quorum none\n", "receipt_after_quorum": False, "removal": False, "order": "none",
        "runs_until": None,
    }
    line = vkey(ORIGIN, 6, CHECKPOINT_44.public)
    old_line = vkey(ORIGIN, 1, CHECKPOINT.public)

    def receipt_key(name, alg, state="active", **more):
        return {"alg": alg, "key": "<%s>" % name, "state": state, **more}

    first = receipt_key("receipt-pq65", -49)
    keys = {"type": "keys", "version": 1, "number": 1, "previous": None, "name": LOG_ISS, "origin": ORIGIN,
            "receipt_keys": [first], "checkpoint_keys": [line]}
    cases = []

    def case(name, accept, note, base, **change):
        value = {k: v for k, v in {**base, **change}.items() if v != "absent"}
        cases.append({"name": name, "accept": accept, "note": note, "json": json.dumps(value)})

    def with_row(name, accept, note, **change):
        case(name, accept, note, policy, issuers=[{k: v for k, v in {**row, **change}.items() if v != "absent"}])

    case("policy", True, "every member", policy)
    with_row("algorithms-default", True, "no algorithms in the row: -49 and -50", algorithms="absent")
    with_row("algorithms-classical", True, "a classical issuer, visible in the log", algorithms=[-7], keys=["<issuer-p256>"])
    with_row("algorithms-both", True, "an issuer on the way from ES256 to ML-DSA", algorithms=[-7, -49],
             keys=["<issuer-p256>", "<issuer-pq65>"])
    with_row("algorithms-empty", False, "an empty list", algorithms=[])
    with_row("algorithms-twice", False, "a number twice", algorithms=[-49, -49])
    with_row("algorithms-eddsa", False, "-8 is not for writing", algorithms=[-8], keys=["<issuer-ed25519>"])
    with_row("algorithms-unknown", False, "a number outside section 3.5", algorithms=[-49, -999])
    with_row("key-without-algorithm", False, "an ES256 key in a row without a classical number", keys=["<issuer-p256>"])
    case("operator-key-classical", False, "an ES256 operator key", policy, operator_keys=["<issuer-p256>"])
    case("operator-key-mixed", False, "one of two operator keys is classical", policy,
         operator_keys=["<operator-pq65>", "<issuer-p256>"])
    case("operator-key-none", False, "no operator key", policy, operator_keys=[])
    case("global-algorithms", False, "the member of version 1", policy, algorithms=[-49])
    case("version-1", False, "version 1", policy, version=1)
    no_rules = {"version": 2, "entry_rule": "absent", "receipt_profile": "absent"}
    case("version-2", True, "version 2, of 0.1.0-alpha.3: without entry_rule and receipt_profile", policy, **no_rules)
    case("version-2-with-rules", False, "version 2 does not have these members", policy, version=2)
    case("version-4", False, "a version that is not known", policy, version=4)
    case("entry-rule-missing", False, "no entry_rule", policy, entry_rule="absent")
    case("entry-rule-unknown", False, "another entry_rule", policy, entry_rule="sha-256")
    case("receipt-profile-missing", False, "no receipt_profile", policy, receipt_profile="absent")
    case("receipt-profile-unknown", False, "another receipt_profile", policy, receipt_profile="CCF_LEDGER_SHA256")
    case("removal", True, "removal announced in the first policy", policy, removal=True)
    case("runs-until", True, "a date", policy, runs_until="2028-02-29")
    for name, date in [("words", "next year"), ("empty", ""), ("time", "2028-02-29T00:00:00Z"),
                       ("short", "2028-2-29"), ("other-order", "29-02-2028"), ("no-leap-year", "2027-02-29"),
                       ("month-13", "2028-13-01"), ("day-0", "2028-01-00")]:
        case("runs-until-" + name, False, "no day in the form YYYY-MM-DD", policy, runs_until=date)
    case("own-name", False, "an issuer with the name of the log", policy, issuers=[{**row, "iss": LOG_ISS}])
    case("issuer-twice", False, "two rows for one issuer", policy, issuers=[row, row])
    case("keys", True, "ML-DSA for receipts and checkpoints", keys)
    case("keys-classical-second", True, "ES256 after ML-DSA", keys, receipt_keys=[first, receipt_key("receipt-p256", -7)])
    case("keys-both-checkpoint-lines", True, "an Ed25519 key line beside the ML-DSA one", keys, checkpoint_keys=[line, old_line])
    case("keys-first-classical", False, "ES256 before ML-DSA", keys, receipt_keys=[receipt_key("receipt-p256", -7), first])
    case("keys-retired-first", False, "the first ACTIVE key is classical", keys,
         receipt_keys=[receipt_key("receipt-pq65", -49, "retired"), receipt_key("receipt-p256", -7)])
    case("keys-none-active", False, "no active key", keys, receipt_keys=[receipt_key("receipt-pq65", -49, "retired")])
    case("keys-alg-of-other-key", False, "-7 for an ML-DSA key", keys, receipt_keys=[receipt_key("receipt-pq65", -7)])
    case("keys-withdrawn-no-reason", False, "withdrawn without time and reason", keys,
         receipt_keys=[first, receipt_key("receipt-pq87", -50, "withdrawn")])
    case("keys-reason-not-withdrawn", False, "a reason for an active key", keys,
         receipt_keys=[receipt_key("receipt-pq65", -49, at=IAT, reason="x")])
    case("checkpoint-key-classical-only", False, "Ed25519 alone", keys, checkpoint_keys=[old_line])
    case("checkpoint-key-other-name", False, "a key line with another name", keys,
         checkpoint_keys=[vkey("other.example", 6, CHECKPOINT_44.public)])
    entry = sha256(b"scitt-server test vector: the keys statement before").hex()
    transitions = []

    def change(name, accept, note, before, after, lines=([line], [line])):
        old = {**keys, "receipt_keys": before, "checkpoint_keys": lines[0]}
        new = {**keys, "number": 2, "previous": entry, "receipt_keys": after, "checkpoint_keys": lines[1]}
        transitions.append({"name": name, "accept": accept, "note": note, "before": json.dumps(old),
                            "before_entry": entry, "after": json.dumps(new)})

    gone, doubt = "retired", {"at": IAT, "reason": "copied by a stranger"}
    pq, new_pq = "receipt-pq65", "receipt-pq87"
    old = receipt_key("receipt-p256", -7)
    change("rotate", True, "a new key first, the old one retired", [first],
           [receipt_key(new_pq, -50), receipt_key(pq, -49, gone)])
    change("add-classical", True, "an ES256 key added at the end", [first], [first, old])
    change("retire-classical", True, "the ES256 key retired", [first, old], [first, receipt_key("receipt-p256", -7, gone)])
    change("withdraw", True, "the key withdrawn, a new one first", [first],
           [receipt_key(new_pq, -50), receipt_key(pq, -49, "withdrawn", **doubt)])
    change("withdraw-retired", True, "a retired key withdrawn later", [receipt_key(new_pq, -50), receipt_key(pq, -49, gone)],
           [receipt_key(new_pq, -50), receipt_key(pq, -49, "withdrawn", **doubt)])
    change("add-ed25519-line", True, "a second checkpoint key line", [first], [first], ([line], [line, old_line]))
    change("drop-ed25519-line", True, "the second line dropped", [first], [first], ([line, old_line], [line]))
    change("key-left-out", False, "the old key is missing", [first], [receipt_key(new_pq, -50)])
    change("retired-again-active", False, "a retired key active again", [receipt_key(new_pq, -50), receipt_key(pq, -49, gone)],
           [receipt_key(new_pq, -50), first])
    change("withdrawn-again-active", False, "a withdrawn key active again",
           [receipt_key(new_pq, -50), receipt_key(pq, -49, "withdrawn", **doubt)], [receipt_key(new_pq, -50), first])
    change("withdrawn-to-retired", False, "a withdrawn key only retired",
           [receipt_key(new_pq, -50), receipt_key(pq, -49, "withdrawn", **doubt)],
           [receipt_key(new_pq, -50), receipt_key(pq, -49, gone)])
    change("reason-changed", False, "another reason for a withdrawn key",
           [receipt_key(new_pq, -50), receipt_key(pq, -49, "withdrawn", **doubt)],
           [receipt_key(new_pq, -50), receipt_key(pq, -49, "withdrawn", at=IAT, reason="lost")])
    change("key-twice", False, "one key in two places", [first], [first, receipt_key(pq, -49, gone)])
    change("other-checkpoint-key", False, "another ML-DSA checkpoint key", [first], [first],
           ([line], [vkey(ORIGIN, 6, WITNESS_44.public)]))
    change("checkpoint-key-gone", False, "no ML-DSA checkpoint key any more", [first], [first], ([line, old_line], [old_line]))
    transitions.append({**transitions[0], "name": "wrong-number", "accept": False, "note": "number 3 after 1",
                        "after": transitions[0]["after"].replace('"number": 2', '"number": 3')})
    transitions.append({**transitions[0], "name": "wrong-previous", "accept": False, "note": "previous names another entry",
                        "after": transitions[0]["after"].replace(entry, sha256(b"x").hex())})
    policy_transitions = []
    for name, accept, note, first_says, then_says in [
        ("same", True, "nothing changed", False, False),
        ("removal-stays", True, "announced in both", True, True),
        ("removal-off", True, "turned off for good", True, False),
        ("removal-on-later", False, "not announced from entry 0 on", False, True),
    ]:
        policy_transitions.append({
            "name": name, "accept": accept, "note": note, "before": json.dumps({**policy, "removal": first_says}),
            "before_entry": entry,
            "after": json.dumps({**policy, "number": 2, "previous": entry, "removal": then_says})})
    version_2 = {k: v for k, v in {**policy, "version": 2}.items() if k not in ("entry_rule", "receipt_profile")}
    for name, accept, note, before, after in [
        ("version-2-to-3", True, "the rules are named from now on", version_2, policy),
        ("version-3-to-2", False, "the rules are no longer named", policy, version_2),
    ]:
        policy_transitions.append({
            "name": name, "accept": accept, "note": note, "before": json.dumps(before), "before_entry": entry,
            "after": json.dumps({**after, "number": 2, "previous": entry})})
    whole = json.dumps(policy)
    cases.append({"name": "member-twice", "accept": False, "note": "a member twice",
                  "json": '{"type": "policy", ' + whole[1:]})
    case("member-unknown", False, "a member that is not in the table", policy, colour="blue")
    case("member-missing", False, "no origin", policy, origin="absent")
    return {"cases": cases, "transitions": transitions, "policy_transitions": policy_transitions}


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


def run_client(name, client, options, events):
    now, steps = 0, [{"at": 0, "event": "start", "action": client.start(0)}]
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
    return {"name": name, "options": options, "steps": steps}


class AlgorithmClient(Client):
    """The client of LIB-616 to LIB-619: a location, and an algorithm wanted.

    `known` gives the `alg` of each receipt that the runs use.
    """

    def __init__(self, resume, alg, known):
        super().__init__(resume=resume)
        self.alg, self.known = alg, known

    def send(self):
        action = super().send()
        base, _, query = self.location.partition("?")
        parts = [p for p in query.split("&") if p and p.split("=")[0] != "alg"]
        return {**action, "url": base + "?" + "&".join([*parts, "alg=%d" % self.alg])}

    def receipt(self, headers, body):
        end = super().receipt(headers, body)
        if end["end"] != "registered":
            return end
        if body not in self.known:
            return self.end("protocol", reason="not-a-receipt")
        if self.known[body] != self.alg:
            return self.end("not-available", receipt=body, alg=self.known[body])
        return end

    def response(self, now, status, headers, body):
        action = super().response(now, status, headers, body)
        if action.get("end") == "failed":
            action["end"] = "not-available"
        return action


def client_algorithm_vectors(receipts):
    known = {r["receipt"].hex(): alg for r, alg in receipts}
    first, second, other_tree = known
    assert first.startswith("d28458")
    loose = "d2845900" + first[6:]  # the length of the protected header in a longer form
    there = BASE + "/entries/ab"
    out = []

    def run(name, *events, alg=known[second], location=there):
        out.append(run_client(name, AlgorithmClient(location, alg, known), {"resume": location, "alg": alg}, events))

    run("given", (200, {}, second))
    run("ignored", (200, {}, first))
    run("no-such-key", (404, {}))
    run("refused", (400, {}))
    run("query-kept", (200, {}, second), location=there + "?log=1")
    run("alg-replaced", (200, {}, second), location=there + "?alg=-7&log=1")
    run("still-running", (204, {}), (200, {}, second))
    run("busy", (429, {"retry-after": "1"}), (200, {}, second))
    run("unreadable", (200, {}, "d284"))
    run("not-strict", (200, {}, loose))
    run("other-tree", (200, {}, other_tree), alg=-7)
    return {"start_unix_time": START_UNIX, "defaults": {"base": BASE, "deadline": 60000, "jitter": 255}, "cases": out}


def client_vectors():
    out = []
    receipt, there = "d284", {"location": "/entries/ab"}

    def run(name, *events, **options):
        out.append(run_client(name, Client(**options), options, events))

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


# --- a list of files (docs/spec.md, section 24) ------------------------------


LIST_TYPE = "text/plain; scitt-list=1"
LIST_NAMES = ["a", "x" * 1024, "a call with spaces.vcon", "Gespr\u00e4ch.vcon", "Gespra\u0308ch.vcon",
              "../../etc/passwd", "7f3a9c", "\"quoted\\name\"", "\u901a\u8a71.vcon"]


def list_file(n):
    return b"scitt-server list file %d" % n


def list_line(n, name=None, random=None, algorithm="sha256", digest=None):
    random = random or sha256(b"scitt-server list vector %d" % n).hex()
    return "%s %s %s %s" % (random, algorithm, digest or sha256(list_file(n)).hex(), name or LIST_NAMES[n])


def list_leaves(lines):
    return [bytes.fromhex(line[8:]) if line.startswith("removed ") else sha256(b"\x00" + line.encode()) for line in lines]


def list_head(leaves):
    return "scitt-list/1\n%d\n%s\n" % (len(leaves), mth(leaves).hex())


def base64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def list_vectors():
    lines = [list_line(n) for n in range(9)]
    seven = lines[:7]
    leaves = list_leaves(seven)
    payload = sha256(list_head(leaves).encode())
    subject = "urn:example:calls:7f3a9c/42"

    def signed(key=ISSUER_ED, sub=subject, drop=(), content=LIST_TYPE, algorithm=-16, payload=payload):
        return statement(key, header={15: claims(set={2: sub}, drop=drop), 258: algorithm, 259: content}, payload=payload)

    def member(n, of=leaves, line=None, **over):
        out = {"format": "scitt-list-proof/1", "line": line or seven[n], "size": len(of), "place": n,
               "path": [h.hex() for h in path(n, of)], "statement": base64url(signed()["bytes"])}
        out.update(over)
        return out

    def text(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n"

    lists = [
        {"size": n, "lines": lines[:n], "leaves": list_leaves(lines[:n]), "root": mth(list_leaves(lines[:n])),
         "head": list_head(list_leaves(lines[:n])), "payload": sha256(list_head(list_leaves(lines[:n])).encode()),
         "paths": [path(m, list_leaves(lines[:n])) for m in range(n)]}
        for n in (0, 1, 2, 3, 4, 5, 7, 8, 9)
    ]

    removed = []
    for places in ([0], [3], [6], [0, 3, 6], list(range(7))):
        left = ["removed " + leaves[n].hex() if n in places else line for n, line in enumerate(seven)]
        assert list_leaves(left) == leaves
        removed.append({"places": places, "lines": left})

    # A proof with a statement and a receipt under ML-DSA-65.
    whole = signed(ISSUER_65)
    entry = sha256(sign1(whole["protected"], {}, payload, whole["bytes"][-3309:]))
    assert whole["bytes"] == sign1(whole["protected"], {}, payload, whole["bytes"][-3309:])
    tree = LEAVES[:7]
    tree[4] = sha256(b"\x00" + entry)
    header = enc({1: LOG_65.alg, 4: thumbprint(LOG_65.cose), 15: {1: LOG_ISS, 2: subject, 6: IAT + 60}, 395: 1})
    receipt = sign1(header, {396: {-1: [enc([7, 4, path(4, tree)])]}}, None, LOG_65.sign(to_be_signed(header, mth(tree))))
    transparent = sign1(whole["protected"], {394: [receipt]}, payload, whole["bytes"][-3309:])

    bad_lists = []

    def bad_list(name, line, error, data):
        bad_lists.append({"name": name, "line": line, "error": error, "list": data.encode() if isinstance(data, str) else data})

    def second(name, error, line):
        bad_list(name, 2, error, lines[0].encode() + b"\n" + (line.encode() if isinstance(line, str) else line) + b"\n")

    random, digest = lines[1].split(" ")[0], sha256(list_file(1)).hex()
    second("cr-lf", "note", list_line(1, "b") + "\r")
    second("tab", "note", list_line(1, "a\tb"))
    second("tab-between", "note", list_line(1, "b").replace(" sha256", "\tsha256"))
    second("nul", "note", list_line(1, "a\0b"))
    second("delete", "note", list_line(1, "a\x7fb"))
    second("next-line", "note", list_line(1, "a\u0085b"))
    second("last-c1-control", "note", list_line(1, "a\u009fb"))
    second("line-separator", "note", list_line(1, "a\u2028b"))
    second("paragraph-separator", "note", list_line(1, "a\u2029b"))
    second("space-at-the-start", "note", list_line(1, " b"))
    second("space-at-the-end", "note", list_line(1, "b "))
    second("no-name", "note", list_line(1, "b")[:-1])
    second("no-name-and-no-space", "note", list_line(1, "b")[:-2])
    second("name-too-long", "note", list_line(1, "x" * 1025))
    second("not-utf-8", "note", list_line(1, "b").encode() + b"\xff")
    second("surrogate", "note", list_line(1, "b").encode() + b"\xed\xa0\x80")
    second("empty-line", "note", "")
    second("space-before-the-line", "note", " " + list_line(1))
    second("random-in-capitals", "note", list_line(1, random=random.upper()))
    second("random-with-63-digits", "note", list_line(1, random=random[1:]))
    second("random-with-65-digits", "note", list_line(1, random="0" + random))
    second("random-of-zeros", "note", list_line(1, random="0" * 64))
    second("digest-in-capitals", "note", list_line(1, digest=digest.upper()))
    second("digest-with-62-digits", "note", list_line(1, digest=digest[2:]))
    second("algorithm-in-capitals", "unsupported", list_line(1, algorithm="SHA256"))
    second("sha-512", "unsupported", list_line(1, algorithm="sha512"))
    second("md5", "unsupported", list_line(1, algorithm="md5"))
    second("same-name", "note", list_line(1, "a"))
    second("same-random-number", "note", list_line(1, random=lines[0].split(" ")[0]))
    second("removed-in-capitals", "note", "removed " + leaves[1].hex().upper())
    second("removed-with-63-digits", "note", "removed " + leaves[1].hex()[1:])
    second("removed-with-a-name", "note", "removed " + leaves[1].hex() + " a")
    second("removed-without-a-hash", "note", "removed")
    bad_list("byte-order-mark", 1, "note", b"\xef\xbb\xbf" + lines[0].encode() + b"\n")
    bad_list("no-last-lf", 2, "note", lines[0] + "\n" + lines[2])
    bad_list("only-lf", 1, "note", "\n")

    bad_proofs = []

    def bad_proof(name, error, value):
        if isinstance(value, dict):
            value = text(value)
        bad_proofs.append({"name": name, "error": error, "proof": value.encode("utf-8") if isinstance(value, str) else value})

    good = text(member(2))
    fields = json.loads(good)
    bad_proof("another-format", "unsupported", member(2, format="scitt-list-proof/2"))
    bad_proof("unknown-member", "note", member(2, more=1))
    for name in fields:
        bad_proof("without-" + name, "note", {k: v for k, v in fields.items() if k != name})
    bad_proof("member-twice", "note", good.replace('"size":7', '"size":7,"size":7'))
    bad_proof("array", "note", text(list(fields.values())))
    bad_proof("byte-order-mark", "note", b"\xef\xbb\xbf" + good.encode())
    bad_proof("two-lf", "note", good + "\n")
    bad_proof("cr-lf", "note", good[:-1] + "\r\n")
    bad_proof("space-after", "note", good[:-1] + " ")
    bad_proof("second-object", "note", good[:-1] + "{}")
    bad_proof("not-utf-8", "note", good.encode().replace(b"spaces", b"spac\xff"))
    bad_proof("empty", "note", "")
    for name, number in (("fraction", "7.0"), ("exponent", "7e0"), ("negative", "-7"), ("leading-zero", "07"), ("as-text", '"7"'), ("null", "null"), ("plus", "+7"), ("huge", "9" * 40)):
        bad_proof("size-" + name, "note", good.replace('"size":7', '"size":' + number))
    bad_proof("place-fraction", "note", good.replace('"place":2', '"place":2.0'))
    bad_proof("place-negative-zero", "note", text(member(0)).replace('"place":0', '"place":-0'))
    bad_proof("size-0", "proof", member(2, size=0, place=0, path=[]))
    bad_proof("size-over-the-limit", "limit", member(2, size=1048577, path=["00" * 32] * 20))
    bad_proof("place-is-the-size", "proof", member(2, place=7))
    bad_proof("place-over-the-size", "proof", member(2, place=8))
    bad_proof("path-too-short", "proof", member(2, path=fields["path"][:-1]))
    bad_proof("path-too-long", "proof", member(2, path=fields["path"] + ["00" * 32]))
    bad_proof("path-of-21", "proof", member(2, size=1048576, path=["00" * 32] * 21))
    bad_proof("path-of-the-last", "proof", member(6, path=fields["path"]))
    bad_proof("hash-with-63-digits", "note", member(2, path=[fields["path"][0][1:]] + fields["path"][1:]))
    bad_proof("hash-in-capitals", "note", member(2, path=[fields["path"][0].upper()] + fields["path"][1:]))
    bad_proof("hash-as-number", "note", member(2, path=[1, 2, 3]))
    bad_proof("path-as-text", "note", member(2, path=fields["path"][0]))
    bad_proof("line-with-nul", "note", member(2, line=seven[2] + "\0"))
    bad_proof("line-with-lf", "note", member(2, line=seven[2] + "\n"))
    bad_proof("line-with-a-lone-surrogate", "note", good.replace("spaces", "\\ud800"))
    bad_proof("line-removed", "note", member(2, line="removed " + leaves[2].hex()))
    bad_proof("line-is-an-inner-node", "note", member(0, line=(leaves[0] + leaves[1]).hex(), path=fields["path"][:2]))
    bad_proof("line-sha-512", "unsupported", member(2, line=list_line(2, algorithm="sha512")))
    bad_proof("statement-with-padding", "note", member(2, statement=base64.urlsafe_b64encode(b"1234").decode()))
    bad_proof("statement-with-bits-at-its-end", "note", member(2, statement="0oR"))
    bad_proof("statement-in-base64", "note", member(2, statement="+/+/"))
    bad_proof("statement-with-a-line-end", "note", member(2, statement=fields["statement"][:4] + "\n" + fields["statement"][4:]))

    # Read without a fault, and refused with the file and the statement.
    wrong = []

    def refuse(name, error, proof_, n=2):
        wrong.append({"name": name, "error": error, "file": list_file(n), "proof": text(proof_).encode()})

    def by(**change):
        return member(2, statement=base64url(signed(**change)["bytes"]))

    refuse("another-file", "proof", member(2), 3)
    refuse("path-of-another-line", "proof", member(2, path=[h.hex() for h in path(3, leaves)]))
    refuse("another-place", "proof", member(2, place=3))
    refuse("another-size", "proof", member(2, size=8))
    refuse("another-list", "proof", member(2, of=list_leaves(lines[:5])))
    refuse("another-name", "proof", member(2, line=list_line(2, "b")))
    refuse("head-as-a-file", "header", by(content="text/plain"))
    refuse("no-content-type", "header", member(2, statement=base64url(statement(
        ISSUER_ED, header={15: claims(set={2: subject})}, drop=(259,), payload=payload)["bytes"])))
    refuse("content-type-as-a-number", "header", by(content=0))
    for name, content in (("capitals", "Text/Plain; scitt-list=1"), ("no-space", "text/plain;scitt-list=1"), ("two-spaces", "text/plain;  scitt-list=1"),
                          ("quotes", 'text/plain; scitt-list="1"'), ("space-at-the-end", LIST_TYPE + " "), ("charset", "text/plain; charset=utf-8; scitt-list=1"),
                          ("version-2", "text/plain; scitt-list=2")):
        refuse("content-type-" + name, "header", by(content=content))
    refuse("head-under-sha-512", "unsupported", by(algorithm=-44, payload=hashlib.sha512(list_head(leaves).encode()).digest()))
    refuse("head-with-a-leading-zero", "proof", by(payload=sha256(list_head(leaves).replace("\n7\n", "\n07\n").encode())))
    refuse("head-with-a-plus", "proof", by(payload=sha256(list_head(leaves).replace("\n7\n", "\n+7\n").encode())))
    refuse("head-with-cr-lf", "proof", by(payload=sha256(list_head(leaves).replace("\n", "\r\n").encode())))
    refuse("no-time", "claims", by(drop=(6,)))
    for name, sub in (("no-number", "urn:example:calls"), ("number-0", "urn:example:calls/0"), ("number-with-a-zero", "urn:example:calls/01"),
                      ("number-with-a-plus", "urn:example:calls/+1"), ("slash-at-the-end", "urn:example:calls/"), ("no-series", "/1"),
                      ("number-over-the-limit", "urn:example:calls/9223372036854775808")):
        refuse("subject-" + name, "claims", by(sub=sub))

    return {
        "rule": "the random number of line n is the SHA-256 of 'scitt-server list vector <n>', and its file is the text 'scitt-server list file <n>'",
        "content_type": LIST_TYPE,
        "lists": lists,
        "removed_from_7": removed,
        "accept": [
            {"name": "ml-dsa-65-with-receipt", "key": "issuer-pq65", "service_key": "receipt-pq65", "entry": entry, "file": list_file(2),
             "series": "urn:example:calls:7f3a9c", "number": 42, "place": 2, "size": 7, "proof": text(member(2, statement=base64url(transparent))).encode()},
            {"name": "slash-in-the-series", "key": "issuer-ed25519", "file": list_file(0),
             "series": "a/1", "number": 2, "place": 0, "size": 7, "proof": text(member(0, statement=base64url(signed(sub="a/1/2")["bytes"]))).encode()},
            {"name": "one-line", "key": "issuer-ed25519", "file": list_file(0),
             "series": "urn:example:calls:7f3a9c", "number": 42, "place": 0, "size": 1,
             "proof": text(member(0, of=leaves[:1], statement=base64url(signed(payload=lists[1]["payload"])["bytes"]))).encode()},
            {"name": "no-lf-at-the-end", "key": "issuer-ed25519", "file": list_file(6),
             "series": "urn:example:calls:7f3a9c", "number": 42, "place": 6, "size": 7, "proof": text(member(6))[:-1].encode()},
        ],
        "reject_lists": bad_lists,
        "reject_proofs": bad_proofs,
        "reject_with_statement": wrong,
    }


def main():
    rsa_cases, rsa_key, refused_rsa = rsa_vectors()
    refusals, refused = refusal_vectors()
    write("keys.json", {
        "warning": "Test keys. Derived from public labels: never use them.",
        "keys": [
            {"name": n, "kind": n.split("-", 1)[1].replace("pq", "ml-dsa-"), "private": k.seed,
             "cose_key": enc(k.cose), "kid": thumbprint(k.cose)}
            for n, k in KEYS.items()
        ],
        "rsa_keys": [rsa_key],
        "reject": refused + refused_rsa,
    })
    write("statement.json", statement_vectors())
    write("rsa.json", rsa_cases)
    write("refusals.json", refusals)
    write("tree.json", tree_vectors())
    write("list.json", list_vectors())
    receipts = receipt_vectors(sha256(STATEMENT))
    write("receipt.json", receipts)
    write("ccf.json", ccf_vectors(sha256(STATEMENT)))
    write("service.json", service_vectors())
    write("witness.json", witness_vectors())
    write("client.json", client_vectors())
    two = [next(r for r in receipts["accept"] if r["name"] == name) for name in ("es256", "ed25519")]
    other = next(r for r in receipts["reject"] if r["name"] == "unknown-vds")
    write("client-algorithm.json", client_algorithm_vectors([(two[0], -7), (two[1], -19), (other, -7)]))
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
