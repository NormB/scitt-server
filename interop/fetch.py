#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Fetches the test vectors of other projects into interop/vectors.

    python3 -I interop/fetch.py
    cargo test --manifest-path interop/Cargo.toml

Each source is pinned to a commit, and the digest below is over the names and
contents of all files taken from it. The files are not part of this
repository: they have licenses of their own (see each entry).

To move to another commit, change it and run with --print, which shows the new
digest. Read what changed first.
"""

import hashlib
import io
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path, PurePosixPath

VECTORS = Path(__file__).resolve().parent / "vectors"
GITHUB = "https://codeload.github.com/{}/tar.gz/{}"

# Name, where from, commit, folders or files taken, digest.
SOURCES = [
    # Apache-2.0
    (
        "scitt-cose",
        "action-state-group/scitt-cose",
        "9131dcfa2f730938478a2604248dd1fe17c59d75",
        ["test-vectors/v1", "test-vectors/receipt-v1", "test-vectors/cll-receipt", "test-vectors/statement-encoding"],
        "50dd63c3d4007753d4a115323b31903f37e7f9a23b9c68cbf9ac9cfc1dcf191a",
    ),
    # Apache-2.0
    (
        "merkle",
        "transparency-dev/merkle",
        "6287513ca898db91fa5e4b151c7a4622714dac2c",
        ["testdata/inclusion", "testdata/consistency"],
        "016ce910dbbe881a7271d3a52468356d25ec46ed54b32f13acd8d6026ac6259d",
    ),
    # MIT
    (
        "statement-identification",
        "b7n0de/proofbundle",
        "1e9be69b8312c97dab0e349c4bf190f71a532f1e",
        ["interop/scitt-statement-identification-04/cases"],
        "c31f12d1dec620657882a3f9da68156671e7812fbd4da340c672c8bf7b006b5a",
    ),
    # Apache-2.0
    (
        "wycheproof",
        "C2SP/wycheproof",
        "cb2308fa39a7451e03405ef4796d62dc9924d82d",
        [
            "testvectors_v1/ed25519_test.json",
            "testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json",
            "testvectors_v1/ecdsa_secp384r1_sha384_p1363_test.json",
            "testvectors_v1/mldsa_65_verify_test.json",
            "testvectors_v1/mldsa_87_verify_test.json",
            "testvectors_v1/rsa_pss_2048_sha256_mgf1_32_test.json",
            "testvectors_v1/rsa_pss_3072_sha256_mgf1_32_test.json",
            "testvectors_v1/rsa_pss_4096_sha256_mgf1_32_test.json",
            "testvectors_v1/rsa_signature_2048_sha256_test.json",
            "testvectors_v1/rsa_signature_3072_sha256_test.json",
            "testvectors_v1/rsa_signature_4096_sha256_test.json",
            "testvectors_v1/rsa_signature_8192_sha256_test.json",
        ],
        "29d2d81cb58d2eeaca5cfeab97b7e583928043e0419b74dad9c203a4f59d8a73",
    ),
    # Code components: Revised BSD License of the IETF Trust
    (
        "rfc9964",
        "https://www.rfc-editor.org/rfc/rfc9964.txt",
        None,
        ["rfc9964.txt"],
        "3defdffb049c6d547bed49eb10efa258d0dfe6af24568493a61a3a18004113d8",
    ),
]


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "scitt-server interop tests"})
    with urllib.request.urlopen(request, timeout=120) as answer:
        return answer.read()


def files_of(where, commit, wanted):
    """The wanted files of one source, by their names there."""
    if commit is None:
        return {wanted[0]: download(where)}
    found = {}
    with tarfile.open(fileobj=io.BytesIO(download(GITHUB.format(where, commit))), mode="r:gz") as archive:
        for member in archive:
            # The first folder is named after the repository and the commit.
            name = PurePosixPath(*PurePosixPath(member.name).parts[1:])
            if member.isfile() and any(name.is_relative_to(part) for part in wanted):
                if ".." in name.parts:
                    sys.exit(f"fetch: a name leaves its folder: {name}")
                found[str(name)] = archive.extractfile(member).read()
    return found


def digest_of(files):
    lines = (f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files))
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def main():
    show = sys.argv[1:] == ["--print"]
    for name, where, commit, wanted, digest in SOURCES:
        folder = VECTORS / name
        mark = folder / ".digest"
        if not show and mark.is_file() and mark.read_text(encoding="utf-8") == digest:
            print(f"fetch: {name}: here already")
            continue
        files = files_of(where, commit, wanted)
        got = digest_of(files)
        if show:
            print(f"{name}: {len(files)} files, {got}")
        elif got != digest:
            sys.exit(f"fetch: {name}: the files are not the pinned ones: {got}")
        shutil.rmtree(folder, ignore_errors=True)
        for path, content in files.items():
            target = folder / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
        mark.write_text(got, encoding="utf-8")
        print(f"fetch: {name}: {len(files)} files")


if __name__ == "__main__":
    main()
