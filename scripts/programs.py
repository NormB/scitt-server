# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Builds the programs of a release (RELEASING.md).

  programs.py build CRATE     the archive and the SBOM of scitt-server or
                              scitt-client for this machine, in
                              target/programs/release. For scitt-server also what the image needs, in target/programs/image
  programs.py image [ARCH...]
                              the container image from target/programs/image, as
                              the OCI archive target/programs/image.tar. ARCH is
                              amd64 or arm64; without one, both

The program is static, with musl, and is compiled in a pinned container without a
network, so it needs docker beside cargo. It runs on Linux only.
scripts/try-programs.sh tests the results.
"""

import datetime
import gzip
import hashlib
import io
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORK = ROOT / "target" / "programs"
CRATES = ("scitt-server", "scitt-client")

# The version has to be that of rust-toolchain.toml: change both together.
RUST = "1.99.1"
RUST_IMAGE = f"rust:{RUST}-alpine@sha256:44819b27be4c97b0e4d7203bd2e02c4820f97700211b6a37fb4c246a2de59383"
# 0.35.2. The builder of the image; nothing of it is in the image.
BUILDKIT = "moby/buildkit@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}
PLATFORMS = {"amd64": "linux/amd64", "arm64": "linux/arm64"}
# What macOS calls its machines, and what Rust calls them.
MACS = {"arm64": "aarch64", "x86_64": "x86_64"}
# The oldest macOS that the program runs on: the first one on Apple silicon.
MACOS = "11.0"

# Where a crate has the license file that is not at its top or not in it. The two are of
# one project with one license.
LICENSE_ELSEWHERE = {
    "libmimalloc-sys": ("libmimalloc-sys", "mimalloc"),
    "mimalloc": ("libmimalloc-sys", "mimalloc"),
}
LICENSE_FILE = re.compile(r"(licen[cs]e|copying|copyright|notice|unlicense)", re.I)


class Refused(Exception):
    """The build cannot go on."""


def run(*command, **options):
    return subprocess.run([str(word) for word in command], cwd=ROOT, check=True, **options)


def output(*command, **options):
    return run(*command, stdout=subprocess.PIPE, **options).stdout.decode()


def target_of(system, machine):
    if system == "Linux" and machine in ARCHES:
        return f"{machine}-unknown-linux-musl"
    if system == "Darwin" and machine in MACS:
        return f"{MACS[machine]}-apple-darwin"
    raise Refused(f"there is no release for {system} on {machine}")


def parse_tree(text):
    """The packages and what each needs, from `cargo tree --prefix depth` with
    the format |name version|license|repository. The program itself is first."""
    packages, needs, path = {}, {}, []
    for line in filter(None, text.splitlines()):
        depth, package, terms, _ = line.split("|")
        name, version = package.split()[:2]
        key = (name, version.removeprefix("v"))
        packages.setdefault(key, terms.replace("/", " OR "))
        needs.setdefault(key, set())
        del path[int(depth):]
        if path:
            needs[path[-1]].add(key)
        path.append(key)
    return packages, needs


def sbom(packages, needs, checksums, target, time):
    """A CycloneDX document. The tools that read Cargo's metadata also name the
    crates of features that are off, such as OpenSSL; `cargo tree` does not."""
    def purl(key):
        return f"pkg:cargo/{key[0]}@{key[1]}"

    def component(key, kind):
        found = {"type": kind, "bom-ref": purl(key), "name": key[0], "version": key[1], "purl": purl(key)}
        if packages[key]:
            found["licenses"] = [{"expression": packages[key]}]
        if key in checksums:
            found["hashes"] = [{"alg": "SHA-256", "content": checksums[key]}]
        return found

    program, *libraries = packages
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": component(program, "application"),
            "properties": [
                {"name": "cdx:rustc:sbom:target:triple", "value": target},
                {"name": "scitt-server:rust", "value": RUST},
            ],
        },
        "components": [component(key, "library") for key in sorted(libraries)],
        "dependencies": [
            {"ref": purl(key), "dependsOn": sorted(map(purl, needs[key]))} for key in sorted(packages)
        ],
    }


def licenses(packages, directories):
    """The license files of the crates in the program, each text once."""
    texts = {}
    by_name = {name: directory for (name, _), directory in directories.items()}
    for key in sorted(packages):
        directory = directories[key]
        if key[0] in LICENSE_ELSEWHERE:
            crate, inside = LICENSE_ELSEWHERE[key[0]]
            directory = by_name[crate] / inside
        files = [f for f in sorted(directory.iterdir()) if LICENSE_FILE.match(f.name) and f.is_file()]
        if not files:
            raise Refused(f"{key[0]} {key[1]} has no license file")
        for file in files:
            text = file.read_text(encoding="utf-8", errors="replace").strip()
            texts.setdefault(text, []).append(f"{key[0]} {key[1]}")
    rule = "=" * 78
    return "\n\n".join(f"{rule}\n{', '.join(dict.fromkeys(names))}\n{rule}\n\n{text}" for text, names in texts.items()) + "\n"


def write_archive(path, files, time):
    """A .tar.gz whose bytes depend on nothing but its arguments. `files`: name to
    (mode, bytes)."""
    with open(path, "wb") as raw, gzip.GzipFile("", "wb", mtime=0, fileobj=raw) as packed:
        with tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, (mode, data) in sorted(files.items()):
                entry = tarfile.TarInfo(name)
                entry.mode, entry.size, entry.mtime = mode, len(data), int(time.timestamp())
                archive.addfile(entry, io.BytesIO(data))


def commit_time():
    seconds = int(output("git", "log", "-1", "--format=%ct"))
    return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)


def link_flags(target):
    """A static program at an address that changes with each start. rustc makes one for
    x86_64 by itself. For aarch64 it takes the option but links the start code of a
    fixed address, so the compiler of the container links there. The library that
    unwinds a panic comes from rustc, in a directory of its own."""
    flags = ["-C", "target-feature=+crt-static"]
    if target.startswith("aarch64"):
        flags += ["-C", "relocation-model=pic", "-C", "link-self-contained=no", "-C", "link-arg=-static-pie"]
        flags += ["-L", "native=/build/unwind"]
    return flags


def in_container(target, *command):
    run(
        "docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "--volume", f"{ROOT}:/src:ro", "--volume", f"{WORK}/cargo:/cargo", "--volume", f"{WORK}/build:/build",
        "--env", "CARGO_HOME=/cargo", "--env", "CARGO_TARGET_DIR=/build", "--env", "CARGO_TERM_COLOR=never",
        "--env", f"RUSTUP_TOOLCHAIN={RUST}", "--env", "CARGO_BUILD_JOBS", "--env", f"RUSTFLAGS={' '.join(link_flags(target))}",
        "--workdir", "/src", RUST_IMAGE, *command,
    )  # fmt: skip


def compile_program(crate, target):
    """The program, in WORK/build. On Linux it is static. On macOS there is no container,
    and it uses the library of the system."""
    command = ("cargo", "build", "--release", "--frozen", "--package", crate, "--bin", crate, "--target", target)
    if target.endswith("-apple-darwin"):
        run(*command, env=os.environ | {"CARGO_TARGET_DIR": str(WORK / "build"), "MACOSX_DEPLOYMENT_TARGET": MACOS})
        return
    in_container(
        target, "sh", "-euc",
        'mkdir -p /build/unwind; cp "$(rustc --print target-libdir)/self-contained/libunwind.a" /build/unwind/',
    )  # fmt: skip
    in_container(target, *command)


def build(crate):
    if crate not in CRATES:
        raise Refused(f"{crate} has no program")
    if crate != "scitt-client" and platform.system() == "Darwin":
        raise Refused(f"{crate} is for Linux only")
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    if channel != RUST:
        raise Refused(f"rust-toolchain.toml has Rust {channel}, and this script an image with {RUST}")
    target, time = target_of(platform.system(), platform.machine()), commit_time()
    for name in ("cargo", "build", "release"):
        (WORK / name).mkdir(parents=True, exist_ok=True)

    # What is compiled comes from this directory, and so do the license texts.
    os.environ["CARGO_HOME"] = str(WORK / "cargo")
    run("cargo", "fetch", "--locked")
    compile_program(crate, target)

    tree = output(
        "cargo", "tree", "--frozen", "--package", crate, "--target", target,
        "--edges", "normal,no-proc-macro", "--prefix", "depth", "--format", "|{p}|{l}|{r}",
    )  # fmt: skip
    packages, needs = parse_tree(tree)
    version = next(iter(packages))[1]
    metadata = json.loads(output("cargo", "metadata", "--frozen", "--format-version", "1"))
    directories = {(p["name"], p["version"]): pathlib.Path(p["manifest_path"]).parent for p in metadata["packages"]}
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    checksums = {(p["name"], p["version"]): p["checksum"] for p in lock if "checksum" in p}

    sysroot = pathlib.Path(output("rustc", "--print", "sysroot").strip())
    documents = {
        "LICENSE-APACHE": (ROOT / "LICENSE-APACHE").read_bytes(),
        "LICENSE-MIT": (ROOT / "LICENSE-MIT").read_bytes(),
        "LICENSES-crates.txt": licenses(packages, directories).encode(),
        # Of Rust's standard library, and of musl, which is part of it.
        "LICENSES-rust-library.html": (sysroot / "share/doc/rust/COPYRIGHT-library.html").read_bytes(),
    }
    program = (WORK / "build" / target / "release" / crate).read_bytes()
    base = f"{crate}-{version}-{target}"
    files = {f"{base}/{crate}": (0o755, program)}
    files |= {f"{base}/{name}": (0o644, data) for name, data in documents.items()}
    files[f"{base}/README.md"] = (0o644, (ROOT / "crates" / crate / "README.md").read_bytes())
    if crate == "scitt-server":
        for unit in sorted((ROOT / "packaging" / "systemd").glob("*.service")):
            files[f"{base}/systemd/{unit.name}"] = (0o644, unit.read_bytes())
    release = WORK / "release"
    write_archive(release / f"{base}.tar.gz", files, time)
    bill = json.dumps(sbom(packages, needs, checksums, target, time), indent=1) + "\n"
    (release / f"{base}.cdx.json").write_text(bill)

    if crate == "scitt-server":
        in_container(
            target, "rustc", "--edition", "2024", "-D", "warnings", "-C", "opt-level=s", "-C", "panic=abort",
            "-C", "strip=symbols", *link_flags(target), "-o", "/build/scitt-health",
            "packaging/health.rs",
        )  # fmt: skip
        tree = WORK / "image" / ARCHES[target.split("-")[0]]
        shutil.rmtree(tree, ignore_errors=True)
        for name in ("bin", "doc"):
            (tree / name).mkdir(parents=True)
        (tree / "bin" / crate).write_bytes(program)
        shutil.copyfile(WORK / "build" / "scitt-health", tree / "bin" / "scitt-health")
        for name, data in documents.items():
            (tree / "doc" / name).write_bytes(data)
    for file in sorted(release.glob(f"{base}.*")):
        print(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}")


def image(arches):
    context, time = WORK / "image", commit_time()
    if unknown := set(arches) - set(PLATFORMS):
        raise Refused(f"no image for {', '.join(sorted(unknown))}")
    for arch in arches:
        if not (context / arch / "bin" / "scitt-server").is_file():
            raise Refused(f"there is no program for {arch}: run programs.py build scitt-server on such a machine")
    (context / "empty").mkdir(exist_ok=True)
    metadata = json.loads(output("cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"))
    names = {
        "title": "scitt-server",
        "description": "A small SCITT transparency service: a log that can only grow, and receipts that can be checked offline.",
        "version": next(p["version"] for p in metadata["packages"] if p["name"] == "scitt-server"),
        "revision": output("git", "rev-parse", "HEAD").strip(),
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "https://github.com/NormB/scitt-server",
        "url": "https://scitt-server.com",
        "licenses": "MIT OR Apache-2.0",
    }
    words = []
    for name, value in names.items():
        words += ["--label", f"org.opencontainers.image.{name}={value}"]
        # The registry shows those of the index, which one platform alone has not.
        if len(arches) > 1:
            words += ["--annotation", f"index:org.opencontainers.image.{name}={value}"]
    builder = f"scitt-programs-{os.getpid()}"
    run("docker", "buildx", "create", "--name", builder, "--driver", "docker-container", "--driver-opt", f"image={BUILDKIT}")
    try:
        run(
            "docker", "buildx", "build", "--builder", builder, "--file", "packaging/Dockerfile",
            "--platform", ",".join(PLATFORMS[arch] for arch in arches), "--provenance=false", "--sbom=false", *words,
            "--output", f"type=oci,dest={WORK / 'image.tar'},rewrite-timestamp=true", context,
            env=os.environ | {"SOURCE_DATE_EPOCH": str(int(time.timestamp()))},
        )  # fmt: skip
    finally:
        run("docker", "buildx", "rm", "--force", builder)


def main(argv):
    try:
        match argv:
            case ["build", crate]:
                build(crate)
            case ["image", *arches]:
                image(arches or list(PLATFORMS))
            case _:
                raise Refused("usage: programs.py build CRATE | image [ARCH...]")
    except (Refused, OSError, subprocess.CalledProcessError) as error:
        print(f"programs: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
