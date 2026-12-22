# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
"""Runs the commands of the front page's section "Try it", in an empty
directory, as a reader would.

  try_it.py                 installs the programs from crates.io first
  try_it.py --bin DIR       leaves out the installation and uses those in DIR

Then changes the file, and expects `scitt-client verify` to refuse it. Exits 0
when all went as the page says.
"""

import argparse
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILE = "release.tar.gz"
PORT = 8080


def steps():
    """Each step of the page, with the versions filled in."""
    data = ROOT / "website/data"
    crates = tomllib.loads((data / "crates.toml").read_text(encoding="utf-8"))["crates"]
    for step in tomllib.loads((data / "try.toml").read_text(encoding="utf-8"))["steps"]:
        code = step["code"].strip()
        for crate in crates:
            code = code.replace("{" + crate["name"] + "}", crate.get("version", "none"))
        yield step["title"], code, step.get("serves", False)


def listening():
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", PORT)) == 0


def wait_for(service):
    for _ in range(100):
        if service.poll() is not None:
            sys.exit(f"try_it: the service ended with status {service.returncode}")
        if listening():
            return
        time.sleep(0.1)
    sys.exit("try_it: the service does not answer")


def main():
    parser = argparse.ArgumentParser(description="Runs the commands of the front page.")
    parser.add_argument("--bin", type=pathlib.Path)
    options = parser.parse_args()
    if listening():
        sys.exit(f"try_it: something else uses port {PORT}")
    service = None
    with tempfile.TemporaryDirectory() as directory:
        work = pathlib.Path(directory, "work")
        work.mkdir()
        (work / FILE).write_bytes(os.urandom(1000))
        programs = options.bin.absolute() if options.bin else pathlib.Path(directory, "installed/bin")
        env = os.environ | {"PATH": f"{programs}:{os.environ['PATH']}", "CARGO_INSTALL_ROOT": str(programs.parent)}
        try:
            for title, code, serves in steps():
                if options.bin and code.startswith("cargo install"):
                    continue
                print(f"\n== {title}\n{code}", flush=True)
                if serves:
                    # `exec`, so that ending the shell ends the service.
                    service = subprocess.Popen(["bash", "-c", f"exec {code}"], cwd=work, env=env)
                    wait_for(service)
                else:
                    subprocess.run(["bash", "-euo", "pipefail", "-c", code], cwd=work, env=env, check=True)
            print("\n== The changed file is refused", flush=True)
            with open(work / FILE, "ab") as f:
                f.write(b"x")
            verify = next(line for line in code.replace("\\\n", " ").splitlines() if line.startswith("scitt-client verify"))
            status = subprocess.run(["bash", "-c", verify], cwd=work, env=env, check=False).returncode
            if status != 4:
                sys.exit(f"try_it: verify ended with status {status} for a changed file, not 4")
        except subprocess.CalledProcessError as error:
            sys.exit(f"try_it: FAILED with status {error.returncode}")
        finally:
            if service:
                service.terminate()
                service.wait(timeout=30)
    print("\ntry_it: ok")


if __name__ == "__main__":
    main()
