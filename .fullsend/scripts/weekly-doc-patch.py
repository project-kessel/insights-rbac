#!/usr/bin/env python3
"""Validate and scan Markdown patches on the runner."""

import argparse
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import urllib.request


def install_gitleaks(destination):
    version = "8.30.1"
    digest = "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
    releases = "https://github.com/gitleaks/gitleaks/releases/download"
    url = f"{releases}/v{version}/gitleaks_{version}_linux_x64.tar.gz"
    with urllib.request.urlopen(url, timeout=60) as response:
        archive = response.read(32 * 1024 * 1024)
    if hashlib.sha256(archive).hexdigest() != digest:
        raise ValueError("Gitleaks archive checksum mismatch")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as release:
        binary = release.extractfile("gitleaks")
        if binary is None:
            raise ValueError("Gitleaks binary missing from release")
        destination.write_bytes(binary.read())
    destination.chmod(0o700)


def git(arguments, *command, env=None):
    return subprocess.check_output(["git", *arguments, *command], env=env, stderr=subprocess.DEVNULL)


def checked_patch(arguments, diff, scanner, scratch, env=None):
    options = ("--no-renames", "--no-ext-diff", "--no-textconv")
    raw = git(arguments, "diff", *options, "--raw", "-z", *diff, "--", env=env)
    if not raw:
        return b""
    records = raw.rstrip(b"\0").split(b"\0")
    for metadata, path in zip(records[::2], records[1::2], strict=True):
        old_mode, new_mode, _, _, status = metadata.split()
        if (
            old_mode != b":100644"
            or new_mode != b"100644"
            or status != b"M"
            or not path.startswith(b"docs/")
            or not path.endswith(b".md")
        ):
            raise ValueError("Patch changes files other than existing regular Markdown under docs/")

    numstat = git(arguments, "diff", *options, "--numstat", "-z", *diff, "--", env=env)
    if any(record.startswith(b"-\t-\t") for record in numstat.split(b"\0")):
        raise ValueError("Patch contains binary content")

    patch = git(arguments, "diff", *options, "--binary", *diff, "--", env=env)
    scan = subprocess.run(
        [scanner, "stdin", "--redact=100", "--no-banner", "--ignore-gitleaks-allow"],
        cwd=scratch,
        input=patch,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if scan.returncode:
        raise ValueError("Documentation patch failed secret scanning")
    return patch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode")
    modes.add_parser("install")
    check = modes.add_parser("check")
    check.add_argument("revision")
    check.add_argument("--cached", action="store_true")
    options = parser.parse_args()

    scratch = Path(os.environ["RUNNER_TEMP"])
    scanner = scratch / "weekly-doc-gitleaks"
    if options.mode == "install":
        install_gitleaks(scanner)
    elif options.mode == "check":
        diff = ("--cached", options.revision) if options.cached else (options.revision,)
        if not checked_patch((), diff, scanner, scratch):
            return 2
    else:
        # Fullsend calls this post-script before deleting its extracted checkout.
        # Use the runner's Git metadata and the sandbox's files.
        trusted = Path(os.environ["GITHUB_WORKSPACE"]) / "repository"
        extracted = Path(os.environ["REPO_DIR"])
        if not extracted.is_absolute() or not extracted.is_dir():
            raise ValueError("Fullsend did not extract the agent's checkout")
        arguments = (f"--git-dir={trusted / '.git'}", f"--work-tree={extracted}")
        with tempfile.TemporaryDirectory(dir=scratch) as directory:
            # Read the tree into a fresh index so status cannot reuse the
            # checkout's file timestamps or modify its index.
            env = dict(os.environ, GIT_INDEX_FILE=str(Path(directory) / "index"))
            git(arguments, "read-tree", "HEAD", env=env)
            if git(arguments, "ls-files", "--others", "--exclude-standard", "-z", env=env):
                raise ValueError("Agent created untracked files")
            patch = checked_patch(arguments, ("HEAD",), scanner, scratch, env=env)
        (scratch / "weekly-doc-updates.patch").write_bytes(patch)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        sys.exit(str(error))
