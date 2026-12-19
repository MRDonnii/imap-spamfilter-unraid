#!/usr/bin/env python3
"""Download the official Tailscale static binaries.

Used twice with the same pinned version: by the Dockerfiles (image build) and by
the running app, which fetches Tailscale itself when the image has none.
Standard library only.

SHA-256 is checked against the values below (taken from
https://pkgs.tailscale.com/stable/<file>.sha256). To update: change VERSION and
both checksums together.

Usage: tailscale_fetch.py <arch> <dest-dir>   arch: amd64 | arm64 (aarch64 ok)
"""
from __future__ import annotations

import hashlib
import io
import os
import sys
import tarfile
import urllib.request
from pathlib import Path

VERSION = "1.106.4"
SHA256 = {
    "amd64": "b2ed0c7b6109669d690ceef57e9112a0fc24f45c5cafacdc2ae999a91d1050f1",
    "arm64": "60f9338104b1fef6cb1a9bfc2343ada46af245f31ec725851df267b8fa4d987d",
}
ALIASES = {"x86_64": "amd64", "aarch64": "arm64", "arm64/v8": "arm64"}
BINARIES = ("tailscale", "tailscaled")
MARKER = "VERSION"


def normalize_arch(arch: str) -> str | None:
    """amd64/arm64, or None when Tailscale is not offered for this machine."""
    arch = ALIASES.get(arch.lower(), arch.lower())
    return arch if arch in SHA256 else None


def installed_version(dest: Path) -> str:
    """The complete version in ``dest`` ('' when missing or half written; the marker is written last)."""
    try:
        if all((dest / b).is_file() for b in BINARIES):
            return (dest / MARKER).read_text(encoding="utf-8").strip()
    except OSError:
        pass
    return ""


def fetch(arch: str, dest: Path) -> None:
    """Download, verify and install into ``dest``. Raises on any problem; nothing unverified is ever written."""
    name = f"tailscale_{VERSION}_{arch}.tgz"
    with urllib.request.urlopen(f"https://pkgs.tailscale.com/stable/{name}", timeout=120) as resp:
        data = resp.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256[arch]:
        raise ValueError(f"checksum mismatch for {name}: {digest}")
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for binary in BINARIES:
            src = tf.extractfile(f"tailscale_{VERSION}_{arch}/{binary}")
            if src is None:
                raise ValueError(f"{binary} missing in {name}")
            tmp = dest / f".{binary}.new"
            tmp.write_bytes(src.read())
            tmp.chmod(0o755)
            os.replace(tmp, dest / binary)
    (dest / MARKER).write_text(VERSION, encoding="utf-8")


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: tailscale_fetch.py <arch> <dest-dir>", file=sys.stderr)
        return 2
    arch = normalize_arch(sys.argv[1])
    if arch is None:
        print(f"Tailscale: unsupported arch {sys.argv[1]!r}", file=sys.stderr)
        return 2
    try:
        fetch(arch, Path(sys.argv[2]))
    except (OSError, ValueError, KeyError, tarfile.TarError) as exc:
        print(f"Tailscale: {exc}", file=sys.stderr)
        return 1
    print(f"Tailscale {VERSION} ({arch}) OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
