#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 l1a
"""Build a binary .deb package for dog using dpkg-shlibdeps and dpkg-deb.

Stages the stripped binary, committed compressed man page, shell completions
(bash, zsh, fish, nushell), documentation, DEP-5 copyright, and Debian
changelog, then renders DEBIAN/control via scripts/render_packaging.py and
packages with `dpkg-deb --root-owner-group`.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import render_packaging  # noqa: E402

TEMPLATE_VERSION = 1

PACKAGE = "dog"
BINARIES = ("dog",)
MAINTAINER = render_packaging.MAINTAINER
REPO_URL = "https://github.com/l1a/dog"

_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = (
    "",
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)

COMPLETION_TARGETS = (
    ("bash", "usr/share/bash-completion/completions/{bin}"),
    ("zsh", "usr/share/zsh/vendor-completions/_{bin}"),
    ("fish", "usr/share/fish/vendor_completions.d/{bin}.fish"),
    ("nushell", "usr/share/nushell/vendor/autoload/50{bin}-completions.nu"),
)


class DebBuildError(Exception):
    """Building the Debian package failed."""


def parse_shlibdeps_output(stdout: str) -> str:
    """Extract shlibs:Depends from `dpkg-shlibdeps -O` output."""
    for raw in stdout.splitlines():
        line = raw.strip()
        if line.startswith("shlibs:Depends="):
            value = line.split("=", 1)[1].strip()
            if not value:
                raise DebBuildError("dpkg-shlibdeps emitted an empty shlibs:Depends=")
            return value
    raise DebBuildError(f"dpkg-shlibdeps output lacked shlibs:Depends=: {stdout!r}")


def format_debian_changelog(
    package: str,
    version: str,
    maintainer: str,
    repo_url: str,
    now: float | None = None,
) -> bytes:
    """Format a deterministic Debian changelog entry in English RFC 2822 UTC."""
    render_packaging.validate_version(version)
    tm = time.gmtime(now if now is not None else time.time())
    day = _DAYS[tm.tm_wday]
    mon = _MONTHS[tm.tm_mon]
    rfc2822 = (
        f"{day}, {tm.tm_mday:02d} {mon} {tm.tm_year:04d} "
        f"{tm.tm_hour:02d}:{tm.tm_min:02d}:{tm.tm_sec:02d} +0000"
    )
    text = (
        f"{package} ({version}-1) unstable; urgency=medium\n\n"
        f"  * Release {version}: {repo_url}/releases/tag/v{version}\n\n"
        f" -- {maintainer}  {rfc2822}\n"
    )
    return text.encode("utf-8")


def gzip_bytes(data: bytes) -> bytes:
    """Compress bytes deterministically (`gzip -9n` equivalent, mtime=0)."""
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=buf, mode="wb", compresslevel=9, mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def installed_size_kib(root: Path) -> int:
    """Compute Installed-Size in KiB across non-DEBIAN payload files."""
    total = 0
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if rel.parts and rel.parts[0] == "DEBIAN":
            continue
        if path.is_file() or path.is_symlink():
            size = path.lstat().st_size if path.is_symlink() else path.stat().st_size
            total += max(1, (size + 1023) // 1024)
    return max(1, total)


def build_md5sums(root: Path) -> str:
    """Generate sorted DEBIAN/md5sums entries for all regular non-DEBIAN files."""
    entries: list[tuple[str, str]] = []
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(root)
        if not rel.parts or rel.parts[0] == "DEBIAN":
            continue
        digest = hashlib.md5(path.read_bytes()).hexdigest()
        entries.append((rel.as_posix(), digest))
    entries.sort(key=lambda item: item[0])
    return "".join(f"{digest}  {relpath}\n" for relpath, digest in entries)


def _install_file(src: Path, dest: Path, mode: int) -> None:
    if not src.is_file():
        raise DebBuildError(f"missing source file: {src}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dest)
    dest.chmod(mode)


def _write_bytes(dest: Path, data: bytes, mode: int) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    dest.chmod(mode)


def _write_text(dest: Path, text: str, mode: int) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    dest.chmod(mode)


def _run_checked(cmd: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise DebBuildError(
            f"command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"stdout: {res.stdout.strip()}\nstderr: {res.stderr.strip()}"
        )
    return res


def detect_deb_arch() -> str:
    if not shutil.which("dpkg"):
        raise DebBuildError("dpkg not found on PATH; pass --arch explicitly")
    arch = _run_checked(["dpkg", "--print-architecture"]).stdout.strip()
    try:
        return render_packaging.validate_deb_arch(arch)
    except render_packaging.RenderError as exc:
        raise DebBuildError(str(exc)) from exc


def build_deb(
    *,
    repo_root: Path,
    bin_dir: Path,
    out_dir: Path,
    arch: str,
    version: str,
    strip_binaries: bool = True,
) -> Path:
    """Assemble and build the .deb package, returning its path."""
    try:
        render_packaging.validate_version(version)
        render_packaging.validate_deb_arch(arch)
    except render_packaging.RenderError as exc:
        raise DebBuildError(str(exc)) from exc

    required_tools = ["dpkg-deb", "dpkg-shlibdeps"]
    if strip_binaries:
        required_tools.append("strip")
    for tool in required_tools:
        if not shutil.which(tool):
            raise DebBuildError(f"required tool not found on PATH: {tool}")

    resolved_bin_dir = bin_dir if bin_dir.is_absolute() else (repo_root / bin_dir)
    for binary in BINARIES:
        exe = resolved_bin_dir / binary
        if not exe.is_file() or not os.access(exe, os.X_OK):
            raise DebBuildError(f"missing executable binary: {exe}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        pkg = tmp_path / "pkg"
        (pkg / "DEBIAN").mkdir(parents=True)

        staged_bins: list[Path] = []
        for binary in BINARIES:
            src_bin = resolved_bin_dir / binary
            dst_bin = pkg / "usr" / "bin" / binary
            _install_file(src_bin, dst_bin, 0o755)
            if strip_binaries:
                _run_checked(["strip", "--remove-section=.comment", "--remove-section=.note", str(dst_bin)])
            staged_bins.append(dst_bin)

            for shell, pattern in COMPLETION_TARGETS:
                res = _run_checked([str(src_bin), "--completions", shell])
                if not res.stdout.strip():
                    raise DebBuildError(f"{src_bin} --completions {shell} produced empty output")
                _write_text(pkg / pattern.format(bin=binary), res.stdout, 0o644)

            man_src = repo_root / "man" / f"{binary}.1"
            if not man_src.is_file():
                raise DebBuildError(f"missing committed man page: {man_src}")
            _write_bytes(
                pkg / "usr" / "share" / "man" / "man1" / f"{binary}.1.gz",
                gzip_bytes(man_src.read_bytes()),
                0o644,
            )

        doc_dir = pkg / "usr" / "share" / "doc" / PACKAGE
        _install_file(repo_root / "README.md", doc_dir / "README.md", 0o644)
        _install_file(
            repo_root / "packaging" / "deb" / "copyright",
            doc_dir / "copyright",
            0o644,
        )
        _write_bytes(
            doc_dir / "changelog.Debian.gz",
            gzip_bytes(format_debian_changelog(PACKAGE, version, MAINTAINER, REPO_URL)),
            0o644,
        )

        for entry in [pkg, *pkg.rglob("*")]:
            if entry.is_dir():
                entry.chmod(0o755)

        shlibs_dir = tmp_path / "shlibs"
        (shlibs_dir / "debian").mkdir(parents=True)
        with (shlibs_dir / "debian" / "control").open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(f"Source: {PACKAGE}\n\nPackage: {PACKAGE}\nArchitecture: any\n")
        shlibs_res = _run_checked(
            ["dpkg-shlibdeps", "-O", *(str(b) for b in staged_bins)],
            cwd=shlibs_dir,
        )
        shlibs_depends = parse_shlibdeps_output(shlibs_res.stdout)

        size_kib = installed_size_kib(pkg)
        try:
            control_text = render_packaging.render(
                "deb-control",
                version,
                root=repo_root,
                deb_arch=arch,
                deb_depends=shlibs_depends,
                deb_installed_size=str(size_kib),
            )
        except render_packaging.RenderError as exc:
            raise DebBuildError(str(exc)) from exc

        _write_text(pkg / "DEBIAN" / "control", control_text, 0o644)
        _write_text(pkg / "DEBIAN" / "md5sums", build_md5sums(pkg), 0o644)

        out_dir.mkdir(parents=True, exist_ok=True)
        deb_path = out_dir / f"{PACKAGE}_{version}-1_{arch}.deb"
        _run_checked(["dpkg-deb", "--root-owner-group", "--build", str(pkg), str(deb_path)])
        return deb_path


def _self_test() -> int:
    failures: list[str] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        if not cond:
            failures.append(f"{name}: {detail}")

    def refuses(name: str, fn) -> None:
        try:
            fn()
        except (DebBuildError, render_packaging.RenderError):
            return
        failures.append(f"{name}: expected failure, succeeded")

    deps = parse_shlibdeps_output("shlibs:Depends=libc6 (>= 2.34), libgcc-s1 (>= 4.2)\n")
    check("parse shlibdeps valid", deps == "libc6 (>= 2.34), libgcc-s1 (>= 4.2)", f"got {deps!r}")
    refuses("parse shlibdeps missing key", lambda: parse_shlibdeps_output("other=foo\n"))
    refuses("parse shlibdeps empty value", lambda: parse_shlibdeps_output("shlibs:Depends=   \n"))

    cl = format_debian_changelog("dog", "1.2.3", MAINTAINER, REPO_URL, now=1791201600.0).decode("utf-8")
    check("changelog header", cl.startswith("dog (1.2.3-1) unstable; urgency=medium\n"), f"got {cl!r}")
    check("changelog trailer", "Mon, 05 Oct 2026 12:00:00 +0000" in cl, f"got {cl!r}")
    refuses(
        "changelog invalid version",
        lambda: format_debian_changelog("dog", "bad", MAINTAINER, REPO_URL, now=1791201600.0),
    )

    gz1 = gzip_bytes(b"hello manpage\n")
    gz2 = gzip_bytes(b"hello manpage\n")
    check("gzip deterministic", gz1 == gz2, "gzip output varied between calls")
    check("gzip round-trip", gzip.decompress(gz1) == b"hello manpage\n", "decompress mismatch")
    check("gzip mtime zero", gz1[4:8] == b"\x00\x00\x00\x00", f"mtime header was {gz1[4:8]!r}")

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "DEBIAN").mkdir()
        with (root / "DEBIAN" / "control").open("w", encoding="utf-8", newline="\n") as fh:
            fh.write("Package: dog\n")
        (root / "usr" / "bin").mkdir(parents=True)
        (root / "usr" / "share" / "doc" / "dog").mkdir(parents=True)
        (root / "usr" / "bin" / "dog").write_bytes(b"A" * 1500)
        (root / "usr" / "share" / "doc" / "dog" / "README.md").write_bytes(b"B" * 10)
        (root / "usr" / "bin" / "link").symlink_to("dog")

        size = installed_size_kib(root)
        check("installed_size_kib", size == 4, f"expected 4, got {size}")

        sums = build_md5sums(root)
        lines = sums.splitlines()
        check("md5sums excludes DEBIAN and symlinks", len(lines) == 2, f"got {lines}")
        check(
            "md5sums sorted no leading slash",
            lines[0].endswith("  usr/bin/dog") and lines[1].endswith("  usr/share/doc/dog/README.md"),
            f"got {lines}",
        )
        want_md5 = hashlib.md5(b"A" * 1500).hexdigest()
        check("md5sums digest", lines[0].startswith(want_md5 + "  "), f"got {lines[0]}")

    if failures:
        for f in failures:
            print(f"  FAIL {f}", file=sys.stderr)
        print(f"build_deb.py self-test FAILED ({len(failures)})", file=sys.stderr)
        return 1
    print(f"build_deb.py self-test passed (template v{TEMPLATE_VERSION})")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--self-test", action="store_true", help="run offline unit tests and exit")
    ap.add_argument("--bin-dir", default="target/release", help="directory holding built binaries")
    ap.add_argument("--arch", choices=render_packaging.DEB_ARCHES, help="Debian architecture")
    ap.add_argument("--version", help="package version (default: Cargo.toml [package] version)")
    ap.add_argument("--out-dir", help="directory to write the resulting .deb into")
    ap.add_argument("--no-strip", action="store_true", help="do not strip staged binary copies")
    args = ap.parse_args()

    if args.self_test:
        return _self_test()

    if not args.out_dir:
        ap.error("--out-dir is required unless --self-test is given")

    try:
        arch = args.arch or detect_deb_arch()
        version = args.version or render_packaging.repo_version(REPO_ROOT)
        deb_path = build_deb(
            repo_root=REPO_ROOT,
            bin_dir=Path(args.bin_dir),
            out_dir=Path(args.out_dir),
            arch=arch,
            version=version,
            strip_binaries=not args.no_strip,
        )
    except (DebBuildError, render_packaging.RenderError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(f"built {deb_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
