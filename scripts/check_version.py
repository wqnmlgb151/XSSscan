"""Check that every tracked version reference matches cmd/main.go.

cmd/main.go (`var Version`) is the single source of truth. Makefile,
CHANGELOG.md, README.md and docs/releases/ must agree with it, and release
tags must name exactly that version (optionally with a `-rN` revision suffix).
"""

import argparse
import re
import sys
from pathlib import Path


VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
CHANGELOG_RELEASE_RE = re.compile(r"^##\s+(\d+\.\d+\.\d+)(?:-r\d+)?(?:\s|（|—|$)")


def default_root():
    return Path(__file__).resolve().parent.parent


def source_version(root):
    text = (root / "cmd" / "main.go").read_text(encoding="utf-8")
    match = re.search(r'^var Version = "([^"]+)"', text, re.MULTILINE)
    if not match:
        raise ValueError('cmd/main.go: missing `var Version = "..."`')
    return match.group(1)


def makefile_version(root):
    text = (root / "Makefile").read_text(encoding="utf-8")
    match = re.search(r"^VERSION \?= (\S+)\s*$", text, re.MULTILINE)
    if not match:
        raise ValueError("Makefile: missing `VERSION ?= ...`")
    return match.group(1)


def changelog_version(root):
    text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    for line in text.splitlines():
        match = CHANGELOG_RELEASE_RE.match(line)
        if match:
            return match.group(1)
    raise ValueError("CHANGELOG.md: missing `## x.y.z` release heading")


def tag_matches(version, tag):
    normalized = tag[1:] if tag.startswith("v") else tag
    return re.fullmatch(re.escape(version) + r"(?:-r\d+)?", normalized) is not None


def verify(root, tag=None):
    version = source_version(root)
    errors = []
    if not VERSION_RE.fullmatch(version):
        errors.append(f"cmd/main.go: invalid version {version!r} (expected x.y.z)")
        return version, errors

    checks = [
        ("Makefile", makefile_version(root)),
        ("CHANGELOG.md", changelog_version(root)),
    ]
    for name, actual in checks:
        if actual != version:
            errors.append(f"{name}: version {actual!r} does not match cmd/main.go {version!r}")

    readme = (root / "README.md").read_text(encoding="utf-8")
    if f"v{version}" not in readme and f"xsscan_{version}" not in readme:
        errors.append(f"README.md: no reference to release version {version!r}")

    release_doc = root / "docs" / "releases" / f"v{version}.md"
    if not release_doc.is_file():
        errors.append(f"docs/releases/v{version}.md: missing release notes")

    if tag is not None and not tag_matches(version, tag):
        errors.append(f"tag {tag!r} does not match source version {version!r}")

    return version, errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=default_root())
    parser.add_argument("--tag", default=None, help="release tag to validate (for example v1.1.5-r1)")
    parser.add_argument("--print-version", action="store_true", help="print the source version on success")
    args = parser.parse_args(argv)

    try:
        version, errors = verify(args.root, args.tag)
    except (OSError, ValueError) as exc:
        print(f"version check failed: {exc}", file=sys.stderr)
        return 1
    if errors:
        for error in errors:
            print(f"version check failed: {error}", file=sys.stderr)
        return 1
    if args.print_version:
        print(version)
    else:
        print(f"version {version} is consistent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
