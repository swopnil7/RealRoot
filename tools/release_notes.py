#!/usr/bin/env python3
"""Print the CHANGELOG.md section for one release version."""

import pathlib
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: release_notes.py <version>", file=sys.stderr)
        return 2
    version = sys.argv[1].lstrip("v")
    changelog = pathlib.Path(__file__).resolve().parent.parent / "CHANGELOG.md"
    lines = changelog.read_text(encoding="utf-8").splitlines()
    heading = f"## v{version}"
    start = next((i for i, line in enumerate(lines) if line.strip() == heading), None)
    if start is None:
        print(f"missing {heading} in CHANGELOG.md", file=sys.stderr)
        return 1
    end = next(
        (i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")),
        len(lines),
    )
    body = "\n".join(lines[start + 1:end]).strip()
    if not body:
        print(f"empty {heading} section in CHANGELOG.md", file=sys.stderr)
        return 1
    print(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
