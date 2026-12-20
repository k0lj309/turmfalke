"""Cut a release: uv run python scripts/release.py 0.2.0

Sets the version in pyproject.toml, turns the changelog's "Unreleased" section
into the new version, commits, tags vX.Y.Z and pushes. GitHub Actions then runs
the tests and publishes the release with that changelog section as its notes.
"""

import datetime
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def main() -> None:
    if len(sys.argv) != 2 or not re.fullmatch(r"\d+\.\d+\.\d+", sys.argv[1]):
        sys.exit("usage: uv run python scripts/release.py X.Y.Z")
    new = sys.argv[1]
    if git("branch", "--show-current") != "main":
        sys.exit("Release from main.")
    if git("status", "--porcelain"):
        sys.exit("Commit or stash your changes first.")
    if git("tag", "--list", f"v{new}"):
        sys.exit(f"v{new} already exists.")

    changelog = ROOT / "CHANGELOG.md"
    text = changelog.read_text()
    m = re.search(r"## Unreleased\n(.*?)(?=\n## |\Z)", text, re.S)
    if not m or not m.group(1).strip():
        sys.exit('Nothing under "## Unreleased" in CHANGELOG.md: add the changes first.')
    today = datetime.date.today().isoformat()
    changelog.write_text(text.replace("## Unreleased\n", f"## Unreleased\n\n## {new} – {today}\n", 1))

    pyproject = ROOT / "pyproject.toml"
    pyproject.write_text(re.sub(r'(?m)^version = ".*"$', f'version = "{new}"', pyproject.read_text(), count=1))
    subprocess.run(["uv", "lock"], cwd=ROOT, check=True)

    git("add", "CHANGELOG.md", "pyproject.toml", "uv.lock")
    git("commit", "-m", f"Release {new}")
    git("tag", "-a", f"v{new}", "-m", f"Turmfalke {new}")
    git("push", "--atomic", "origin", "main", f"v{new}")
    print(f"Pushed v{new}. GitHub Actions now tests it and publishes the release.")


if __name__ == "__main__":
    main()
