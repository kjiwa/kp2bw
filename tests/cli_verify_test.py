"""``--verify`` argument rules, exit codes and export loading."""

import io
import json
import os
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from pykeepass import create_database

from kp2bw.cli import main as cli_main


def run(directory: Path, *args: str) -> tuple[int, str, str]:
    """Run the CLI in an isolated environment; return exit code, stdout, stderr."""
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("KP2BW_")
    }
    environment["KP2BW_LOG_DIR"] = str(directory)
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with (
        patch.dict(os.environ, environment, clear=True),
        patch("kp2bw.cli.load_dotenv", return_value=None),
        patch("sys.argv", ["kp2bw", *args]),
        redirect_stdout(out),
        redirect_stderr(err),
    ):
        try:
            cli_main()
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


def check_exclusions(directory: Path) -> list[str]:
    failures: list[str] = []
    entry_id = "00000000-0000-0000-0000-000000000001"
    for extra in (
        ["--doctor"],
        ["--preview"],
        ["--strip-ids"],
        ["--migrate-uris"],
        ["--fixup"],
        ["--report-uris", "keepass"],
        ["--entry-id", entry_id],
        ["--item-id", entry_id],
    ):
        code, _, err = run(directory, "db.kdbx", "--verify", "export.json", *extra)
        if code != 2 or "--verify cannot be combined" not in err:
            failures.append(f"{extra[0]}: exit {code}")
    code, _, err = run(directory, "--verify", "export.json")
    if code != 2 or "KeePass database path is required" not in err:
        failures.append(f"missing FILE: exit {code}")
    return failures


def check_runs(directory: Path) -> list[str]:
    database = directory / "cli.kdbx"
    db = create_database(database, password="synthetic")
    entry = db.add_entry(db.root_group, "Entry", "user", "pw")
    db.save()
    item = {
        "type": 1,
        "name": "Entry",
        "notes": None,
        "fields": [{"name": "KP2BW_ID", "value": entry.uuid.hex.upper(), "type": 0}],
        "login": {"username": "user", "password": "pw"},
    }
    cases: list[tuple[str, str, int, str]] = [
        ("clean", json.dumps({"items": [item]}), 0, "0 mismatches."),
        ("loss", json.dumps({"items": []}), 1, "1 mismatches."),
        ("bad JSON", "{", 1, ""),
        ("not an export", "[]", 1, ""),
        ("encrypted", json.dumps({"encrypted": True, "items": []}), 1, ""),
    ]
    failures: list[str] = []
    for label, content, expected, summary in cases:
        export = directory / "export.json"
        export.write_text(content, encoding="utf-8")
        code, out, _ = run(
            directory, str(database), "-k", "synthetic", "--verify", str(export)
        )
        flat = " ".join(out.split())
        if code != expected or summary not in flat or (not summary and flat):
            failures.append(f"{label}: exit {code}, stdout {out!r}")
    return failures


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)
        failures = check_exclusions(path) + check_runs(path)
    if failures:
        raise AssertionError("\n".join(failures))


if __name__ == "__main__":
    main()
