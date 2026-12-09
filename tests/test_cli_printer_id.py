"""CLI model selection: --printer-id threads a printer SSOT through the subcommands.

Motivated by the G6040 family report (issue #45): the tool was hardwired to the
canon-g6020 SSOT at every CLI call site even though the SSOT layer
(printers/<id>/maintenance.yaml) is already parameterized. These tests prove

* the default is unchanged (canon-g6020),
* an explicit id selects THAT SSOT (its data reaches the operation), and
* an unknown id is refused cleanly -- never falling back to another model's
  SSOT (and its locked test_unit / write budget).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from canon_megatank.fingerprint import find_maintenance_yaml
from canon_megatank.main import run

REPO_ROOT = Path(__file__).resolve().parents[1]
G6020_SSOT = REPO_ROOT / "printers" / "canon-g6020" / "maintenance.yaml"


def _json_records(capsys: pytest.CaptureFixture[str]) -> list[dict[str, object]]:
    out = capsys.readouterr().out
    return [json.loads(line) for line in out.splitlines() if line.strip().startswith("{")]


def _record(records: list[dict[str, object]], event: str) -> dict[str, object]:
    return next(r for r in records if r.get("event") == event)


@pytest.mark.parametrize("subcommand", ["reset", "replay-control", "reset-native"])
def test_printer_id_flag_is_accepted_by_every_hardware_free_subcommand(
    subcommand: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Each subcommand parses --printer-id (argparse would exit 2 otherwise)."""
    assert run([subcommand, "--printer-id", "canon-g6020"]) == 0


def test_default_printer_id_is_still_canon_g6020(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run(["reset-native"]) == 0
    rec = _record(_json_records(capsys), "reset_native.dry_run")
    assert rec["status"] == "derived-unvalidated"


def test_explicit_printer_id_selects_that_ssot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """--printer-id canon-g6040 must load the G6040 SSOT, not the G6020 one."""
    printers = tmp_path / "printers"
    (printers / "canon-g6040").mkdir(parents=True)
    text = G6020_SSOT.read_text(encoding="utf-8").replace(
        "status: derived-unvalidated", "status: verified-captured", 1
    )
    assert "status: verified-captured" in text  # the fixture edit actually applied
    (printers / "canon-g6040" / "maintenance.yaml").write_text(text, encoding="utf-8")
    monkeypatch.setenv("PRINTSTACK_PRINTERS_DIR", str(printers))

    assert run(["reset-native", "--printer-id", "canon-g6040"]) == 0
    rec = _record(_json_records(capsys), "reset_native.dry_run")
    assert rec["status"] == "verified-captured"


def test_unknown_printer_id_is_refused_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An unknown id exits 1 with a structured error -- no traceback, no USB."""
    monkeypatch.setenv("PRINTSTACK_PRINTERS_DIR", str(tmp_path / "printers"))
    assert run(["reset-native", "--printer-id", "canon-nonexistent"]) == 1
    rec = _record(_json_records(capsys), "maintenance_yaml.load_failed")
    assert rec["printer_id"] == "canon-nonexistent"


def test_no_cross_model_ssot_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A model without its own SSOT is refused; another model's SSOT is never served."""
    printers = tmp_path / "printers"
    (printers / "canon-g6020").mkdir(parents=True)
    shutil.copy(G6020_SSOT, printers / "canon-g6020" / "maintenance.yaml")
    monkeypatch.setenv("PRINTSTACK_PRINTERS_DIR", str(printers))

    assert find_maintenance_yaml("canon-g6020") == (printers / "canon-g6020" / "maintenance.yaml")
    with pytest.raises(FileNotFoundError):
        find_maintenance_yaml("canon-unregistered-model")
