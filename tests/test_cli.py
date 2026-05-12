"""CLI tests."""
from __future__ import annotations

import json

import pytest

from soc_analyst.cli import build_parser, cmd_list_actions, cmd_triage, main


def test_list_actions(capsys):
    rc = main(["list-actions"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "isolate_host" in out
    assert "open_ticket" in out


def test_triage_from_file_to_stdout(capsys, example_records, tmp_path):
    p = tmp_path / "in.json"
    p.write_text(json.dumps(example_records))
    rc = cmd_triage(build_parser().parse_args(["triage", str(p)]))
    assert rc == 0
    out = capsys.readouterr().out
    obj = json.loads(out)
    assert obj["alert_count"] == len(example_records)


def test_triage_writes_to_file(example_records, tmp_path):
    p = tmp_path / "in.json"
    out_p = tmp_path / "out.json"
    p.write_text(json.dumps(example_records))
    rc = cmd_triage(build_parser().parse_args([
        "triage", str(p), "--out", str(out_p)]))
    assert rc == 0
    obj = json.loads(out_p.read_text())
    assert "incidents" in obj


def test_triage_rejects_non_list(tmp_path, capsys):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"not": "a list"}))
    rc = cmd_triage(build_parser().parse_args(["triage", str(p)]))
    assert rc == 2


def test_triage_from_stdin(monkeypatch, capsys, example_records):
    import io
    monkeypatch.setattr("sys.stdin",
                        io.StringIO(json.dumps(example_records)))
    rc = cmd_triage(build_parser().parse_args(["triage", "-"]))
    assert rc == 0


def test_main_unknown_command():
    with pytest.raises(SystemExit):
        main(["nonsense"])


def test_main_requires_subcommand():
    with pytest.raises(SystemExit):
        main([])


def test_list_actions_function_direct(capsys):
    cmd_list_actions(None)
    out = capsys.readouterr().out
    lines = [l for l in out.strip().split("\n") if l]
    assert len(lines) >= 10
