"""One example policy, shared by the CLI and the repository file."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import pytest
from pic_standard import cli
from pic_standard.config import example_policy, load_policy

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def test_example_policy_file_equals_the_shared_builder() -> None:
    assert _load(REPO_ROOT / "pic_policy.example.json") == example_policy()


def test_cli_write_example_prints_the_shared_example(capsys: pytest.CaptureFixture) -> None:
    assert cli.cmd_policy(repo_root=REPO_ROOT, write_example=True) == 0
    assert json.loads(capsys.readouterr().out) == example_policy()


def test_example_policy_loads_and_denies_unmapped_tools() -> None:
    policy = load_policy(explicit_path=REPO_ROOT / "pic_policy.example.json")
    assert policy.unmapped_tool_behavior == "deny"
    assert policy.impact_by_tool["payments_send"] == "money"
