"""The demo fixture generator checks by default and never replaces keys silently."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
GENERATOR = REPO_ROOT / "examples" / "_gen_sig_example.py"
FIXTURE_FILES = [
    "examples/financial_sig_ok.json",
    "examples/failing/financial_sig_bad.json",
    "examples/financial_hash_ok.json",
    "pic_keys.example.json",
    "examples/pic_keys.demo.json",
]
SIG_KEY_ID = "demo_signer_v2"
HASH_SIG_KEY_ID = "demo_hash_signer_v2"


def _run(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "sdk-python") + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, str(GENERATOR), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _digests(root: Path) -> Dict[str, str]:
    return {f: hashlib.sha256((root / f).read_bytes()).hexdigest() for f in FIXTURE_FILES}


def _keys(root: Path) -> Dict[str, str]:
    trusted = json.loads((root / "pic_keys.example.json").read_text(encoding="utf-8"))[
        "trusted_keys"
    ]
    return {k: v["public_key"] for k, v in trusted.items() if isinstance(v, dict)}


@pytest.fixture
def scratch_root(tmp_path: Path) -> Path:
    """A private copy of the fixture set, so no test writes to the repository."""
    for f in [*FIXTURE_FILES, "examples/artifacts/invoice_123.txt"]:
        dest = tmp_path / f
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / f, dest)
    return tmp_path


def test_default_run_checks_the_repository_fixtures_and_writes_nothing() -> None:
    pytest.importorskip("cryptography")
    before = _digests(REPO_ROOT)
    result = _run()
    assert result.returncode == 0, result.stderr
    assert "Nothing was written" in result.stdout
    assert _digests(REPO_ROOT) == before


def test_regenerate_refuses_to_replace_existing_key_ids(scratch_root: Path) -> None:
    pytest.importorskip("cryptography")
    before = _digests(scratch_root)
    result = _run("--regenerate", "--repo-root", str(scratch_root))
    assert result.returncode != 0
    assert SIG_KEY_ID in result.stderr and HASH_SIG_KEY_ID in result.stderr
    assert "--replace-existing-keys" in result.stderr
    assert "new names" in result.stderr
    assert _digests(scratch_root) == before


def test_explicit_replacement_replaces_the_whole_set_with_a_warning(scratch_root: Path) -> None:
    pytest.importorskip("cryptography")
    before = _digests(scratch_root)
    keys_before = _keys(scratch_root)
    result = _run("--regenerate", "--replace-existing-keys", "--repo-root", str(scratch_root))
    assert result.returncode == 0, result.stderr
    assert "WARNING: replaced the public keys under existing key IDs" in result.stderr
    after = _digests(scratch_root)
    # All five files change together.
    assert all(after[f] != before[f] for f in FIXTURE_FILES)
    keys_after = _keys(scratch_root)
    assert keys_after[SIG_KEY_ID] != keys_before[SIG_KEY_ID]
    assert keys_after[HASH_SIG_KEY_ID] != keys_before[HASH_SIG_KEY_ID]
    # The replaced set is internally consistent.
    assert _run("--repo-root", str(scratch_root)).returncode == 0


def test_replace_flag_alone_is_rejected(scratch_root: Path) -> None:
    before = _digests(scratch_root)
    result = _run("--replace-existing-keys", "--repo-root", str(scratch_root))
    assert result.returncode != 0
    assert _digests(scratch_root) == before


def test_regenerate_for_new_key_ids_needs_no_replacement_flag(scratch_root: Path) -> None:
    pytest.importorskip("cryptography")
    # Simulate a rotation target: the current IDs are not in the keyring yet.
    keyring_path = scratch_root / "pic_keys.example.json"
    keyring = json.loads(keyring_path.read_text(encoding="utf-8"))
    for key_id in (SIG_KEY_ID, HASH_SIG_KEY_ID):
        del keyring["trusted_keys"][key_id]
    keyring_path.write_text(json.dumps(keyring), encoding="utf-8")

    result = _run("--regenerate", "--repo-root", str(scratch_root))
    assert result.returncode == 0, result.stderr
    assert "WARNING" not in result.stderr
    assert {SIG_KEY_ID, HASH_SIG_KEY_ID} <= set(_keys(scratch_root))
    assert _run("--repo-root", str(scratch_root)).returncode == 0


def test_check_fails_on_a_fixture_that_no_longer_behaves_as_intended(scratch_root: Path) -> None:
    pytest.importorskip("cryptography")
    path = scratch_root / "examples" / "financial_sig_ok.json"
    proposal = json.loads(path.read_text(encoding="utf-8"))
    proposal["action"]["args"]["amount"] = 501
    path.write_text(json.dumps(proposal), encoding="utf-8")
    result = _run("--repo-root", str(scratch_root))
    assert result.returncode != 0
    assert "financial_sig_ok.json did not verify" in result.stderr


def test_check_fails_when_the_two_demo_keyrings_disagree(scratch_root: Path) -> None:
    pytest.importorskip("cryptography")
    path = scratch_root / "examples" / "pic_keys.demo.json"
    demo = json.loads(path.read_text(encoding="utf-8"))
    demo["trusted_keys"][SIG_KEY_ID]["public_key"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    path.write_text(json.dumps(demo), encoding="utf-8")
    result = _run("--repo-root", str(scratch_root))
    assert result.returncode != 0
    assert "disagree" in result.stderr
