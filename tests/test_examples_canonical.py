"""The shipped signed examples are canonical attestations, verified under fixed clocks.

These tests pin the clock explicitly, so their outcome does not depend on the
day they run. Key validity (the demo keys' ``expires_at``) is a property of the
demo keyring; the clock used by a test is a separate, deliberate choice.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

import pytest
from pic_standard import evidence as evidence_module
from pic_standard import keyring as keyring_module
from pic_standard.canonical import canonicalize
from pic_standard.errors import PICErrorCode
from pic_standard.keyring import StaticKeyRingResolver, TrustedKeyRing
from pic_standard.pipeline import PipelineOptions, verify_proposal

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = REPO_ROOT / "examples"
SIG_OK = EXAMPLES / "financial_sig_ok.json"
SIG_BAD = EXAMPLES / "failing" / "financial_sig_bad.json"
HASH_OK = EXAMPLES / "financial_hash_ok.json"
KEYS_EXAMPLE = REPO_ROOT / "pic_keys.example.json"
KEYS_DEMO = EXAMPLES / "pic_keys.demo.json"

SIG_KEY_ID = "demo_signer_v2"
HASH_SIG_KEY_ID = "demo_hash_signer_v2"
RETIRED_KEY_IDS = {"demo_signer_v1", "demo_hash_signer_v1"}
DEMO_EXPIRY = "2099-01-01T00:00:00Z"

# Clocks used by these tests. The second is the date on which the retired v1
# demo keys expire (issue #180); the examples must not depend on it.
CLOCK_TODAY = "2026-12-06T12:00:00+00:00"
CLOCK_V1_EXPIRED = "2027-01-02T00:00:00+00:00"
CLOCK_LATE = "2098-12-31T00:00:00+00:00"
CLOCK_AFTER_DEMO_EXPIRY = "2099-01-02T00:00:00+00:00"


def _load(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _freeze(monkeypatch: pytest.MonkeyPatch, iso: str) -> None:
    """Pin the clock seen by key-lifecycle and attestation-freshness checks."""
    fixed = datetime.fromisoformat(iso)

    class _FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):  # type: ignore[override]
            return fixed if tz is None else fixed.astimezone(tz)

    monkeypatch.setattr(keyring_module, "datetime", _FixedDatetime)
    monkeypatch.setattr(evidence_module, "datetime", _FixedDatetime)


def _verify(
    proposal: Dict[str, Any], *, base_dir: Path = EXAMPLES, keyring_path: Path = KEYS_EXAMPLE
):
    resolver = StaticKeyRingResolver(TrustedKeyRing.from_json_file(keyring_path))
    return verify_proposal(
        proposal,
        options=PipelineOptions(
            expected_tool="payments_send",
            verify_evidence=True,
            key_resolver=resolver,
            proposal_base_dir=base_dir,
            evidence_root_dir=base_dir,
        ),
    )


def _failed_reasons(result: Any) -> list[str]:
    return [f["message"] for f in (result.error.details or {}).get("failed", [])]


def _sig_entry(proposal: Dict[str, Any]) -> Dict[str, Any]:
    entries = [e for e in proposal["evidence"] if e["type"] == "sig"]
    assert len(entries) == 1
    return entries[0]


# ---------------------------------------------------------------------------
# The examples are canonical attestations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", [SIG_OK, SIG_BAD, HASH_OK])
def test_example_signature_is_a_canonical_attestation(path: Path) -> None:
    entry = _sig_entry(_load(path))
    attestation = json.loads(entry["payload"])
    assert attestation["attestation_version"] == "PIC-ATT/1.0"
    # The payload is stored as the canonical bytes that were signed.
    assert entry["payload"].encode("utf-8") == canonicalize(attestation)
    assert entry["ref"] == "inline:attestation"
    for field in ("tool", "impact", "args_digest", "claims_digest", "intent_digest"):
        assert field in attestation
    assert attestation["expires_at"] == DEMO_EXPIRY


def test_examples_use_the_v2_demo_keys() -> None:
    assert _sig_entry(_load(SIG_OK))["key_id"] == SIG_KEY_ID
    assert _sig_entry(_load(SIG_BAD))["key_id"] == SIG_KEY_ID
    assert _sig_entry(_load(HASH_OK))["key_id"] == HASH_SIG_KEY_ID


# ---------------------------------------------------------------------------
# Demo keyrings
# ---------------------------------------------------------------------------


def test_demo_keyring_holds_v2_keys_and_no_retired_ids() -> None:
    keyring = _load(KEYS_EXAMPLE)
    trusted = keyring["trusted_keys"]
    assert not RETIRED_KEY_IDS & set(trusted)
    for key_id in (SIG_KEY_ID, HASH_SIG_KEY_ID):
        assert trusted[key_id]["expires_at"] == DEMO_EXPIRY
    assert "DEMONSTRATION KEYS ONLY" in keyring["_comment"]


def test_mcp_demo_keyring_matches_the_example_keyring() -> None:
    demo = _load(KEYS_DEMO)
    assert set(demo["trusted_keys"]) == {SIG_KEY_ID}
    assert demo["trusted_keys"][SIG_KEY_ID] == _load(KEYS_EXAMPLE)["trusted_keys"][SIG_KEY_ID]
    assert "DEMONSTRATION KEYS ONLY" in demo["_comment"]


def test_demo_keyrings_load_with_the_comment_field() -> None:
    for path in (KEYS_EXAMPLE, KEYS_DEMO):
        ring = TrustedKeyRing.from_json_file(path)
        assert "_comment" not in ring.keys
        assert SIG_KEY_ID in ring.keys


# ---------------------------------------------------------------------------
# Valid examples, under fixed clocks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("clock", [CLOCK_TODAY, CLOCK_V1_EXPIRED, CLOCK_LATE])
@pytest.mark.parametrize("path", [SIG_OK, HASH_OK])
def test_valid_example_verifies_under_a_fixed_clock(
    monkeypatch: pytest.MonkeyPatch, clock: str, path: Path
) -> None:
    _freeze(monkeypatch, clock)
    result = _verify(_load(path))
    assert result.ok, result.error


@pytest.mark.parametrize("path", [SIG_OK, HASH_OK])
def test_demo_validity_is_still_enforced_after_it_ends(
    monkeypatch: pytest.MonkeyPatch, path: Path
) -> None:
    # The long demo validity is not an exemption: past it, the example fails.
    _freeze(monkeypatch, CLOCK_AFTER_DEMO_EXPIRY)
    result = _verify(_load(path))
    assert not result.ok
    assert result.error.code == PICErrorCode.EVIDENCE_FAILED


def test_valid_example_needs_the_demo_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _freeze(monkeypatch, CLOCK_TODAY)
    empty = tmp_path / "keys.json"
    empty.write_text(json.dumps({"trusted_keys": {}}), encoding="utf-8")
    result = _verify(_load(SIG_OK), keyring_path=empty)
    assert not result.ok
    assert result.error.code == PICErrorCode.EVIDENCE_FAILED


# ---------------------------------------------------------------------------
# Negative example: a genuine signature, an action changed afterwards
# ---------------------------------------------------------------------------


def test_bad_example_differs_from_the_valid_one_only_in_the_action_amount() -> None:
    ok, bad = _load(SIG_OK), _load(SIG_BAD)
    assert ok["action"]["args"] == {"amount": 500}
    assert bad["action"]["args"] == {"amount": 600}
    restored = copy.deepcopy(bad)
    restored["action"]["args"]["amount"] = 500
    assert restored == ok
    # In particular the signed evidence is byte-for-byte the genuine approval.
    assert bad["evidence"] == ok["evidence"]


def test_bad_example_fails_for_the_intended_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    _freeze(monkeypatch, CLOCK_TODAY)
    result = _verify(_load(SIG_BAD), base_dir=EXAMPLES / "failing")
    assert not result.ok
    assert result.error.code == PICErrorCode.EVIDENCE_FAILED
    reasons = _failed_reasons(result)
    assert len(reasons) == 1
    assert reasons[0].startswith("args_digest mismatch")


def test_tampering_with_the_signature_fails_as_an_invalid_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _freeze(monkeypatch, CLOCK_TODAY)
    proposal = _load(SIG_OK)
    signature = proposal["evidence"][0]["signature"]
    flipped = ("B" if signature[0] != "B" else "C") + signature[1:]
    proposal["evidence"][0]["signature"] = flipped
    result = _verify(proposal)
    assert not result.ok
    assert _failed_reasons(result)[0].startswith("signature invalid")


# ---------------------------------------------------------------------------
# financial_hash_ok.json: integrity from the hash, authority from the signature
# ---------------------------------------------------------------------------


def test_hash_ok_trust_comes_from_the_signature_not_the_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _freeze(monkeypatch, CLOCK_TODAY)
    result = _verify(_load(HASH_OK))
    assert result.ok
    report = result.evidence_report
    assert report.hash_verified_ids == {"invoice_123"}
    assert report.signature_verified_ids == {"invoice_123"}
    assert report.trust_upgrade_ids == report.signature_verified_ids


def test_hash_ok_without_its_signature_is_not_authorized(monkeypatch: pytest.MonkeyPatch) -> None:
    _freeze(monkeypatch, CLOCK_TODAY)
    proposal = _load(HASH_OK)
    proposal["evidence"] = [e for e in proposal["evidence"] if e["type"] == "hash"]
    result = _verify(proposal)
    assert not result.ok
    # The hash still verifies; it just does not grant trust.
    assert result.error.code == PICErrorCode.VERIFIER_FAILED


def test_hash_ok_signature_binds_the_proposal(monkeypatch: pytest.MonkeyPatch) -> None:
    _freeze(monkeypatch, CLOCK_TODAY)
    proposal = _load(HASH_OK)
    proposal["action"]["args"]["amount"] = 600
    result = _verify(proposal)
    assert not result.ok
    assert any(r.startswith("args_digest mismatch") for r in _failed_reasons(result))


def test_hash_ok_detects_a_changed_artifact(monkeypatch: pytest.MonkeyPatch) -> None:
    _freeze(monkeypatch, CLOCK_TODAY)
    proposal = _load(HASH_OK)
    for entry in proposal["evidence"]:
        if entry["type"] == "hash":
            entry["sha256"] = "0" * 64
    result = _verify(proposal)
    assert not result.ok
    assert any(r.startswith("sha256 mismatch") for r in _failed_reasons(result))
