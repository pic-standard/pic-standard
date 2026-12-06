"""Legacy-signature conformance vectors keep testing what they were written to test.

The conformance runner compares error codes only. Turning legacy signatures off
by default would let every legacy block vector keep "passing" with
PIC_EVIDENCE_FAILED while failing for a new reason (the legacy rejection). Each
such vector therefore enables legacy mode explicitly, and this test pins the
reason each one fails for, not just its code.
"""

from __future__ import annotations

import json
import warnings
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest
from pic_standard.evidence import PICLegacySignatureWarning
from pic_standard.keyring import StaticKeyRingResolver, TrustedKeyRing
from pic_standard.pipeline import PipelineOptions, verify_proposal

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFORMANCE = REPO_ROOT / "conformance"
LEGACY_REJECTED = "legacy signature payload rejected"
LABEL = "[Compatibility coverage: legacy signature mode"

# Vector id -> (expected error code, expected start of the single failure reason).
# A reason of None means evidence verification itself succeeds and the block comes
# from a later check.
INTENDED_REASONS: Dict[str, Tuple[str, Any]] = {
    "evidence-sig-block-001-payload-tampered": ("PIC_EVIDENCE_FAILED", "signature invalid"),
    "evidence-sig-block-002-unknown-key-id": ("PIC_EVIDENCE_FAILED", "Unknown key_id"),
    "evidence-sig-block-003-revoked-key": (
        "PIC_EVIDENCE_FAILED",
        "Key 'demo_signer_v1' is revoked",
    ),
    "evidence-sig-block-004-expired-key": (
        "PIC_EVIDENCE_FAILED",
        "Key 'demo_signer_v1' is expired",
    ),
    "evidence-sig-block-005-payload-too-large": ("PIC_EVIDENCE_FAILED", "Payload too large"),
    "evidence-sig-block-029-urlsafe-base64": (
        "PIC_EVIDENCE_FAILED",
        "Invalid base64 for signature: URL-safe base64 alphabet not allowed",
    ),
    "evidence-sig-block-030-unpadded-base64": (
        "PIC_EVIDENCE_FAILED",
        "Invalid base64 for signature: missing/invalid padding",
    ),
    "evidence-sig-block-031-overpadded-base64": (
        "PIC_EVIDENCE_FAILED",
        "Invalid base64 for signature",
    ),
    "evidence-sig-block-032-whitespace-in-base64": (
        "PIC_EVIDENCE_FAILED",
        "Invalid base64 for signature: whitespace not allowed",
    ),
    "evidence-sig-block-033-wrong-decoded-length": (
        "PIC_EVIDENCE_FAILED",
        "Invalid Ed25519 signature length",
    ),
    # The signature verifies; the block is the causal contract, because the
    # evidence id matches no provenance entry.
    "evidence-block-034-orphaned-evidence-no-trust-upgrade": ("PIC_VERIFIER_FAILED", None),
}

DEFAULT_OFF_VECTORS = [
    "evidence-sig-block-035-legacy-rejected-by-default",
    "evidence-sig-block-036-legacy-json-object-rejected-by-default",
]


def _manifest() -> List[Dict[str, Any]]:
    return json.loads((CONFORMANCE / "manifest.json").read_text(encoding="utf-8"))["vectors"]


def _vector(vector_id: str) -> Dict[str, Any]:
    entry = next(v for v in _manifest() if v["id"] == vector_id)
    return json.loads((CONFORMANCE / entry["file"]).read_text(encoding="utf-8"))


def _has_legacy_signature(vector: Dict[str, Any]) -> bool:
    for entry in vector.get("proposal", {}).get("evidence") or []:
        if entry.get("type") != "sig":
            continue
        try:
            payload = json.loads(entry["payload"])
        except (ValueError, TypeError):
            return True
        if not (isinstance(payload, dict) and "attestation_version" in payload):
            return True
    return False


def _run(vector: Dict[str, Any], *, options: Dict[str, Any] | None = None) -> Any:
    opts = dict(vector["options"] if options is None else options)
    root_dir = opts.pop("evidence_root_dir", None)
    if root_dir:
        opts["evidence_root_dir"] = REPO_ROOT / root_dir
        opts["proposal_base_dir"] = REPO_ROOT / root_dir
    if vector.get("embedded_keyring"):
        opts["key_resolver"] = StaticKeyRingResolver(
            TrustedKeyRing.from_dict(vector["embedded_keyring"])
        )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", PICLegacySignatureWarning)
        return verify_proposal(vector["proposal"], options=PipelineOptions(**opts))


def _reasons(result: Any) -> List[str]:
    return [f["message"] for f in (result.error.details or {}).get("failed", [])]


def test_every_legacy_vector_is_either_opted_in_or_a_default_off_vector() -> None:
    """No legacy vector is left to depend silently on the default."""
    legacy_ids = set()
    for entry in _manifest():
        if entry["mode"] != "evidence":
            continue
        vector = json.loads((CONFORMANCE / entry["file"]).read_text(encoding="utf-8"))
        if not _has_legacy_signature(vector):
            assert "allow_legacy_signatures" not in vector["options"], entry["id"]
            continue
        legacy_ids.add(entry["id"])
        if entry["id"] in DEFAULT_OFF_VECTORS:
            assert "allow_legacy_signatures" not in vector["options"]
            assert entry["expected"] == "block"
        else:
            assert vector["options"].get("allow_legacy_signatures") is True, entry["id"]
            assert vector["description"].startswith(LABEL), entry["id"]
    block_ids = {e["id"] for e in _manifest() if e["id"] in legacy_ids and e["expected"] == "block"}
    assert block_ids == set(INTENDED_REASONS) | set(DEFAULT_OFF_VECTORS)


@pytest.mark.parametrize("vector_id", sorted(INTENDED_REASONS))
def test_legacy_block_vector_fails_for_its_intended_reason(vector_id: str) -> None:
    expected_code, expected_reason = INTENDED_REASONS[vector_id]
    result = _run(_vector(vector_id))
    assert not result.ok
    assert result.error.code.value == expected_code
    reasons = _reasons(result)
    assert not any(r.startswith(LEGACY_REJECTED) for r in reasons)
    if expected_reason is None:
        assert reasons == []
    else:
        assert len(reasons) == 1
        assert reasons[0].startswith(expected_reason)


@pytest.mark.parametrize("vector_id", sorted(INTENDED_REASONS))
def test_without_the_opt_in_the_reason_would_change(vector_id: str) -> None:
    """Shows why the opt-in is needed: under the default most of these vectors
    would fail for the legacy rejection instead of their own reason."""
    vector = _vector(vector_id)
    options = {k: v for k, v in vector["options"].items() if k != "allow_legacy_signatures"}
    result = _run(vector, options=options)
    assert not result.ok
    reasons = _reasons(result)
    if vector_id == "evidence-sig-block-005-payload-too-large":
        # The size limit is checked before the signing mode is examined.
        assert reasons[0].startswith("Payload too large")
    else:
        assert result.error.code.value == "PIC_EVIDENCE_FAILED"
        assert reasons[0].startswith(LEGACY_REJECTED)


@pytest.mark.parametrize("vector_id", DEFAULT_OFF_VECTORS)
def test_default_off_vector_is_rejected_as_legacy(vector_id: str) -> None:
    result = _run(_vector(vector_id))
    assert not result.ok
    assert result.error.code.value == "PIC_EVIDENCE_FAILED"
    reasons = _reasons(result)
    assert len(reasons) == 1 and reasons[0].startswith(LEGACY_REJECTED)


@pytest.mark.parametrize("vector_id", DEFAULT_OFF_VECTORS)
def test_default_off_vector_is_otherwise_valid(vector_id: str) -> None:
    """The only thing wrong with these vectors is that legacy mode is off."""
    vector = _vector(vector_id)
    result = _run(vector, options={**vector["options"], "allow_legacy_signatures": True})
    assert result.ok, result.error
