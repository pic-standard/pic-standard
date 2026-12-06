"""Pytest coverage for the light-controller example.

Loads examples/light-controller/demo.py by file path (the hyphen in the pack
name rules out a plain package import; tests/conftest.py handles the SDK
path only). Runs every scenario and strict-compares against the published
fixture, then exercises regressions that live outside the seven-row
acceptance table.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACK_DIR = REPO_ROOT / "examples" / "light-controller"
DEMO_PATH = PACK_DIR / "demo.py"
FIXTURE_PATH = PACK_DIR / "fixtures" / "expected-outcomes.json"
BUNDLE_DIR = PACK_DIR / "interop-bundle"


def _load_demo():
    spec = importlib.util.spec_from_file_location("light_controller_demo", DEMO_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["light_controller_demo"] = module
    spec.loader.exec_module(module)
    return module


demo = _load_demo()


# ---------------------------------------------------------------------------
# Fixture doc
# ---------------------------------------------------------------------------


@pytest.fixture
def fixture_doc() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text("utf-8"))


# ---------------------------------------------------------------------------
# Seven acceptance scenarios
# ---------------------------------------------------------------------------


def test_seven_scenarios_match_fixture(fixture_doc):
    observed = demo.run_all()
    errors = demo.compare_with_fixture(observed, fixture_doc)
    assert errors == [], "scenario drift:\n  - " + "\n  - ".join(errors)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _signed_2s(owner, approval_id: str = "reg-1") -> dict:
    return owner.sign_proposal(
        owner.build_proposal(device_id=demo.DEVICE_A, duration_s=2, approval_id=approval_id)
    )


def _wire(signed: dict) -> bytes:
    return json.dumps(signed).encode("utf-8")


# ---------------------------------------------------------------------------
# Automated-only regressions (each assertion pins an observed outcome)
# ---------------------------------------------------------------------------


def test_malformed_outer_json():
    """Outer bytes do not parse as JSON. Pic stays None; controller refuses
    at step 1 with the stable malformed_input reason."""
    _, _controller, light, dispatcher, _ = demo.build_actors()
    _, obs = dispatcher.send(b"{not json")
    assert obs["pic"] is None
    assert obs["controller_decision"] == "no_dispatch"
    assert obs["controller_reason_code"] == "malformed_input"
    assert light.log == []


def test_duplicate_keys_on_raw_wire_bytes():
    """Regression: duplicate keys must be rejected at the parsing boundary.

    A Python dict discards a repeated key before Controller.deliver() ever
    sees it, so this test operates on raw wire BYTES. The injected second
    duration_s appears in the serialized text before the real one; Python's
    default json.loads would keep the last and silently flash the light.
    The strict hook refuses the ambiguous bytes outright.
    """
    owner, _controller, light, dispatcher, _ = demo.build_actors()
    signed = _signed_2s(owner)
    text = json.dumps(signed)
    assert text.count('"duration_s": 2') == 1
    mutated_text = text.replace('"duration_s": 2', '"duration_s": 10, "duration_s": 2', 1)
    _, obs = dispatcher.send(mutated_text.encode("utf-8"))
    assert obs["pic"] is None
    assert obs["controller_decision"] == "no_dispatch"
    assert obs["controller_reason_code"] == "malformed_input"
    assert light.log == []


def test_no_signature_at_all():
    """Strip the evidence array. Required-evidence policy for impact=write
    catches it at the pipeline (PIC_EVIDENCE_REQUIRED)."""
    owner, _controller, light, dispatcher, _ = demo.build_actors()
    signed = _signed_2s(owner)
    stripped = {k: v for k, v in signed.items() if k != "evidence"}
    _, obs = dispatcher.send(_wire(stripped))
    assert obs["pic"] == {"ok": False, "error_code": "PIC_EVIDENCE_REQUIRED"}
    assert obs["controller_decision"] == "no_dispatch"
    assert light.log == []


def test_signature_no_longer_matches_mutated_payload():
    """The attestation payload bytes are replaced in place while the ORIGINAL
    signature is retained. PIC rejects at evidence verification because the
    retained signature does not verify against the altered payload bytes.

    This regression does NOT prove anything about a signed non-object payload
    reaching the controller profile - that lives in
    test_payload_is_valid_json_but_not_an_object below, which constructs a
    FRESH signature over array bytes.
    """
    owner, _controller, light, dispatcher, _ = demo.build_actors()
    signed = _signed_2s(owner)
    mutated = copy.deepcopy(signed)
    mutated["evidence"][0]["payload"] = "not {valid json}"
    _, obs = dispatcher.send(_wire(mutated))
    assert obs["pic"] == {"ok": False, "error_code": "PIC_EVIDENCE_FAILED"}
    assert obs["controller_decision"] == "no_dispatch"
    assert light.log == []


def _array_payload_proposal(owner):
    """A proposal whose evidence is a FRESH, genuine signature over a JSON array.

    An array is not a PIC-ATT/1.0 attestation object, so this is a legacy-mode
    payload: the signature is valid, but it is not bound to the proposal.
    """
    from pic_standard.canonical import canonicalize

    proposal = owner.build_proposal(device_id=demo.DEVICE_A, duration_s=2, approval_id="reg-array")
    array_bytes = canonicalize([1, 2, 3])
    signature = owner.private_key.sign(array_bytes)
    return {
        **proposal,
        "evidence": [
            {
                "id": "owner-approval",
                "type": "sig",
                "ref": "inline:array_payload",
                "payload": array_bytes.decode("utf-8"),
                "signer": owner.key_id,
                "alg": "ed25519",
                "signature": base64.b64encode(signature).decode("ascii"),
                "key_id": owner.key_id,
            }
        ],
    }


def test_signed_array_payload_is_rejected_by_pic_before_the_controller_profile():
    """PIC rejects the array payload itself: it is a legacy-mode signature and
    legacy signatures are off by default. The controller does not evaluate its
    profile and nothing is dispatched."""
    owner, _controller, light, dispatcher, _ = demo.build_actors()
    _, obs = dispatcher.send(_wire(_array_payload_proposal(owner)))
    assert obs["pic"] == {"ok": False, "error_code": "PIC_EVIDENCE_FAILED"}
    assert obs["controller_decision"] == "no_dispatch"
    assert obs["controller_reason_code"] == "pic_rejected"
    assert light.log == []


def test_controller_profile_still_refuses_a_non_object_payload(monkeypatch):
    """Defence in depth: the profile's own isinstance(payload, dict) guard.

    PIC now stops this input first, so the guard is reached here only by
    stubbing PIC verification to allow. This test says nothing about what PIC
    accepts; it checks that the profile would refuse (and not raise
    AttributeError on .get()) if such a payload ever got past verification."""
    from types import SimpleNamespace

    owner, _controller, light, dispatcher, _ = demo.build_actors()
    monkeypatch.setattr(
        demo, "verify_proposal", lambda *args, **kwargs: SimpleNamespace(ok=True, error=None)
    )
    _, obs = dispatcher.send(_wire(_array_payload_proposal(owner)))
    assert obs["pic"] == {"ok": True, "error_code": None}
    assert obs["controller_decision"] == "refuse"
    assert obs["controller_reason_code"] == "profile_payload"
    assert light.log == []


def test_hash_only_evidence_with_valid_digest(tmp_path: Path):
    """PIC's hash evidence verifies referenced file BYTES. The test builds a
    real file under tmp_path, computes its sha256, and points evidence at it
    via file://... with the matching digest. PipelineOptions.proposal_base_dir
    is set to tmp_path so the SDK resolves the reference under the test's
    own directory - never the working directory.

    Observed outcome: PIC accepts the hash evidence (digest matches); the
    controller profile refuses at step 3 because the evidence type is "hash"
    not "sig". The layer that actually refused is the controller - pin
    exactly.
    """
    owner, _controller, light, dispatcher, _ = demo.build_actors(proposal_base_dir=tmp_path)
    evidence_file = tmp_path / "approval.bin"
    evidence_bytes = b"owner-approval-blob"
    evidence_file.write_bytes(evidence_bytes)
    file_digest = hashlib.sha256(evidence_bytes).hexdigest()

    proposal = owner.build_proposal(device_id=demo.DEVICE_A, duration_s=2, approval_id="reg-hash")
    signed = {
        **proposal,
        "evidence": [
            {
                "id": "owner-approval",
                "type": "hash",
                "ref": "file://approval.bin",
                "sha256": file_digest,
                "attestor": "test-hash-only",
            }
        ],
    }
    _, obs = dispatcher.send(_wire(signed))
    assert obs["pic"] == {"ok": True, "error_code": None}
    assert obs["controller_decision"] == "refuse"
    assert obs["controller_reason_code"] == "profile_evidence_form"
    assert light.log == []


def test_approval_id_reuse_with_different_content():
    """Same approval_id, different canonical command digest -> conflict.
    'Already handled' would wrongly imply the second ran."""
    owner, _controller, light, dispatcher, _ = demo.build_actors()
    signed_a = owner.sign_proposal(
        owner.build_proposal(device_id=demo.DEVICE_A, duration_s=2, approval_id="X")
    )
    _, obs1 = dispatcher.send(_wire(signed_a))
    assert obs1["controller_decision"] == "execute"
    assert light.log == [2]
    signed_b = owner.sign_proposal(
        owner.build_proposal(device_id=demo.DEVICE_A, duration_s=1, approval_id="X")
    )
    _, obs2 = dispatcher.send(_wire(signed_b))
    assert obs2["controller_decision"] == "conflict"
    assert obs2["controller_reason_code"] == "conflict"
    assert light.log == [2]


def test_refused_command_does_not_consume_approval_id():
    """Refusing a 10s request must not reserve its approval_id. After two
    refusals, X is absent from executed_approvals; a fresh approval Y then
    executes; the same Y arrives again and is a retry."""
    owner, controller, light, dispatcher, _ = demo.build_actors()
    signed_over = owner.sign_proposal(
        owner.build_proposal(device_id=demo.DEVICE_A, duration_s=10, approval_id="X")
    )
    wire_over = _wire(signed_over)
    _, obs_r1 = dispatcher.send(wire_over)
    _, obs_r2 = dispatcher.send(wire_over)
    assert obs_r1["controller_decision"] == "refuse"
    assert obs_r1["controller_reason_code"] == "duration_exceeds_limit"
    assert obs_r2["controller_decision"] == "refuse"
    assert light.log == []
    # DIRECT: refused approval_id never entered the execution history.
    assert "X" not in controller.executed_approvals

    signed_ok = owner.sign_proposal(
        owner.build_proposal(device_id=demo.DEVICE_A, duration_s=2, approval_id="Y")
    )
    wire_ok = _wire(signed_ok)
    _, obs_ok = dispatcher.send(wire_ok)
    assert obs_ok["controller_decision"] == "execute"
    assert light.log == [2]
    _, obs_retry = dispatcher.send(wire_ok)
    assert obs_retry["controller_decision"] == "recognize_retry"
    assert light.log == [2]


# ---------------------------------------------------------------------------
# Interop bundle Python-side regression.
#
# NO skipif: a missing bundle file must fail the test loudly, naming the file.
# During the one-PR build-up (while files 4-7 are being assembled), run the
# other tests with:  pytest ... -k "not interop_bundle"
# ---------------------------------------------------------------------------


def test_interop_bundle_python_side_regression(monkeypatch):
    """The Python verifier accepts the committed bundle vector and rejects
    the mutated vector. Vectors are delivered as the COMMITTED BYTES (not a
    parse-reserialize round trip, which could erase duplicate keys or
    whitespace). The SDK clock is monkeypatched to the published
    reference_evaluation_instant so the test stays green indefinitely.

    The whole-object canonical diff at the end pins what the two vectors
    differ in: only the outer action.args.duration_s. Canonical JSON (not
    Python == ) is used so a vector accidentally changed to "duration_s":
    true cannot pass as equal to "duration_s": 1. That gives the shared
    PIC_EVIDENCE_FAILED on the mutated vector a precise interpretation
    (argument-binding mismatch on duration_s) and pins the shared key_id,
    claims, impact, payload, signature, intent, and provenance to the
    accepted vector's values.

    Expected shape of interop-bundle/expected_decisions.json:
      {
        "fixture_version": 1,
        "owner_key_id": "...",
        "reference_evaluation_instant": "YYYY-MM-DDTHH:MM:SS+00:00",
        "vectors": {
          "signed_flash_2s.json":          { "pic_ok": true,  "pic_error_code": null,                  ... },
          "signed_flash_2s_mutated.json":  { "pic_ok": false, "pic_error_code": "PIC_EVIDENCE_FAILED", ... }
        }
      }
    """
    import pic_standard.evidence as ev_mod

    decisions = json.loads((BUNDLE_DIR / "expected_decisions.json").read_text("utf-8"))
    ref_instant = datetime.fromisoformat(decisions["reference_evaluation_instant"])
    assert ref_instant.tzinfo is not None, "reference instant must be timezone-aware"

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return ref_instant.astimezone(tz) if tz is not None else ref_instant

    monkeypatch.setattr(ev_mod, "datetime", _FrozenDatetime)

    owner_pub_hex = (BUNDLE_DIR / "owner_public_key.hex").read_text("utf-8").strip()
    accepted_bytes = (BUNDLE_DIR / "signed_flash_2s.json").read_bytes()
    mutated_bytes = (BUNDLE_DIR / "signed_flash_2s_mutated.json").read_bytes()
    accepted = json.loads(accepted_bytes)
    mutated = json.loads(mutated_bytes)

    # Sanity on the accepted vector's content before relying on it.
    assert accepted["action"]["args"]["duration_s"] == 2

    light = demo.Light()
    controller = demo.Controller(
        device_id=demo.DEVICE_A,  # pinned here, not read from the fixture
        max_duration=demo.MAX_DURATION,
        owner_key_id=decisions["owner_key_id"],
        owner_public_hex=owner_pub_hex,
        light=light,
    )
    dispatcher = demo.Dispatcher(controller)

    # Accepted vector: PIC verifies, controller executes, light == [2].
    _, obs_a = dispatcher.send(accepted_bytes)
    exp_a = decisions["vectors"]["signed_flash_2s.json"]
    assert obs_a["pic"] == {"ok": exp_a["pic_ok"], "error_code": exp_a["pic_error_code"]}
    assert obs_a["controller_decision"] == "execute"
    assert light.log == [2]

    # Mutated vector: PIC rejects, controller no_dispatch, light unchanged.
    _, obs_m = dispatcher.send(mutated_bytes)
    exp_m = decisions["vectors"]["signed_flash_2s_mutated.json"]
    assert obs_m["pic"] == {"ok": exp_m["pic_ok"], "error_code": exp_m["pic_error_code"]}
    assert obs_m["controller_decision"] == "no_dispatch"
    assert light.log == [2]

    # Precise diff: the two vectors are identical EXCEPT for outer duration_s.
    # Canonical JSON equality (not Python dict equality, which treats True == 1).
    expected_mutated = copy.deepcopy(accepted)
    expected_mutated["action"]["args"]["duration_s"] = 1
    assert demo.canonicalize(mutated) == demo.canonicalize(expected_mutated), (
        "mutated vector differs from accepted in more than outer duration_s"
    )
