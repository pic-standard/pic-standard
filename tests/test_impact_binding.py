"""Impact binding, tool-binding precedence and policy validation.

A proposal cannot under-declare (or otherwise mis-declare) the impact of a
tool that operator policy maps to an impact class.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import warnings
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest
from pic_standard.canonical import canonicalize
from pic_standard.config import policy_from_dict
from pic_standard.errors import PICError, PICErrorCode
from pic_standard.integrations.mcp_pic_guard import (
    evaluate_pic_for_tool_call,
    guard_mcp_tool,
    guard_mcp_tool_async,
)
from pic_standard.keyring import StaticKeyRingResolver, TrustedKeyRing
from pic_standard.pipeline import PipelineOptions, verify_proposal
from pic_standard.policy import PICPolicy
from pic_standard.verifier import ImpactClass

ALL_IMPACTS = [i.value for i in ImpactClass]
HIGH_IMPACTS = {"money", "privacy", "irreversible"}
ARGS = {"to": "vendor", "amount": 50}
IMPACT_MISMATCH_MESSAGE = "Proposal impact does not match operator policy for this tool"
CAUSAL_MESSAGE = "PIC contract violation"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _proposal(
    impact: str,
    *,
    tool: str = "payments_send",
    evidence: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    proposal: Dict[str, Any] = {
        "protocol": "PIC/1.0",
        "intent": "Send payment",
        "impact": impact,
        "provenance": [{"id": "p1", "trust": "untrusted"}],
        "claims": [{"text": "Send payment", "evidence": ["p1"]}],
        "action": {"tool": tool, "args": dict(ARGS)},
    }
    if evidence is not None:
        proposal["evidence"] = evidence
    return proposal


def _policy(impact: str = "money", tool: str = "payments_send") -> PICPolicy:
    return PICPolicy(impact_by_tool={tool: impact})


def _opts(policy: Optional[PICPolicy] = None, **kwargs: Any) -> PipelineOptions:
    kwargs.setdefault("tool_name", "payments_send")
    kwargs.setdefault("expected_tool", "payments_send")
    return PipelineOptions(policy=policy, **kwargs)


def _keypair():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except Exception:  # pragma: no cover
        pytest.skip("cryptography not installed")
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    keyring = TrustedKeyRing.from_dict(
        {"trusted_keys": {"test_signer": base64.b64encode(pub_raw).decode("ascii")}}
    )
    return priv, StaticKeyRingResolver(keyring)


def _signed(proposal: Dict[str, Any], priv: Any) -> Dict[str, Any]:
    """Attach a canonical PIC-ATT/1.0 attestation that matches ``proposal`` exactly."""
    attestation = {
        "attestation_version": "PIC-ATT/1.0",
        "tool": proposal["action"]["tool"],
        "impact": proposal["impact"],
        "args_digest": hashlib.sha256(canonicalize(proposal["action"]["args"])).hexdigest(),
        "claims_digest": hashlib.sha256(canonicalize(proposal["claims"])).hexdigest(),
        "provenance_ids": [p["id"] for p in proposal["provenance"]],
    }
    signature = base64.b64encode(priv.sign(canonicalize(attestation))).decode("ascii")
    out = dict(proposal)
    out["evidence"] = [
        {
            "id": "p1",
            "type": "sig",
            "ref": "inline:attestation",
            "payload": json.dumps(attestation),
            "alg": "ed25519",
            "signature": signature,
            "key_id": "test_signer",
        }
    ]
    return out


def _bad_hash_evidence() -> List[Dict[str, Any]]:
    return [{"id": "p1", "type": "hash", "ref": "file://missing.txt", "sha256": "0" * 64}]


# ---------------------------------------------------------------------------
# Impact binding: full mapped x declared matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mapped", ALL_IMPACTS)
@pytest.mark.parametrize("declared", ALL_IMPACTS)
def test_impact_matrix(mapped: str, declared: str) -> None:
    result = verify_proposal(_proposal(declared), options=_opts(_policy(mapped)))
    assert result.impact == mapped

    if declared != mapped:
        assert not result.ok
        assert result.error.code == PICErrorCode.VERIFIER_FAILED
        assert result.error.message == IMPACT_MISMATCH_MESSAGE
    elif mapped in HIGH_IMPACTS:
        # Matching high impact reaches the causal contract, which still blocks
        # because the provenance is untrusted and there is no signature.
        assert not result.ok
        assert result.error.code == PICErrorCode.VERIFIER_FAILED
        assert result.error.message == CAUSAL_MESSAGE
    else:
        assert result.ok


def test_mismatch_blocked_with_expected_tool_only() -> None:
    result = verify_proposal(
        _proposal("read"),
        options=PipelineOptions(expected_tool="payments_send", policy=_policy()),
    )
    assert not result.ok
    assert result.error.message == IMPACT_MISMATCH_MESSAGE


def test_mismatch_blocked_with_tool_name_only() -> None:
    result = verify_proposal(
        _proposal("read"),
        options=PipelineOptions(tool_name="payments_send", policy=_policy()),
    )
    assert not result.ok
    assert result.error.message == IMPACT_MISMATCH_MESSAGE


def test_enum_valued_policy_mapping_is_enforced() -> None:
    policy = PICPolicy(impact_by_tool={"payments_send": ImpactClass.MONEY})
    result = verify_proposal(_proposal("read"), options=_opts(policy))
    assert not result.ok
    assert result.error.message == IMPACT_MISMATCH_MESSAGE


def test_self_made_hash_evidence_does_not_rescue_mismatch(tmp_path: Path) -> None:
    (tmp_path / "note.txt").write_bytes(b"hello")
    digest = hashlib.sha256(b"hello").hexdigest()
    evidence = [{"id": "p1", "type": "hash", "ref": "file://note.txt", "sha256": digest}]
    result = verify_proposal(
        _proposal("read", evidence=evidence),
        options=_opts(
            _policy(),
            verify_evidence=True,
            proposal_base_dir=tmp_path,
            evidence_root_dir=tmp_path,
        ),
    )
    assert not result.ok
    assert result.error.message == IMPACT_MISMATCH_MESSAGE


def test_unmapped_tool_keeps_proposal_impact_under_passthrough() -> None:
    policy = PICPolicy(
        impact_by_tool={"payments_send": "money"}, unmapped_tool_behavior="passthrough"
    )
    result = verify_proposal(
        _proposal("read", tool="docs_search"),
        options=_opts(policy, tool_name="docs_search", expected_tool="docs_search"),
    )
    assert result.ok
    assert result.impact == "read"


def test_no_policy_keeps_proposal_impact() -> None:
    assert verify_proposal(_proposal("read"), options=_opts(None)).ok


def test_mapped_tool_with_invalid_value_after_construction_blocks() -> None:
    # Construction validates impacts; this guards the helper against a policy
    # object mutated afterwards. A mapped tool with an unusable value blocks.
    policy = _policy()
    policy.impact_by_tool["payments_send"] = ""
    result = verify_proposal(_proposal("read"), options=_opts(policy))
    assert not result.ok
    assert result.error.message == IMPACT_MISMATCH_MESSAGE


def test_mismatch_details_only_in_debug(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PIC_DEBUG", raising=False)
    assert verify_proposal(_proposal("read"), options=_opts(_policy())).error.details is None
    monkeypatch.setenv("PIC_DEBUG", "1")
    details = verify_proposal(_proposal("read"), options=_opts(_policy())).error.details
    assert details == {
        "tool": "payments_send",
        "policy_impact": "money",
        "proposal_impact": "read",
    }


def test_caller_proposal_is_not_mutated() -> None:
    proposal = _proposal("read")
    before = copy.deepcopy(proposal)
    verify_proposal(proposal, options=_opts(_policy()))
    assert proposal == before


# ---------------------------------------------------------------------------
# Signed proposals: legitimate authorization preserved, mismatch still blocked
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("impact", sorted(HIGH_IMPACTS))
def test_signed_matching_high_impact_is_allowed(impact: str) -> None:
    priv, resolver = _keypair()
    result = verify_proposal(
        _signed(_proposal(impact), priv),
        options=_opts(_policy(impact), verify_evidence=True, key_resolver=resolver),
    )
    assert result.ok
    assert result.impact == impact


@pytest.mark.parametrize("mapped", sorted(HIGH_IMPACTS))
def test_signed_read_proposal_rejected_for_high_impact_tool(mapped: str) -> None:
    # The signature is valid and binds impact="read"; the operator policy says
    # this tool is high impact, so the valid signature must not carry it through.
    priv, resolver = _keypair()
    result = verify_proposal(
        _signed(_proposal("read"), priv),
        options=_opts(_policy(mapped), verify_evidence=True, key_resolver=resolver),
    )
    assert not result.ok
    assert result.error.code == PICErrorCode.VERIFIER_FAILED
    assert result.error.message == IMPACT_MISMATCH_MESSAGE


# ---------------------------------------------------------------------------
# Error precedence (docs/spec-core.md section 9.2)
# ---------------------------------------------------------------------------


def test_tool_mismatch_outranks_impact_mismatch() -> None:
    result = verify_proposal(_proposal("read", tool="other"), options=_opts(_policy()))
    assert result.error.code == PICErrorCode.TOOL_BINDING_MISMATCH


def test_tool_mismatch_outranks_evidence_failure(tmp_path: Path) -> None:
    result = verify_proposal(
        _proposal("money", tool="other", evidence=_bad_hash_evidence()),
        options=_opts(
            _policy(),
            verify_evidence=True,
            proposal_base_dir=tmp_path,
            evidence_root_dir=tmp_path,
        ),
    )
    assert result.error.code == PICErrorCode.TOOL_BINDING_MISMATCH


def test_tool_mismatch_outranks_missing_required_evidence() -> None:
    result = verify_proposal(
        _proposal("money", tool="other"),
        options=_opts(_policy(), verify_evidence=True),
    )
    assert result.error.code == PICErrorCode.TOOL_BINDING_MISMATCH


def test_tool_mismatch_outranks_causal_failure() -> None:
    result = verify_proposal(_proposal("money", tool="other"), options=_opts(_policy()))
    assert result.error.code == PICErrorCode.TOOL_BINDING_MISMATCH


def test_tool_mismatch_with_all_later_failures(tmp_path: Path) -> None:
    result = verify_proposal(
        _proposal("read", tool="other", evidence=_bad_hash_evidence()),
        options=_opts(
            _policy(),
            verify_evidence=True,
            proposal_base_dir=tmp_path,
            evidence_root_dir=tmp_path,
        ),
    )
    assert result.error.code == PICErrorCode.TOOL_BINDING_MISMATCH


def test_duplicate_id_outranks_tool_mismatch() -> None:
    proposal = _proposal("read", tool="other")
    proposal["provenance"].append({"id": "p1", "trust": "untrusted"})
    result = verify_proposal(proposal, options=_opts(_policy()))
    assert result.error.code == PICErrorCode.DUPLICATE_ID


def test_evidence_failure_outranks_impact_mismatch(tmp_path: Path) -> None:
    result = verify_proposal(
        _proposal("read", evidence=_bad_hash_evidence()),
        options=_opts(
            _policy(),
            verify_evidence=True,
            proposal_base_dir=tmp_path,
            evidence_root_dir=tmp_path,
        ),
    )
    assert result.error.code == PICErrorCode.EVIDENCE_FAILED


def test_empty_expected_tool_skips_binding() -> None:
    result = verify_proposal(
        _proposal("read", tool="anything"),
        options=PipelineOptions(expected_tool=""),
    )
    assert result.ok


# ---------------------------------------------------------------------------
# Execution boundary: nothing dispatches on a mismatch
# ---------------------------------------------------------------------------


def test_mcp_evaluator_blocks_mismatch() -> None:
    with pytest.raises(PICError) as excinfo:
        evaluate_pic_for_tool_call(
            tool_name="payments_send",
            tool_args={**ARGS, "__pic": _proposal("read")},
            policy=_policy(),
        )
    assert excinfo.value.code == PICErrorCode.VERIFIER_FAILED


def test_sync_guard_runs_neither_hook_nor_tool_on_mismatch() -> None:
    calls: List[str] = []

    def tool(**kwargs: Any) -> str:
        calls.append("tool")
        return "paid"

    def hook(decision: Any, tool_call: Any) -> None:
        calls.append("hook")

    wrapped = guard_mcp_tool("payments_send", tool, policy=_policy(), on_allow=hook)
    out = wrapped(**ARGS, __pic=_proposal("read"))

    assert out["isError"] is True
    assert out["error"]["code"] == "PIC_VERIFIER_FAILED"
    assert calls == []


def test_async_guard_runs_neither_hook_nor_tool_on_mismatch() -> None:
    calls: List[str] = []

    async def tool(**kwargs: Any) -> str:
        calls.append("tool")
        return "paid"

    def hook(decision: Any, tool_call: Any) -> None:
        calls.append("hook")

    wrapped = guard_mcp_tool_async("payments_send", tool, policy=_policy(), on_allow=hook)
    out = asyncio.run(wrapped(**ARGS, __pic=_proposal("read")))

    assert out["isError"] is True
    assert out["error"]["code"] == "PIC_VERIFIER_FAILED"
    assert calls == []


def test_sync_guard_dispatches_signed_matching_proposal() -> None:
    priv, resolver = _keypair()
    calls: List[str] = []

    def tool(**kwargs: Any) -> str:
        calls.append("tool")
        return "paid"

    def hook(decision: Any, tool_call: Any) -> None:
        calls.append("hook")

    wrapped = guard_mcp_tool(
        "payments_send",
        tool,
        policy=_policy(),
        verify_evidence=True,
        key_resolver=resolver,
        on_allow=hook,
    )
    out = wrapped(**ARGS, __pic=_signed(_proposal("money"), priv))

    assert out == {"isError": False, "result": "paid"}
    assert calls == ["hook", "tool"]


# ---------------------------------------------------------------------------
# Policy validation at construction and load time
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["mony", "", "MONEY", " money", None, 5])
def test_policy_rejects_invalid_tool_impact(bad: Any) -> None:
    with pytest.raises(ValueError, match="impact_by_tool"):
        PICPolicy(impact_by_tool={"payments_send": bad})


@pytest.mark.parametrize("field", ["require_pic_for_impacts", "require_evidence_for_impacts"])
def test_policy_rejects_invalid_required_impacts(field: str) -> None:
    with pytest.raises(ValueError, match=field):
        PICPolicy(**{field: {"money", "mony"}})


def test_policy_from_dict_rejects_invalid_impact() -> None:
    with pytest.raises(ValueError, match="impact_by_tool"):
        policy_from_dict({"impact_by_tool": {"payments_send": "mony"}})


def test_policy_accepts_every_impact_class_and_enum_members() -> None:
    PICPolicy(impact_by_tool={f"tool_{i}": i for i in ALL_IMPACTS})
    PICPolicy(
        impact_by_tool={"payments_send": ImpactClass.MONEY},
        require_pic_for_impacts=set(ALL_IMPACTS),
        require_evidence_for_impacts=[],
    )


# ---------------------------------------------------------------------------
# Execution context
# ---------------------------------------------------------------------------


def test_conflicting_tool_context_is_rejected() -> None:
    with pytest.raises(ValueError, match="tool_name and expected_tool"):
        PipelineOptions(tool_name="docs_search", expected_tool="payments_send")


def test_consistent_or_partial_tool_context_is_accepted() -> None:
    PipelineOptions(tool_name="payments_send", expected_tool="payments_send")
    PipelineOptions(tool_name="payments_send")
    PipelineOptions(expected_tool="payments_send")
    PipelineOptions(tool_name="payments_send", expected_tool="")
    PipelineOptions()


# ---------------------------------------------------------------------------
# Post-construction mutation of the tool context
# ---------------------------------------------------------------------------

CONFIG_ERROR_MESSAGE = "Invalid PIC verifier configuration"


def _two_tool_policy() -> PICPolicy:
    return PICPolicy(impact_by_tool={"payments_send": "money", "docs_search": "read"})


def test_mutated_tool_name_blocks_without_raising() -> None:
    # Without the runtime recheck this sequence is allowed: binding passes
    # against expected_tool while policy resolves the other tool's "read".
    opts = _opts(_two_tool_policy())
    opts.tool_name = "docs_search"
    result = verify_proposal(_proposal("read"), options=opts)
    assert not result.ok
    assert result.error.code == PICErrorCode.INTERNAL_ERROR
    assert result.error.message == CONFIG_ERROR_MESSAGE
    assert result.action_proposal is None


def test_mutated_expected_tool_blocks_without_raising() -> None:
    opts = _opts(_two_tool_policy())
    opts.expected_tool = "docs_search"
    result = verify_proposal(_proposal("read", tool="docs_search"), options=opts)
    assert not result.ok
    assert result.error.code == PICErrorCode.INTERNAL_ERROR
    assert result.error.message == CONFIG_ERROR_MESSAGE


def test_mutated_context_outranks_proposal_failures() -> None:
    # Configuration is checked before the proposal is examined at all.
    opts = _opts(_two_tool_policy())
    opts.tool_name = "docs_search"
    result = verify_proposal({"not": "a proposal"}, options=opts)
    assert result.error.code == PICErrorCode.INTERNAL_ERROR


def test_mutation_back_to_consistent_context_verifies_normally() -> None:
    opts = _opts(_two_tool_policy())
    opts.tool_name = "docs_search"
    opts.expected_tool = "docs_search"
    assert verify_proposal(_proposal("read", tool="docs_search"), options=opts).ok


def test_mutated_context_details_only_in_debug(monkeypatch: pytest.MonkeyPatch) -> None:
    opts = _opts(_two_tool_policy())
    opts.tool_name = "docs_search"
    monkeypatch.delenv("PIC_DEBUG", raising=False)
    assert verify_proposal(_proposal("read"), options=opts).error.details is None
    monkeypatch.setenv("PIC_DEBUG", "1")
    details = verify_proposal(_proposal("read"), options=opts).error.details
    assert "docs_search" in details["configuration_error"]
    assert "payments_send" in details["configuration_error"]


def test_runtime_recheck_does_not_repeat_legacy_trust_warning() -> None:
    with pytest.warns(Warning) as construction:
        opts = _opts(None, strict_trust=False)
    assert len(construction) == 1
    with warnings.catch_warnings(record=True) as during_call:
        warnings.simplefilter("always")
        verify_proposal(_proposal("read"), options=opts)
    assert during_call == []


@pytest.mark.parametrize("mutated_field", ["tool_name", "expected_tool"])
def test_guard_runs_neither_hook_nor_tool_with_contradictory_context(
    monkeypatch: pytest.MonkeyPatch, mutated_field: str
) -> None:
    # The guard builds consistent options itself, so contradictory context can
    # only reach the pipeline through mutation. Simulate that at the seam.
    import pic_standard.integrations.mcp_pic_guard as guard_module

    def _mutating_options(**kwargs: Any) -> PipelineOptions:
        options = PipelineOptions(**kwargs)
        setattr(options, mutated_field, "docs_search")
        return options

    monkeypatch.setattr(guard_module, "PipelineOptions", _mutating_options)
    calls: List[str] = []

    def tool(**kwargs: Any) -> str:
        calls.append("tool")
        return "paid"

    def hook(decision: Any, tool_call: Any) -> None:
        calls.append("hook")

    wrapped = guard_mcp_tool("payments_send", tool, policy=_two_tool_policy(), on_allow=hook)
    out = wrapped(**ARGS, __pic=_proposal("read"))

    assert out["isError"] is True
    assert out["error"]["code"] == "PIC_INTERNAL_ERROR"
    assert calls == []


@pytest.mark.parametrize("mutated_field", ["tool_name", "expected_tool"])
def test_async_guard_runs_neither_hook_nor_tool_with_contradictory_context(
    monkeypatch: pytest.MonkeyPatch, mutated_field: str
) -> None:
    import pic_standard.integrations.mcp_pic_guard as guard_module

    def _mutating_options(**kwargs: Any) -> PipelineOptions:
        options = PipelineOptions(**kwargs)
        setattr(options, mutated_field, "docs_search")
        return options

    monkeypatch.setattr(guard_module, "PipelineOptions", _mutating_options)
    calls: List[str] = []

    async def tool(**kwargs: Any) -> str:
        calls.append("tool")
        return "paid"

    def hook(decision: Any, tool_call: Any) -> None:
        calls.append("hook")

    wrapped = guard_mcp_tool_async("payments_send", tool, policy=_two_tool_policy(), on_allow=hook)
    out = asyncio.run(wrapped(**ARGS, __pic=_proposal("read")))

    assert out["isError"] is True
    assert out["error"]["code"] == "PIC_INTERNAL_ERROR"
    assert calls == []
