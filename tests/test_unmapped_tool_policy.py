"""Unmapped tools: denied by default at dispatch boundaries, passthrough only by explicit choice."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest
from langchain_core.messages import AIMessage
from langchain_core.tools import tool as lc_tool
from pic_standard.canonical import canonicalize
from pic_standard.config import POLICY_KEYS, dump_policy, load_policy, policy_from_dict
from pic_standard.errors import PICError, PICErrorCode
from pic_standard.integrations import PICToolNode
from pic_standard.integrations.http_bridge import handle_verify
from pic_standard.integrations.mcp_pic_guard import (
    evaluate_pic_for_tool_call,
    guard_mcp_tool,
    guard_mcp_tool_async,
)
from pic_standard.keyring import StaticKeyRingResolver, TrustedKeyRing
from pic_standard.pipeline import PICEvaluateLimits, PipelineOptions, verify_proposal
from pic_standard.policy import PICPolicy, unmapped_tool_error

DENIED_MESSAGE = "Tool is not mapped in operator policy"
ARGS = {"query": "weather"}


def _proposal(tool: str = "docs_search", impact: str = "read") -> Dict[str, Any]:
    return {
        "protocol": "PIC/1.0",
        "intent": "Look something up",
        "impact": impact,
        "provenance": [{"id": "p1", "trust": "untrusted"}],
        "claims": [{"text": "Look it up", "evidence": ["p1"]}],
        "action": {"tool": tool, "args": dict(ARGS)},
    }


def _mapped() -> PICPolicy:
    return PICPolicy(impact_by_tool={"docs_search": "read"})


def _other_tool_only() -> PICPolicy:
    return PICPolicy(impact_by_tool={"payments_send": "money"})


def _passthrough() -> PICPolicy:
    return PICPolicy(
        impact_by_tool={"payments_send": "money"}, unmapped_tool_behavior="passthrough"
    )


# ---------------------------------------------------------------------------
# Policy object and loader
# ---------------------------------------------------------------------------


def test_default_behavior_is_deny() -> None:
    assert PICPolicy().unmapped_tool_behavior == "deny"
    assert policy_from_dict({}).unmapped_tool_behavior == "deny"


def test_missing_key_defaults_to_deny() -> None:
    policy = policy_from_dict({"impact_by_tool": {"docs_search": "read"}})
    assert policy.unmapped_tool_behavior == "deny"


def test_explicit_null_is_rejected() -> None:
    with pytest.raises(ValueError, match="unmapped_tool_behavior"):
        policy_from_dict({"unmapped_tool_behavior": None})
    with pytest.raises(ValueError, match="unmapped_tool_behavior"):
        PICPolicy(unmapped_tool_behavior=None)


def test_passthrough_must_be_explicit() -> None:
    policy = policy_from_dict({"unmapped_tool_behavior": "passthrough"})
    assert policy.unmapped_tool_behavior == "passthrough"
    assert dump_policy(policy)["unmapped_tool_behavior"] == "passthrough"


@pytest.mark.parametrize("bad", ["allow", "Deny", "PASSTHROUGH", "", " deny", "true"])
def test_invalid_behavior_string_is_rejected(bad: str) -> None:
    with pytest.raises(ValueError, match="unmapped_tool_behavior"):
        PICPolicy(unmapped_tool_behavior=bad)
    with pytest.raises(ValueError, match="unmapped_tool_behavior"):
        policy_from_dict({"unmapped_tool_behavior": bad})


@pytest.mark.parametrize("bad", [True, False, 1, ["deny"], {"mode": "deny"}])
def test_non_string_behavior_is_rejected(bad: Any) -> None:
    with pytest.raises(ValueError, match="unmapped_tool_behavior"):
        policy_from_dict({"unmapped_tool_behavior": bad})
    with pytest.raises(ValueError, match="unmapped_tool_behavior"):
        PICPolicy(unmapped_tool_behavior=bad)


# ---------------------------------------------------------------------------
# The shared decision helper
# ---------------------------------------------------------------------------


def test_helper_permits_mapped_tool() -> None:
    assert unmapped_tool_error(_mapped(), "docs_search") is None


def test_helper_denies_unmapped_tool_by_default() -> None:
    err = unmapped_tool_error(_other_tool_only(), "docs_search")
    assert err is not None
    assert err.code == PICErrorCode.POLICY_VIOLATION
    assert err.message == DENIED_MESSAGE


def test_helper_permits_unmapped_tool_under_passthrough() -> None:
    assert unmapped_tool_error(_passthrough(), "docs_search") is None


def test_helper_needs_policy_and_tool_context() -> None:
    assert unmapped_tool_error(None, "docs_search") is None
    assert unmapped_tool_error(_other_tool_only(), None) is None
    assert unmapped_tool_error(_other_tool_only(), "") is None


def test_helper_denies_when_behavior_is_mutated_to_an_unknown_value() -> None:
    policy = _passthrough()
    policy.unmapped_tool_behavior = "allow"
    assert unmapped_tool_error(policy, "docs_search") is not None


def test_helper_details_only_in_debug(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PIC_DEBUG", raising=False)
    assert unmapped_tool_error(_other_tool_only(), "docs_search").details is None
    monkeypatch.setenv("PIC_DEBUG", "1")
    assert unmapped_tool_error(_other_tool_only(), "docs_search").details == {"tool": "docs_search"}


# ---------------------------------------------------------------------------
# Shared pipeline (proposal-backed)
# ---------------------------------------------------------------------------


def _opts(policy: Any, **kwargs: Any) -> PipelineOptions:
    kwargs.setdefault("tool_name", "docs_search")
    kwargs.setdefault("expected_tool", "docs_search")
    return PipelineOptions(policy=policy, **kwargs)


def test_pipeline_denies_unmapped_tool_even_with_a_valid_proposal() -> None:
    result = verify_proposal(_proposal(), options=_opts(_other_tool_only()))
    assert not result.ok
    assert result.error.code == PICErrorCode.POLICY_VIOLATION
    assert result.error.message == DENIED_MESSAGE
    assert result.action_proposal is None


@pytest.mark.parametrize("context", ["tool_name", "expected_tool"])
def test_pipeline_denies_with_either_tool_context(context: str) -> None:
    result = verify_proposal(
        _proposal(), options=PipelineOptions(policy=_other_tool_only(), **{context: "docs_search"})
    )
    assert result.error.code == PICErrorCode.POLICY_VIOLATION


def test_pipeline_denial_precedes_proposal_checks() -> None:
    result = verify_proposal({"not": "a proposal"}, options=_opts(_other_tool_only()))
    assert result.error.code == PICErrorCode.POLICY_VIOLATION


def test_pipeline_allows_mapped_tool() -> None:
    assert verify_proposal(_proposal(), options=_opts(_mapped())).ok


def test_pipeline_allows_unmapped_tool_under_passthrough() -> None:
    result = verify_proposal(_proposal(), options=_opts(_passthrough()))
    assert result.ok
    assert result.impact == "read"


def test_offline_verification_without_dispatch_context_is_unaffected() -> None:
    # No policy, or a policy with no tool context: not a dispatch boundary.
    assert verify_proposal(_proposal()).ok
    assert verify_proposal(_proposal(), options=PipelineOptions(policy=_other_tool_only())).ok
    assert verify_proposal(
        _proposal(), options=PipelineOptions(tool_name="docs_search", expected_tool="docs_search")
    ).ok


def test_passthrough_still_enforces_high_impact_rules_for_a_proposal() -> None:
    # Passthrough lifts only the policy denial. A self-declared money proposal
    # for an unlisted tool is still subject to the causal contract.
    result = verify_proposal(
        _proposal(tool="wire_transfer", impact="money"),
        options=_opts(_passthrough(), tool_name="wire_transfer", expected_tool="wire_transfer"),
    )
    assert not result.ok
    assert result.error.code == PICErrorCode.VERIFIER_FAILED


# ---------------------------------------------------------------------------
# MCP evaluator and guards (no-proposal path and proposal path)
# ---------------------------------------------------------------------------


def test_evaluator_denies_unmapped_tool_without_proposal() -> None:
    with pytest.raises(PICError) as excinfo:
        evaluate_pic_for_tool_call(
            tool_name="docs_search", tool_args=dict(ARGS), policy=_other_tool_only()
        )
    assert excinfo.value.code == PICErrorCode.POLICY_VIOLATION


def test_evaluator_denies_unmapped_tool_with_proposal() -> None:
    with pytest.raises(PICError) as excinfo:
        evaluate_pic_for_tool_call(
            tool_name="docs_search",
            tool_args={**ARGS, "__pic": _proposal()},
            policy=_other_tool_only(),
        )
    assert excinfo.value.code == PICErrorCode.POLICY_VIOLATION


def test_evaluator_default_policy_denies_everything_unlisted() -> None:
    with pytest.raises(PICError) as excinfo:
        evaluate_pic_for_tool_call(
            tool_name="docs_search", tool_args=dict(ARGS), policy=PICPolicy()
        )
    assert excinfo.value.code == PICErrorCode.POLICY_VIOLATION


def test_evaluator_passthrough_restores_previous_behaviour() -> None:
    ap, _ = evaluate_pic_for_tool_call(
        tool_name="docs_search", tool_args=dict(ARGS), policy=_passthrough()
    )
    assert ap is None
    ap, _ = evaluate_pic_for_tool_call(
        tool_name="docs_search", tool_args={**ARGS, "__pic": _proposal()}, policy=_passthrough()
    )
    assert ap is not None


def _recorders() -> tuple[List[str], Any, Any, Any]:
    calls: List[str] = []

    def sync_tool(**kwargs: Any) -> str:
        calls.append("tool")
        return "result"

    async def async_tool(**kwargs: Any) -> str:
        calls.append("tool")
        return "result"

    def hook(decision: Any, tool_call: Any) -> None:
        calls.append("hook")

    return calls, sync_tool, async_tool, hook


@pytest.mark.parametrize("with_proposal", [False, True])
@pytest.mark.parametrize("policy_factory", [_other_tool_only, None])
def test_sync_guard_does_not_dispatch_unmapped_tool(with_proposal: bool, policy_factory) -> None:
    calls, sync_tool, _, hook = _recorders()
    policy = policy_factory() if policy_factory else None
    wrapped = guard_mcp_tool("docs_search", sync_tool, policy=policy, on_allow=hook)
    kwargs: Dict[str, Any] = dict(ARGS)
    if with_proposal:
        kwargs["__pic"] = _proposal()
    out = wrapped(**kwargs)
    assert out["isError"] is True
    assert out["error"]["code"] == "PIC_POLICY_VIOLATION"
    assert calls == []


@pytest.mark.parametrize("with_proposal", [False, True])
@pytest.mark.parametrize("policy_factory", [_other_tool_only, None])
def test_async_guard_does_not_dispatch_unmapped_tool(with_proposal: bool, policy_factory) -> None:
    calls, _, async_tool, hook = _recorders()
    policy = policy_factory() if policy_factory else None
    wrapped = guard_mcp_tool_async("docs_search", async_tool, policy=policy, on_allow=hook)
    kwargs: Dict[str, Any] = dict(ARGS)
    if with_proposal:
        kwargs["__pic"] = _proposal()
    out = asyncio.run(wrapped(**kwargs))
    assert out["isError"] is True
    assert out["error"]["code"] == "PIC_POLICY_VIOLATION"
    assert calls == []


def test_sync_and_async_guards_agree_on_mapped_and_passthrough() -> None:
    for policy in (_mapped(), _passthrough()):
        calls, sync_tool, async_tool, hook = _recorders()
        sync_out = guard_mcp_tool("docs_search", sync_tool, policy=policy, on_allow=hook)(**ARGS)
        async_out = asyncio.run(
            guard_mcp_tool_async("docs_search", async_tool, policy=policy, on_allow=hook)(**ARGS)
        )
        assert sync_out == async_out == {"isError": False, "result": "result"}
        assert calls == ["hook", "tool", "hook", "tool"]


def test_guard_denial_is_audited_as_one_block(caplog: pytest.LogCaptureFixture) -> None:
    calls, sync_tool, _, _ = _recorders()
    wrapped = guard_mcp_tool("docs_search", sync_tool, policy=_other_tool_only())
    with caplog.at_level(logging.INFO, logger="pic_standard.mcp"):
        wrapped(**ARGS)
    events = [json.loads(r.getMessage()) for r in caplog.records if r.name == "pic_standard.mcp"]
    decisions = [e for e in events if e.get("event") == "pic_mcp_decision"]
    assert [e["decision"] for e in decisions] == ["block"]
    assert decisions[0]["reason_code"] == "PIC_POLICY_VIOLATION"
    assert calls == []


# ---------------------------------------------------------------------------
# HTTP bridge
# ---------------------------------------------------------------------------


def _verify(body: Dict[str, Any], policy: PICPolicy) -> Dict[str, Any]:
    return handle_verify(
        body,
        policy=policy,
        limits=PICEvaluateLimits(),
        verify_evidence=False,
        proposal_base_dir=Path(".").resolve(),
        evidence_root_dir=None,
    )


@pytest.mark.parametrize("with_proposal", [False, True])
def test_bridge_denies_unmapped_tool(with_proposal: bool) -> None:
    tool_args: Dict[str, Any] = dict(ARGS)
    if with_proposal:
        tool_args["__pic"] = _proposal()
    out = _verify({"tool_name": "docs_search", "tool_args": tool_args}, _other_tool_only())
    assert out["allowed"] is False
    assert out["error"]["code"] == "PIC_POLICY_VIOLATION"


def test_bridge_allows_mapped_and_passthrough() -> None:
    body = {"tool_name": "docs_search", "tool_args": dict(ARGS)}
    assert _verify(body, _mapped())["allowed"] is True
    assert _verify(body, _passthrough())["allowed"] is True


WHITESPACE_VARIANTS = [
    " docs_search",
    "docs_search ",
    " docs_search ",
    "\tdocs_search",
    "docs_search\n",
]


def test_bridge_exact_mapped_name_passes_with_and_without_proposal() -> None:
    assert _verify({"tool_name": "docs_search", "tool_args": dict(ARGS)}, _mapped())["allowed"]
    with_proposal = {"tool_name": "docs_search", "tool_args": {**ARGS, "__pic": _proposal()}}
    assert _verify(with_proposal, _mapped())["allowed"] is True


@pytest.mark.parametrize("variant", WHITESPACE_VARIANTS)
@pytest.mark.parametrize("with_proposal", [False, True])
def test_bridge_whitespace_variant_is_not_admitted_through_the_mapping(
    variant: str, with_proposal: bool
) -> None:
    tool_args: Dict[str, Any] = dict(ARGS)
    if with_proposal:
        tool_args["__pic"] = _proposal()
    out = _verify({"tool_name": variant, "tool_args": tool_args}, _mapped())
    assert out["allowed"] is False
    assert out["error"]["code"] == "PIC_POLICY_VIOLATION"


@pytest.mark.parametrize("variant", WHITESPACE_VARIANTS)
def test_bridge_whitespace_variant_fails_tool_binding_under_passthrough(variant: str) -> None:
    # Passthrough admits the unlisted (padded) name, but the proposal names the
    # unmodified mapped tool, so exact tool binding must still reject it.
    policy = PICPolicy(impact_by_tool={"docs_search": "read"}, unmapped_tool_behavior="passthrough")
    out = _verify({"tool_name": variant, "tool_args": {**ARGS, "__pic": _proposal()}}, policy)
    assert out["allowed"] is False
    assert out["error"]["code"] == "PIC_TOOL_BINDING_MISMATCH"


@pytest.mark.parametrize("bad", ["", " ", "   ", "\t", "\n", " \t\n "])
def test_bridge_empty_or_whitespace_only_name_is_an_invalid_request(bad: str) -> None:
    for policy in (_mapped(), _passthrough()):
        out = _verify({"tool_name": bad, "tool_args": dict(ARGS)}, policy)
        assert out["allowed"] is False
        assert out["error"]["code"] == "PIC_INVALID_REQUEST"


@pytest.mark.parametrize("bad", [None, 5, True, ["docs_search"], {"name": "docs_search"}])
def test_bridge_non_string_name_is_an_invalid_request(bad: Any) -> None:
    out = _verify({"tool_name": bad, "tool_args": dict(ARGS)}, _passthrough())
    assert out["allowed"] is False
    assert out["error"]["code"] == "PIC_INVALID_REQUEST"


def test_bridge_missing_name_is_an_invalid_request() -> None:
    out = _verify({"tool_args": dict(ARGS)}, _passthrough())
    assert out["error"]["code"] == "PIC_INVALID_REQUEST"


@pytest.mark.parametrize("name", ["docs_search", " docs_search ", "docs_search\n"])
def test_bridge_audit_records_the_name_exactly_as_received(
    name: str, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO, logger="pic_standard.audit"):
        _verify({"tool_name": name, "tool_args": dict(ARGS)}, _passthrough())
    records = [json.loads(r.getMessage()) for r in caplog.records if r.name == "pic_standard.audit"]
    assert len(records) == 1
    assert records[0]["tool"] == name


# ---------------------------------------------------------------------------
# LangGraph node
# ---------------------------------------------------------------------------


@lc_tool
def docs_search(query: str) -> str:
    """Search the docs."""
    return f"results for {query}"


def _state() -> Dict[str, Any]:
    return {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {"name": "docs_search", "args": {**ARGS, "__pic": _proposal()}, "id": "c1"}
                ],
            )
        ]
    }


@pytest.mark.parametrize("policy_factory", [_other_tool_only, None])
def test_langgraph_node_does_not_dispatch_unmapped_tool(policy_factory) -> None:
    policy = policy_factory() if policy_factory else None
    node = PICToolNode([docs_search], policy=policy)
    with pytest.raises(ValueError, match="PIC_POLICY_VIOLATION"):
        node.invoke(_state())


def test_langgraph_node_default_policy_is_deny() -> None:
    assert PICToolNode([docs_search]).policy.unmapped_tool_behavior == "deny"


@pytest.mark.parametrize("policy_factory", [_mapped, _passthrough])
def test_langgraph_node_dispatches_mapped_or_passthrough(policy_factory) -> None:
    node = PICToolNode([docs_search], policy=policy_factory())
    out = node.invoke(_state())
    assert out["messages"][0].content == "results for weather"


# ---------------------------------------------------------------------------
# A signature must not bypass the tool allowlist
# ---------------------------------------------------------------------------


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


def test_valid_signature_is_the_control_for_a_mapped_tool() -> None:
    # Control: the same signed money proposal is allowed when the tool is mapped.
    priv, resolver = _keypair()
    policy = PICPolicy(impact_by_tool={"wire_transfer": "money"})
    result = verify_proposal(
        _signed(_proposal(tool="wire_transfer", impact="money"), priv),
        options=_opts(
            policy,
            tool_name="wire_transfer",
            expected_tool="wire_transfer",
            verify_evidence=True,
            key_resolver=resolver,
        ),
    )
    assert result.ok


def test_valid_signature_does_not_admit_an_unmapped_tool() -> None:
    priv, resolver = _keypair()
    result = verify_proposal(
        _signed(_proposal(tool="wire_transfer", impact="money"), priv),
        options=_opts(
            _other_tool_only(),
            tool_name="wire_transfer",
            expected_tool="wire_transfer",
            verify_evidence=True,
            key_resolver=resolver,
        ),
    )
    assert not result.ok
    assert result.error.code == PICErrorCode.POLICY_VIOLATION


@pytest.mark.parametrize("use_async", [False, True])
def test_guard_does_not_dispatch_signed_call_to_unmapped_tool(use_async: bool) -> None:
    priv, resolver = _keypair()
    calls, sync_tool, async_tool, hook = _recorders()
    kwargs = {**ARGS, "__pic": _signed(_proposal(tool="wire_transfer", impact="money"), priv)}
    common = dict(
        policy=_other_tool_only(), verify_evidence=True, key_resolver=resolver, on_allow=hook
    )
    if use_async:
        out = asyncio.run(guard_mcp_tool_async("wire_transfer", async_tool, **common)(**kwargs))
    else:
        out = guard_mcp_tool("wire_transfer", sync_tool, **common)(**kwargs)
    assert out["isError"] is True
    assert out["error"]["code"] == "PIC_POLICY_VIOLATION"
    assert calls == []


# ---------------------------------------------------------------------------
# Passthrough is narrowly scoped: it lifts only the unmapped-tool denial
# ---------------------------------------------------------------------------


def test_passthrough_keeps_tool_binding() -> None:
    result = verify_proposal(
        _proposal(tool="other_tool"),
        options=_opts(_passthrough(), tool_name="docs_search", expected_tool="docs_search"),
    )
    assert result.error.code == PICErrorCode.TOOL_BINDING_MISMATCH


def test_passthrough_keeps_live_argument_binding() -> None:
    with pytest.raises(PICError) as excinfo:
        evaluate_pic_for_tool_call(
            tool_name="docs_search",
            tool_args={"query": "something else", "__pic": _proposal()},
            policy=_passthrough(),
        )
    assert excinfo.value.code == PICErrorCode.ARG_BINDING_MISMATCH


def test_passthrough_keeps_evidence_requirement() -> None:
    # Self-declared money for an unlisted tool: evidence is still required.
    result = verify_proposal(
        _proposal(tool="wire_transfer", impact="money"),
        options=_opts(
            _passthrough(),
            tool_name="wire_transfer",
            expected_tool="wire_transfer",
            verify_evidence=True,
        ),
    )
    assert result.error.code == PICErrorCode.EVIDENCE_REQUIRED


def test_passthrough_keeps_impact_binding_for_mapped_tools() -> None:
    # payments_send is mapped to money in the passthrough policy.
    result = verify_proposal(
        _proposal(tool="payments_send", impact="read"),
        options=_opts(_passthrough(), tool_name="payments_send", expected_tool="payments_send"),
    )
    assert result.error.code == PICErrorCode.VERIFIER_FAILED
    assert result.error.message == "Proposal impact does not match operator policy for this tool"


def test_passthrough_keeps_required_proposal_for_mapped_high_impact_tool() -> None:
    with pytest.raises(PICError) as excinfo:
        evaluate_pic_for_tool_call(
            tool_name="payments_send", tool_args={"amount": 5}, policy=_passthrough()
        )
    assert excinfo.value.code == PICErrorCode.INVALID_REQUEST


# ---------------------------------------------------------------------------
# Tool names are matched exactly
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "variant",
    [" docs_search", "docs_search ", "Docs_Search", "DOCS_SEARCH", "docs", "docs_search_v2"],
)
def test_tool_name_variants_are_not_the_mapped_tool(variant: str) -> None:
    assert unmapped_tool_error(_mapped(), "docs_search") is None
    assert unmapped_tool_error(_mapped(), variant) is not None
    result = verify_proposal(
        _proposal(tool=variant),
        options=_opts(_mapped(), tool_name=variant, expected_tool=variant),
    )
    assert result.error.code == PICErrorCode.POLICY_VIOLATION
    with pytest.raises(PICError) as excinfo:
        evaluate_pic_for_tool_call(tool_name=variant, tool_args=dict(ARGS), policy=_mapped())
    assert excinfo.value.code == PICErrorCode.POLICY_VIOLATION


# ---------------------------------------------------------------------------
# Configuration round-trips, and invalid configuration is never permissive
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("behavior", ["deny", "passthrough"])
def test_policy_round_trips_through_dump_and_load(behavior: str) -> None:
    original = PICPolicy(
        impact_by_tool={"payments_send": "money", "docs_search": "read"},
        require_pic_for_impacts={"money"},
        require_evidence_for_impacts={"money", "privacy"},
        unmapped_tool_behavior=behavior,
    )
    restored = policy_from_dict(json.loads(json.dumps(dump_policy(original))))
    assert restored == original
    assert restored.unmapped_tool_behavior == behavior


def test_serializer_and_loader_keys_stay_in_sync() -> None:
    assert set(dump_policy(PICPolicy()).keys()) == set(POLICY_KEYS)


def test_explicitly_selected_missing_policy_file_fails(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        load_policy(explicit_path=tmp_path / "does-not-exist.json")


def test_env_selected_missing_policy_file_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PIC_POLICY_PATH", str(tmp_path / "does-not-exist.json"))
    with pytest.raises(OSError):
        load_policy(repo_root=tmp_path)


@pytest.mark.parametrize(
    "content",
    ["{not json", "[]", json.dumps({"unmapped_tool_behavior": "allow"}), json.dumps({"typo": 1})],
)
def test_malformed_selected_policy_file_fails(tmp_path: Path, content: str) -> None:
    path = tmp_path / "pic_policy.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_policy(explicit_path=path)


@pytest.mark.parametrize("use_async", [False, True])
def test_guard_does_not_dispatch_after_behavior_is_mutated_to_invalid(use_async: bool) -> None:
    policy = _passthrough()
    policy.unmapped_tool_behavior = "allow"
    calls, sync_tool, async_tool, hook = _recorders()
    if use_async:
        out = asyncio.run(
            guard_mcp_tool_async("docs_search", async_tool, policy=policy, on_allow=hook)(**ARGS)
        )
    else:
        out = guard_mcp_tool("docs_search", sync_tool, policy=policy, on_allow=hook)(**ARGS)
    assert out["isError"] is True
    assert out["error"]["code"] == "PIC_POLICY_VIOLATION"
    assert calls == []


# ---------------------------------------------------------------------------
# The MCP demo keeps the loader's precedence
# ---------------------------------------------------------------------------

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DEMO_SERVER = _REPO_ROOT / "examples" / "mcp_pic_server_demo.py"


def _run_demo_server(env_overrides: Dict[str, str]) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.update(env_overrides)
    env["PYTHONPATH"] = str(_REPO_ROOT / "sdk-python") + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, str(_DEMO_SERVER)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )


def test_demo_does_not_substitute_example_for_missing_selected_policy(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    result = _run_demo_server({"PIC_POLICY_PATH": str(tmp_path / "does-not-exist.json")})
    assert result.returncode != 0
    assert "does-not-exist.json" in result.stderr


def test_demo_does_not_substitute_example_for_malformed_selected_policy(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    bad = tmp_path / "bad_policy.json"
    bad.write_text(json.dumps({"impact_by_tools": {"payments_send": "money"}}), encoding="utf-8")
    result = _run_demo_server({"PIC_POLICY_PATH": str(bad)})
    assert result.returncode != 0
    assert "Unknown policy key" in result.stderr
