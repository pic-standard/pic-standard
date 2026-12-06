"""Legacy signature evidence is rejected by default and enabled only by explicit opt-in.

A legacy signature covers the raw bytes of its payload and is not bound to the
proposal, so a valid one can be reused with a different proposal. Canonical
PIC-ATT/1.0 attestations keep their binding checks and are unaffected.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import warnings
from pathlib import Path
from typing import Any, Dict, List

import pytest
from langchain_core.messages import AIMessage
from langchain_core.tools import tool as lc_tool
from pic_standard import cli
from pic_standard.canonical import canonicalize
from pic_standard.errors import PICError, PICErrorCode, require_bool
from pic_standard.evidence import EvidenceSystem, PICLegacySignatureWarning
from pic_standard.integrations import PICToolNode
from pic_standard.integrations.http_bridge import PICBridgeServer, handle_verify
from pic_standard.integrations.mcp_pic_guard import (
    evaluate_pic_for_tool_call,
    guard_mcp_tool,
    guard_mcp_tool_async,
)
from pic_standard.keyring import KeyResolver, StaticKeyRingResolver, TrustedKeyRing
from pic_standard.pipeline import PICEvaluateLimits, PipelineOptions, verify_proposal
from pic_standard.policy import PICPolicy

TOOL = "payments_send"
ARGS = {"amount": 500}
LEGACY_REJECTED = "legacy signature payload rejected"
NOT_BOOLS = ["true", "false", "", 1, 0, [True], {"on": True}, None]


# ---------------------------------------------------------------------------
# Helpers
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


def _proposal(prov_ids: List[str] | None = None) -> Dict[str, Any]:
    prov_ids = prov_ids or ["p1"]
    return {
        "protocol": "PIC/1.0",
        "intent": "Send payment",
        "impact": "money",
        "provenance": [{"id": i, "trust": "untrusted"} for i in prov_ids],
        "claims": [{"text": "Pay $500", "evidence": [prov_ids[0]]}],
        "action": {"tool": TOOL, "args": dict(ARGS)},
    }


def _legacy_entry(
    priv: Any, *, evidence_id: str = "p1", payload: str = "approved"
) -> Dict[str, Any]:
    return {
        "id": evidence_id,
        "type": "sig",
        "ref": "inline:legacy",
        "payload": payload,
        "alg": "ed25519",
        "signature": base64.b64encode(priv.sign(payload.encode("utf-8"))).decode("ascii"),
        "key_id": "test_signer",
    }


def _canonical_entry(
    proposal: Dict[str, Any], priv: Any, *, evidence_id: str = "p1", payload: str | None = None
) -> Dict[str, Any]:
    attestation = {
        "attestation_version": "PIC-ATT/1.0",
        "tool": proposal["action"]["tool"],
        "impact": proposal["impact"],
        "args_digest": hashlib.sha256(canonicalize(proposal["action"]["args"])).hexdigest(),
        "claims_digest": hashlib.sha256(canonicalize(proposal["claims"])).hexdigest(),
        "provenance_ids": [p["id"] for p in proposal["provenance"]],
    }
    signed = canonicalize(attestation)
    return {
        "id": evidence_id,
        "type": "sig",
        "ref": "inline:attestation",
        "payload": payload if payload is not None else signed.decode("utf-8"),
        "alg": "ed25519",
        "signature": base64.b64encode(priv.sign(signed)).decode("ascii"),
        "key_id": "test_signer",
    }


def _legacy_proposal(priv: Any) -> Dict[str, Any]:
    proposal = _proposal()
    proposal["evidence"] = [_legacy_entry(priv)]
    return proposal


def _canonical_proposal(priv: Any) -> Dict[str, Any]:
    proposal = _proposal()
    proposal["evidence"] = [_canonical_entry(proposal, priv)]
    return proposal


def _policy() -> PICPolicy:
    return PICPolicy(impact_by_tool={TOOL: "money"})


def _opts(resolver: Any, **kwargs: Any) -> PipelineOptions:
    return PipelineOptions(
        tool_name=TOOL,
        expected_tool=TOOL,
        policy=_policy(),
        verify_evidence=True,
        key_resolver=resolver,
        **kwargs,
    )


def _reasons(result: Any) -> List[str]:
    return [f["message"] for f in (result.error.details or {}).get("failed", [])]


# ---------------------------------------------------------------------------
# Default: legacy rejected, canonical unaffected
# ---------------------------------------------------------------------------


def test_default_is_off_everywhere() -> None:
    assert PipelineOptions().allow_legacy_signatures is False
    assert EvidenceSystem().allow_legacy_signatures is False
    assert PICToolNode([]).allow_legacy_signatures is False


def test_valid_legacy_signature_is_rejected_by_default() -> None:
    priv, resolver = _keypair()
    result = verify_proposal(_legacy_proposal(priv), options=_opts(resolver))
    assert not result.ok
    assert result.error.code == PICErrorCode.EVIDENCE_FAILED
    reasons = _reasons(result)
    assert len(reasons) == 1 and reasons[0].startswith(LEGACY_REJECTED)


@pytest.mark.parametrize(
    "payload", ["approved", "[1,2,3]", '{"amount":500}', '"text"', "null", "7"]
)
def test_every_legacy_payload_shape_is_rejected_by_default(payload: str) -> None:
    priv, resolver = _keypair()
    proposal = _proposal()
    proposal["evidence"] = [_legacy_entry(priv, payload=payload)]
    result = verify_proposal(proposal, options=_opts(resolver))
    assert _reasons(result)[0].startswith(LEGACY_REJECTED)


def test_canonical_attestation_is_unaffected_by_the_default() -> None:
    priv, resolver = _keypair()
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # no warning of any kind on the default path
        result = verify_proposal(_canonical_proposal(priv), options=_opts(resolver))
    assert result.ok, result.error


def test_rejection_happens_before_any_key_lookup() -> None:
    priv, _ = _keypair()

    class _ExplodingResolver(KeyResolver):
        def get_key(self, key_id: str):
            raise AssertionError("key lookup must not happen for a rejected legacy entry")

        def key_status(self, key_id: str):
            raise AssertionError("key lookup must not happen for a rejected legacy entry")

    result = verify_proposal(_legacy_proposal(priv), options=_opts(_ExplodingResolver()))
    assert _reasons(result)[0].startswith(LEGACY_REJECTED)


def test_rejection_does_not_depend_on_signature_validity() -> None:
    priv, resolver = _keypair()
    proposal = _legacy_proposal(priv)
    proposal["evidence"][0]["signature"] = base64.b64encode(bytes(64)).decode("ascii")
    result = verify_proposal(proposal, options=_opts(resolver))
    assert _reasons(result)[0].startswith(LEGACY_REJECTED)


# ---------------------------------------------------------------------------
# Mixed evidence
# ---------------------------------------------------------------------------


def test_valid_canonical_signature_does_not_rescue_a_rejected_legacy_entry() -> None:
    priv, resolver = _keypair()
    proposal = _proposal(["p1", "p2"])
    proposal["evidence"] = [
        _canonical_entry(proposal, priv, evidence_id="p1"),
        _legacy_entry(priv, evidence_id="p2"),
    ]
    result = verify_proposal(proposal, options=_opts(resolver))
    assert not result.ok
    assert result.error.code == PICErrorCode.EVIDENCE_FAILED
    failed = (result.error.details or {})["failed"]
    assert [f["id"] for f in failed] == ["p2"]
    assert failed[0]["message"].startswith(LEGACY_REJECTED)


def test_mixed_evidence_is_allowed_only_with_the_explicit_opt_in() -> None:
    priv, resolver = _keypair()
    proposal = _proposal(["p1", "p2"])
    proposal["evidence"] = [
        _canonical_entry(proposal, priv, evidence_id="p1"),
        _legacy_entry(priv, evidence_id="p2"),
    ]
    with pytest.warns(PICLegacySignatureWarning):
        result = verify_proposal(proposal, options=_opts(resolver, allow_legacy_signatures=True))
    assert result.ok, result.error


# ---------------------------------------------------------------------------
# Explicit opt-in: warned, and it does not relax canonical-format handling
# ---------------------------------------------------------------------------


def test_opt_in_accepts_a_valid_legacy_signature_and_warns() -> None:
    priv, resolver = _keypair()
    with pytest.warns(PICLegacySignatureWarning, match="can be reused with a different proposal"):
        result = verify_proposal(
            _legacy_proposal(priv), options=_opts(resolver, allow_legacy_signatures=True)
        )
    assert result.ok, result.error


def test_evidence_system_opt_in_warns_at_construction() -> None:
    with pytest.warns(PICLegacySignatureWarning):
        EvidenceSystem(allow_legacy_signatures=True)


def test_opt_in_still_rejects_an_invalid_legacy_signature() -> None:
    priv, resolver = _keypair()
    proposal = _legacy_proposal(priv)
    proposal["evidence"][0]["payload"] = "something else"
    with pytest.warns(PICLegacySignatureWarning):
        result = verify_proposal(proposal, options=_opts(resolver, allow_legacy_signatures=True))
    assert _reasons(result)[0].startswith("signature invalid")


def _malformed_canonical_payloads(priv: Any) -> Dict[str, str]:
    base = json.loads(_canonical_entry(_proposal(), priv)["payload"])
    unknown = dict(base, attestation_version="PIC-ATT/9.9")
    non_string = dict(base, attestation_version=1)
    canonical_text = canonicalize(base).decode("utf-8")
    duplicate_key = canonical_text[:-1] + ',"tool":"payments_send"}'
    return {
        "unknown_version": json.dumps(unknown),
        "non_string_version": json.dumps(non_string),
        "duplicate_key": duplicate_key,
    }


@pytest.mark.parametrize(
    "case,expected_reason",
    [
        ("unknown_version", "unsupported attestation_version"),
        ("non_string_version", "attestation_version must be a string"),
        ("duplicate_key", "canonical payload contains duplicate object keys"),
    ],
)
@pytest.mark.parametrize("allow_legacy", [False, True])
def test_malformed_canonical_payload_never_falls_back_to_legacy(
    case: str, expected_reason: str, allow_legacy: bool
) -> None:
    priv, resolver = _keypair()
    proposal = _proposal()
    payload = _malformed_canonical_payloads(priv)[case]
    # Signed as a legacy signature over the exact payload text, so a fallback to
    # legacy mode would verify it. It must not.
    proposal["evidence"] = [_legacy_entry(priv, payload=payload)]
    if allow_legacy:
        with pytest.warns(PICLegacySignatureWarning):
            result = verify_proposal(
                proposal, options=_opts(resolver, allow_legacy_signatures=True)
            )
    else:
        result = verify_proposal(proposal, options=_opts(resolver))
    assert not result.ok
    assert result.error.code == PICErrorCode.EVIDENCE_FAILED
    assert _reasons(result)[0].startswith(expected_reason)


# ---------------------------------------------------------------------------
# The option must be a real boolean
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", NOT_BOOLS)
def test_require_bool_rejects_non_booleans(bad: Any) -> None:
    with pytest.raises(ValueError, match="must be a bool"):
        require_bool("allow_legacy_signatures", bad)


@pytest.mark.parametrize("bad", NOT_BOOLS)
def test_non_boolean_option_is_rejected_at_every_entry_point(bad: Any, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="allow_legacy_signatures"):
        EvidenceSystem(allow_legacy_signatures=bad)
    with pytest.raises(ValueError, match="allow_legacy_signatures"):
        PipelineOptions(allow_legacy_signatures=bad)
    with pytest.raises(ValueError, match="allow_legacy_signatures"):
        guard_mcp_tool(TOOL, lambda **kw: None, policy=_policy(), allow_legacy_signatures=bad)
    with pytest.raises(ValueError, match="allow_legacy_signatures"):
        guard_mcp_tool_async(TOOL, lambda **kw: None, policy=_policy(), allow_legacy_signatures=bad)
    with pytest.raises(ValueError, match="allow_legacy_signatures"):
        PICToolNode([], allow_legacy_signatures=bad)
    with pytest.raises(ValueError, match="allow_legacy_signatures"):
        evaluate_pic_for_tool_call(
            tool_name=TOOL,
            tool_args={**ARGS, "__pic": _proposal()},
            policy=_policy(),
            allow_legacy_signatures=bad,
        )


@pytest.mark.parametrize("bad", ["true", 1])
def test_truthy_non_boolean_never_enables_legacy_after_construction(bad: Any) -> None:
    # The options object is mutable; a value set afterwards is re-validated.
    priv, resolver = _keypair()
    opts = _opts(resolver)
    opts.allow_legacy_signatures = bad
    result = verify_proposal(_legacy_proposal(priv), options=opts)
    assert not result.ok
    assert result.action_proposal is None


@pytest.mark.parametrize("bad", NOT_BOOLS)
def test_evidence_system_attribute_set_to_a_non_boolean_never_enables_legacy(bad: Any) -> None:
    # Direct EvidenceSystem use: the attribute is reassigned after construction.
    # The legacy signature is otherwise valid, so anything that treated the
    # value as "on" would verify it.
    priv, resolver = _keypair()
    es = EvidenceSystem(key_resolver=resolver)
    es.allow_legacy_signatures = bad
    report = es.verify_all(_legacy_proposal(priv), base_dir=Path(".").resolve())
    assert report.ok is False
    assert report.verified_ids == set()
    assert report.trust_upgrade_ids == set()
    assert len(report.results) == 1
    assert "allow_legacy_signatures must be a bool" in report.results[0].message


def test_evidence_system_attribute_set_to_real_booleans_behaves_as_documented() -> None:
    priv, resolver = _keypair()
    es = EvidenceSystem(key_resolver=resolver)
    es.allow_legacy_signatures = False
    report = es.verify_all(_legacy_proposal(priv), base_dir=Path(".").resolve())
    assert report.ok is False
    assert report.results[0].message.startswith(LEGACY_REJECTED)
    es.allow_legacy_signatures = True
    assert es.verify_all(_legacy_proposal(priv), base_dir=Path(".").resolve()).ok is True


@pytest.mark.parametrize("bad", NOT_BOOLS)
def test_bridge_server_rejects_non_boolean_setting_before_binding(
    bad: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from http.server import HTTPServer

    bound: List[Any] = []

    def recording_init(self, *args: Any, **kwargs: Any) -> None:
        bound.append(args)

    monkeypatch.setattr(HTTPServer, "__init__", recording_init)
    with pytest.raises(ValueError, match="allow_legacy_signatures"):
        PICBridgeServer(("127.0.0.1", 0), policy=_policy(), allow_legacy_signatures=bad)
    assert bound == []  # the base class never ran, so no socket was bound


def test_bridge_server_accepts_real_booleans() -> None:
    for value in (False, True):
        server = PICBridgeServer(("127.0.0.1", 0), policy=_policy(), allow_legacy_signatures=value)
        try:
            assert server.allow_legacy_signatures is value
        finally:
            server.server_close()


# ---------------------------------------------------------------------------
# Operator-controlled: nothing in a proposal or request can enable it
# ---------------------------------------------------------------------------


def test_a_proposal_field_cannot_enable_legacy_mode() -> None:
    priv, resolver = _keypair()
    proposal = dict(_legacy_proposal(priv), allow_legacy_signatures=True)
    result = verify_proposal(proposal, options=_opts(resolver))
    assert result.error.code == PICErrorCode.SCHEMA_INVALID


def test_an_evidence_entry_field_cannot_enable_legacy_mode() -> None:
    priv, resolver = _keypair()
    proposal = _legacy_proposal(priv)
    proposal["evidence"][0]["allow_legacy_signatures"] = True
    result = verify_proposal(proposal, options=_opts(resolver))
    assert result.error.code == PICErrorCode.SCHEMA_INVALID


def _bridge_verify(body: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
    return handle_verify(
        body,
        policy=_policy(),
        limits=PICEvaluateLimits(),
        verify_evidence=True,
        proposal_base_dir=Path(".").resolve(),
        evidence_root_dir=None,
        **kwargs,
    )


def _with_default_keyring(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, resolver: Any) -> None:
    """Point the bridge's default key resolver at this test's keyring."""
    ring = resolver._keyring
    data = {
        "trusted_keys": {
            k: base64.b64encode(v.public_key).decode("ascii") for k, v in ring.keys.items()
        }
    }
    path = tmp_path / "keys.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setenv("PIC_KEYS_PATH", str(path))


@pytest.mark.parametrize(
    "extra_body",
    [
        {"allow_legacy_signatures": True},
        {"options": {"allow_legacy_signatures": True}},
    ],
)
def test_http_request_body_cannot_enable_legacy_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, extra_body: Dict[str, Any]
) -> None:
    priv, resolver = _keypair()
    _with_default_keyring(monkeypatch, tmp_path, resolver)
    body = {
        "tool_name": TOOL,
        "tool_args": {**ARGS, "__pic": _legacy_proposal(priv)},
        **extra_body,
    }
    out = _bridge_verify(body)
    assert out["allowed"] is False
    assert out["error"]["code"] == "PIC_EVIDENCE_FAILED"


def test_http_tool_args_cannot_enable_legacy_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    priv, resolver = _keypair()
    _with_default_keyring(monkeypatch, tmp_path, resolver)
    body = {
        "tool_name": TOOL,
        "tool_args": {**ARGS, "__pic": _legacy_proposal(priv), "allow_legacy_signatures": True},
    }
    out = _bridge_verify(body)
    assert out["allowed"] is False


def test_bridge_server_configuration_is_what_enables_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    priv, resolver = _keypair()
    _with_default_keyring(monkeypatch, tmp_path, resolver)
    body = {"tool_name": TOOL, "tool_args": {**ARGS, "__pic": _legacy_proposal(priv)}}
    assert _bridge_verify(body)["allowed"] is False
    with pytest.warns(PICLegacySignatureWarning):
        assert _bridge_verify(body, allow_legacy_signatures=True)["allowed"] is True


# ---------------------------------------------------------------------------
# Dispatch boundaries: sync and async guards, LangGraph node
# ---------------------------------------------------------------------------


def _recorders():
    calls: List[str] = []

    def sync_tool(**kwargs: Any) -> str:
        calls.append("tool")
        return "paid"

    async def async_tool(**kwargs: Any) -> str:
        calls.append("tool")
        return "paid"

    def hook(decision: Any, tool_call: Any) -> None:
        calls.append("hook")

    return calls, sync_tool, async_tool, hook


@pytest.mark.parametrize("use_async", [False, True])
def test_guards_do_not_dispatch_on_legacy_evidence_by_default(use_async: bool) -> None:
    priv, resolver = _keypair()
    calls, sync_tool, async_tool, hook = _recorders()
    common = dict(policy=_policy(), verify_evidence=True, key_resolver=resolver, on_allow=hook)
    kwargs = {**ARGS, "__pic": _legacy_proposal(priv)}
    if use_async:
        out = asyncio.run(guard_mcp_tool_async(TOOL, async_tool, **common)(**kwargs))
    else:
        out = guard_mcp_tool(TOOL, sync_tool, **common)(**kwargs)
    assert out["isError"] is True
    assert out["error"]["code"] == "PIC_EVIDENCE_FAILED"
    assert calls == []


@pytest.mark.parametrize("use_async", [False, True])
def test_guards_dispatch_legacy_evidence_only_with_the_opt_in(use_async: bool) -> None:
    priv, resolver = _keypair()
    calls, sync_tool, async_tool, hook = _recorders()
    common = dict(
        policy=_policy(),
        verify_evidence=True,
        key_resolver=resolver,
        on_allow=hook,
        allow_legacy_signatures=True,
    )
    kwargs = {**ARGS, "__pic": _legacy_proposal(priv)}
    with pytest.warns(PICLegacySignatureWarning):
        if use_async:
            out = asyncio.run(guard_mcp_tool_async(TOOL, async_tool, **common)(**kwargs))
        else:
            out = guard_mcp_tool(TOOL, sync_tool, **common)(**kwargs)
    assert out == {"isError": False, "result": "paid"}
    assert calls == ["hook", "tool"]


@pytest.mark.parametrize("use_async", [False, True])
def test_guards_dispatch_canonical_evidence_by_default(use_async: bool) -> None:
    priv, resolver = _keypair()
    calls, sync_tool, async_tool, hook = _recorders()
    common = dict(policy=_policy(), verify_evidence=True, key_resolver=resolver, on_allow=hook)
    kwargs = {**ARGS, "__pic": _canonical_proposal(priv)}
    if use_async:
        out = asyncio.run(guard_mcp_tool_async(TOOL, async_tool, **common)(**kwargs))
    else:
        out = guard_mcp_tool(TOOL, sync_tool, **common)(**kwargs)
    assert out == {"isError": False, "result": "paid"}
    assert calls == ["hook", "tool"]


def test_evaluator_blocks_legacy_evidence_by_default() -> None:
    priv, resolver = _keypair()
    with pytest.raises(PICError) as excinfo:
        evaluate_pic_for_tool_call(
            tool_name=TOOL,
            tool_args={**ARGS, "__pic": _legacy_proposal(priv)},
            policy=_policy(),
            verify_evidence=True,
            key_resolver=resolver,
        )
    assert excinfo.value.code == PICErrorCode.EVIDENCE_FAILED


@lc_tool
def payments_send(amount: int) -> str:
    """Send a payment."""
    return f"sent {amount}"


def _state(proposal: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[{"name": TOOL, "args": {**ARGS, "__pic": proposal}, "id": "c1"}],
            )
        ]
    }


def test_langgraph_node_blocks_legacy_evidence_by_default() -> None:
    priv, resolver = _keypair()
    node = PICToolNode(
        [payments_send], policy=_policy(), verify_evidence=True, key_resolver=resolver
    )
    with pytest.raises(ValueError, match="PIC_EVIDENCE_FAILED"):
        node.invoke(_state(_legacy_proposal(priv)))


def test_langgraph_node_allows_legacy_evidence_only_with_the_opt_in() -> None:
    priv, resolver = _keypair()
    node = PICToolNode(
        [payments_send],
        policy=_policy(),
        verify_evidence=True,
        key_resolver=resolver,
        allow_legacy_signatures=True,
    )
    with pytest.warns(PICLegacySignatureWarning):
        out = node.invoke(_state(_legacy_proposal(priv)))
    assert out["messages"][0].content == "sent 500"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _write_legacy_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    priv, resolver = _keypair()
    _with_default_keyring(monkeypatch, tmp_path, resolver)
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps(_legacy_proposal(priv)), encoding="utf-8")
    return path


def test_cli_verify_rejects_legacy_evidence_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_legacy_files(tmp_path, monkeypatch)
    assert cli.main(["verify", str(path), "--verify-evidence"]) != 0


def test_cli_verify_accepts_legacy_evidence_with_the_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_legacy_files(tmp_path, monkeypatch)
    with pytest.warns(PICLegacySignatureWarning):
        code = cli.main(["verify", str(path), "--verify-evidence", "--allow-legacy-signatures"])
    assert code == 0


def test_cli_evidence_verify_follows_the_same_default_and_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    path = _write_legacy_files(tmp_path, monkeypatch)
    assert cli.main(["evidence-verify", str(path)]) != 0
    assert LEGACY_REJECTED in capsys.readouterr().out
    with pytest.warns(PICLegacySignatureWarning):
        assert cli.main(["evidence-verify", str(path), "--allow-legacy-signatures"]) == 0


def test_cli_serve_passes_the_flag_to_the_bridge(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: Dict[str, Any] = {}

    def fake_start_bridge(**kwargs: Any) -> None:
        captured.update(kwargs)

    import pic_standard.integrations.http_bridge as bridge_module

    monkeypatch.setattr(bridge_module, "start_bridge", fake_start_bridge)
    cli.main(["serve", "--port", "0"])
    assert captured["allow_legacy_signatures"] is False
    cli.main(["serve", "--port", "0", "--allow-legacy-signatures"])
    assert captured["allow_legacy_signatures"] is True
