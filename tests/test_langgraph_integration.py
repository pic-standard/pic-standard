from pathlib import Path
from types import SimpleNamespace

import pytest
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from pic_standard.canonical import canonicalize, sha256_hex
from pic_standard.integrations import PICToolNode
from pic_standard.keyring import StaticKeyRingResolver, TrustedKeyRing
from pic_standard.pipeline import PICLegacyTrustModeWarning
from pic_standard.policy import PICPolicy


@tool
def payments_send(amount: int) -> str:
    """Send a payment of the given amount (test tool)."""
    return f"sent ${amount}"


def make_money_proposal(trust: str) -> dict:
    prov_id = "invoice_123" if trust == "trusted" else "random_web"
    return {
        "protocol": "PIC/1.0",
        "intent": "Send payment",
        "impact": "money",
        "provenance": [{"id": prov_id, "trust": trust, "source": "unit-test"}],
        "claims": [{"text": "Pay $500", "evidence": [prov_id]}],
        "action": {"tool": "payments_send", "args": {"amount": 500}},
    }


def _money_policy() -> PICPolicy:
    return PICPolicy(impact_by_tool={"payments_send": "money"})


def test_pic_toolnode_blocks_untrusted_money():
    node = PICToolNode([payments_send], policy=_money_policy())
    state = {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "payments_send",
                        "args": {"amount": 500, "__pic": make_money_proposal("untrusted")},
                        "id": "1",
                    }
                ],
            )
        ]
    }
    with pytest.raises(ValueError):
        node.invoke(state)


def test_pic_toolnode_allows_trusted_money():
    node = PICToolNode([payments_send], policy=_money_policy(), strict_trust=False)
    state = {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "payments_send",
                        "args": {"amount": 500, "__pic": make_money_proposal("trusted")},
                        "id": "2",
                    }
                ],
            )
        ]
    }
    with pytest.warns(
        PICLegacyTrustModeWarning,
        match="strict_trust=False enables legacy trust behavior",
    ):
        out = node.invoke(state)
    assert out["messages"][0].content == "sent $500"


def test_pic_toolnode_blocks_tool_binding_mismatch():
    """
    Integration must block when the actual tool call name doesn't match
    proposal.action.tool. This should be enforced via ActionProposal.verify_with_context(...).
    """
    node = PICToolNode([payments_send], policy=_money_policy(), strict_trust=False)

    proposal = make_money_proposal("trusted")
    proposal["action"]["tool"] = "some_other_tool"  # mismatch on purpose

    state = {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "payments_send",  # actual tool being called
                        "args": {"amount": 500, "__pic": proposal},
                        "id": "3",
                    }
                ],
            )
        ]
    }

    with (
        pytest.warns(
            PICLegacyTrustModeWarning,
            match="strict_trust=False enables legacy trust behavior",
        ),
        pytest.raises(ValueError) as e,
    ):
        node.invoke(state)

    # Don't assert the exact string (too brittle), but require clear intent.
    msg = str(e.value).lower()
    assert "tool" in msg and ("binding" in msg or "mismatch" in msg)


# ---------------------------------------------------------------------------
# v0.8: PICToolNode config passthrough tests
# ---------------------------------------------------------------------------


def test_pic_toolnode_strict_trust_blocks_self_asserted_trust():
    """strict_trust=True via PICToolNode constructor → pipeline sanitizes trust → blocked."""
    node = PICToolNode(
        [payments_send],
        policy=_money_policy(),
        strict_trust=True,
        verify_evidence=False,
    )
    state = {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "payments_send",
                        "args": {"amount": 500, "__pic": make_money_proposal("trusted")},
                        "id": "4",
                    }
                ],
            )
        ]
    }
    with pytest.raises(ValueError) as e:
        node.invoke(state)

    msg = str(e.value).lower()
    assert "pic blocked" in msg


def test_pic_toolnode_passes_config_to_pipeline(monkeypatch):
    """Prove all PICToolNode config fields are threaded into PipelineOptions."""
    captured = {}

    def fake_verify_proposal(proposal, *, options):
        captured["tool_name"] = options.tool_name
        captured["expected_tool"] = options.expected_tool
        captured["policy"] = options.policy
        captured["verify_evidence"] = options.verify_evidence
        captured["strict_trust"] = options.strict_trust
        captured["key_resolver"] = options.key_resolver
        captured["proposal_base_dir"] = options.proposal_base_dir
        captured["evidence_root_dir"] = options.evidence_root_dir

        class Result:
            ok = True
            action_proposal = SimpleNamespace(
                intent="Send payment",
                action={"tool": "payments_send", "args": {"amount": 500}},
            )
            evidence_report = None
            impact = "money"
            eval_ms = 0
            error = None

        return Result()

    monkeypatch.setattr(
        "pic_standard.integrations.langgraph_pic_toolnode.verify_proposal",
        fake_verify_proposal,
    )

    resolver = object()
    policy = object()
    proposal_base_dir = Path("/tmp/proposals")
    evidence_root_dir = Path("/tmp/evidence")

    node = PICToolNode(
        [payments_send],
        policy=policy,
        verify_evidence=True,
        strict_trust=True,
        key_resolver=resolver,
        proposal_base_dir=proposal_base_dir,
        evidence_root_dir=evidence_root_dir,
    )

    state = {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "payments_send",
                        "args": {"amount": 500, "__pic": make_money_proposal("trusted")},
                        "id": "5",
                    }
                ],
            )
        ]
    }

    node.invoke(state)

    assert captured["tool_name"] == "payments_send"
    assert captured["expected_tool"] == "payments_send"
    assert captured["policy"] is policy
    assert captured["verify_evidence"] is True
    assert captured["strict_trust"] is True
    assert captured["key_resolver"] is resolver
    assert captured["proposal_base_dir"] == proposal_base_dir
    assert captured["evidence_root_dir"] == evidence_root_dir


# ---------------------------------------------------------------------------
# Live argument binding (issue #200)
# ---------------------------------------------------------------------------


def _make_signed_refund_setup(
    signed_args: dict,
    *,
    tool_name: str = "refund_payment",
    trust: str = "untrusted",
):
    """Build a real Ed25519-signed PIC-ATT/1.0 proposal and matching key resolver."""
    import base64
    import hashlib
    import json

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
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    keyring = TrustedKeyRing.from_dict(
        {"trusted_keys": {"test_signer": pub_b64}, "revoked_keys": []}
    )
    resolver = StaticKeyRingResolver(keyring)

    proposal = {
        "protocol": "PIC/1.0",
        "intent": "Issue customer refund",
        "impact": "money",
        "provenance": [{"id": "approval_001", "trust": trust}],
        "claims": [{"text": "Refund approved", "evidence": ["approval_001"]}],
        "action": {"tool": tool_name, "args": signed_args},
    }
    attestation = {
        "attestation_version": "PIC-ATT/1.0",
        "tool": tool_name,
        "impact": "money",
        "args_digest": hashlib.sha256(canonicalize(signed_args)).hexdigest(),
        "claims_digest": hashlib.sha256(canonicalize(proposal["claims"])).hexdigest(),
        "provenance_ids": ["approval_001"],
        "intent_digest": hashlib.sha256(proposal["intent"].encode("utf-8")).hexdigest(),
        "expires_at": "2999-01-01T00:00:00Z",
    }
    sig_b64 = base64.b64encode(priv.sign(canonicalize(attestation))).decode("ascii")
    proposal["evidence"] = [
        {
            "id": "approval_001",
            "type": "sig",
            "ref": "inline:attestation",
            "payload": json.dumps(attestation, indent=2),
            "alg": "ed25519",
            "signature": sig_b64,
            "key_id": "test_signer",
        }
    ]
    return proposal, resolver


def _make_refund_sink():
    """Return a @tool sink and its recorded call list."""
    calls: list[dict] = []

    @tool
    def refund_payment(
        payment_id: str,
        amount: int,
        currency: str = "USD",
        meta: dict | None = None,
        items: list | None = None,
        request_id: str | None = None,
        note: str | None = None,
    ) -> str:
        """Issue a refund (test sink)."""
        record = {
            "payment_id": payment_id,
            "amount": amount,
            "currency": currency,
        }
        if meta is not None:
            record["meta"] = meta
        if items is not None:
            record["items"] = items
        if request_id is not None:
            record["request_id"] = request_id
        if note is not None:
            record["note"] = note
        calls.append(record)
        return f"refunded {payment_id}:{amount}:{currency}"

    return refund_payment, calls


def _refund_policy() -> PICPolicy:
    return PICPolicy(impact_by_tool={"refund_payment": "money"})


def _invoke_refund(node: PICToolNode, live_args: dict, proposal: dict) -> dict:
    return node.invoke(
        {
            "messages": [
                AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "name": "refund_payment",
                            "args": {**live_args, "__pic": proposal},
                            "id": "call_refund",
                        }
                    ],
                )
            ]
        }
    )


def test_pic_toolnode_signed_exact_match_dispatches_once():
    signed_args = {
        "payment_id": "pay_A",
        "amount": 500,
        "currency": "USD",
        "meta": {"a": 1, "b": 2},
        "items": [1, 2],
    }
    proposal, resolver = _make_signed_refund_setup(signed_args)
    sink_tool, calls = _make_refund_sink()
    node = PICToolNode(
        [sink_tool],
        policy=_refund_policy(),
        strict_trust=True,
        verify_evidence=True,
        key_resolver=resolver,
    )

    out = _invoke_refund(node, dict(signed_args), proposal)
    assert len(calls) == 1
    assert calls[0] == signed_args
    assert out["messages"][0].content == "refunded pay_A:500:USD"


def test_pic_toolnode_signed_reordered_nested_object_allows():
    signed_args = {
        "payment_id": "pay_A",
        "amount": 500,
        "currency": "USD",
        "meta": {"a": 1, "b": 2},
    }
    proposal, resolver = _make_signed_refund_setup(signed_args)
    sink_tool, calls = _make_refund_sink()
    node = PICToolNode(
        [sink_tool],
        policy=_refund_policy(),
        strict_trust=True,
        verify_evidence=True,
        key_resolver=resolver,
    )

    live_args = {
        "payment_id": "pay_A",
        "amount": 500,
        "currency": "USD",
        "meta": {"b": 2, "a": 1},
    }
    out = _invoke_refund(node, live_args, proposal)
    assert len(calls) == 1
    assert calls[0]["meta"] == {"b": 2, "a": 1}
    assert out["messages"][0].content == "refunded pay_A:500:USD"


@pytest.mark.parametrize(
    "label,live_override",
    [
        ("payment_id_changed", {"payment_id": "pay_B"}),
        ("amount_changed", {"amount": 501}),
        ("currency_changed", {"currency": "EUR"}),
        ("extra_business_arg", {"note": "sneaky"}),
        ("different_array_order", {"items": [2, 1]}),
        ("plain_request_id_not_signed", {"request_id": "req_1"}),
        ("mcp_pic_request_id_not_stripped", {"__pic_request_id": "req_1"}),
    ],
)
def test_pic_toolnode_signed_arg_mismatch_blocks_with_zero_sink_calls(label, live_override):
    signed_args = {
        "payment_id": "pay_A",
        "amount": 500,
        "currency": "USD",
        "items": [1, 2],
    }
    proposal, resolver = _make_signed_refund_setup(signed_args)
    declared_digest = sha256_hex(signed_args)
    sink_tool, calls = _make_refund_sink()
    node = PICToolNode(
        [sink_tool],
        policy=_refund_policy(),
        strict_trust=True,
        verify_evidence=True,
        key_resolver=resolver,
    )

    live_args = {**signed_args, **live_override}
    with pytest.raises(ValueError) as exc_info:
        _invoke_refund(node, live_args, proposal)

    assert len(calls) == 0, f"{label}: sink must not be called on mismatch"
    msg = str(exc_info.value)
    assert "PIC_ARG_BINDING_MISMATCH" in msg
    assert "pay_A" not in msg
    assert "pay_B" not in msg
    assert "501" not in msg
    assert "EUR" not in msg
    assert "sneaky" not in msg
    assert "req_1" not in msg
    assert declared_digest not in msg


def test_pic_toolnode_signed_missing_business_arg_blocks():
    signed_args = {
        "payment_id": "pay_A",
        "amount": 500,
        "currency": "USD",
    }
    proposal, resolver = _make_signed_refund_setup(signed_args)
    sink_tool, calls = _make_refund_sink()
    node = PICToolNode(
        [sink_tool],
        policy=_refund_policy(),
        strict_trust=True,
        verify_evidence=True,
        key_resolver=resolver,
    )

    live_args = {"payment_id": "pay_A", "amount": 500}
    with pytest.raises(ValueError, match="PIC_ARG_BINDING_MISMATCH"):
        _invoke_refund(node, live_args, proposal)

    assert len(calls) == 0


def test_pic_toolnode_plain_request_id_in_proposal_allows():
    signed_args = {
        "payment_id": "pay_A",
        "amount": 500,
        "currency": "USD",
        "request_id": "req_1",
    }
    proposal, resolver = _make_signed_refund_setup(signed_args)
    sink_tool, calls = _make_refund_sink()
    node = PICToolNode(
        [sink_tool],
        policy=_refund_policy(),
        strict_trust=True,
        verify_evidence=True,
        key_resolver=resolver,
    )

    out = _invoke_refund(node, dict(signed_args), proposal)
    assert len(calls) == 1
    assert calls[0]["request_id"] == "req_1"
    assert out["messages"][0].content == "refunded pay_A:500:USD"


def test_pic_toolnode_noncanonicalizable_live_arg_blocks_without_leak(monkeypatch):
    monkeypatch.setenv("PIC_DEBUG", "1")
    signed_args = {"payment_id": "pay_A", "amount": 500}
    declared_digest = sha256_hex(signed_args)

    # Use monkeypatch on verify_proposal to allow passing a raw non-JSON object
    # in tool_calls args (LangChain's AIMessage accepts arbitrary dict values).
    ap = SimpleNamespace(
        intent="Issue customer refund",
        action={"tool": "refund_payment", "args": signed_args},
    )
    monkeypatch.setattr(
        "pic_standard.integrations.langgraph_pic_toolnode.verify_proposal",
        lambda proposal, *, options: SimpleNamespace(
            ok=True,
            action_proposal=ap,
            evidence_report=None,
            impact="money",
            eval_ms=0,
            error=None,
        ),
    )

    sink_tool, calls = _make_refund_sink()
    node = PICToolNode([sink_tool], policy=_refund_policy())
    sentinel = object()

    with pytest.raises(ValueError) as exc_info:
        _invoke_refund(
            node,
            {"payment_id": "pay_A", "amount": 500, "note": sentinel},
            {"id": "p1"},
        )

    assert len(calls) == 0
    msg = str(exc_info.value)
    assert "PIC_ARG_BINDING_MISMATCH" in msg
    assert "object at" not in msg
    assert declared_digest not in msg


def test_pic_toolnode_existing_protections_precedence():
    signed_args = {"payment_id": "pay_A", "amount": 500, "currency": "USD"}
    sink_tool, calls = _make_refund_sink()

    # 1. Untrusted provenance (verify_evidence=False, strict_trust=True) -> PIC_VERIFIER_FAILED
    untrusted_prop = make_money_proposal("trusted")
    untrusted_prop["action"] = {"tool": "refund_payment", "args": signed_args}
    node_untrusted = PICToolNode(
        [sink_tool],
        policy=_refund_policy(),
        strict_trust=True,
        verify_evidence=False,
    )
    with pytest.raises(ValueError, match="PIC_VERIFIER_FAILED"):
        _invoke_refund(node_untrusted, {"payment_id": "pay_B", "amount": 501}, untrusted_prop)
    assert len(calls) == 0

    # 2. Tool-name mismatch -> PIC_TOOL_BINDING_MISMATCH even when args also differ
    proposal_wrong_tool, resolver = _make_signed_refund_setup(signed_args, tool_name="other_tool")
    node_signed = PICToolNode(
        [sink_tool],
        policy=PICPolicy(impact_by_tool={"refund_payment": "money", "other_tool": "money"}),
        strict_trust=True,
        verify_evidence=True,
        key_resolver=resolver,
    )
    with pytest.raises(ValueError, match="PIC_TOOL_BINDING_MISMATCH"):
        _invoke_refund(node_signed, {"payment_id": "pay_B", "amount": 501}, proposal_wrong_tool)
    assert len(calls) == 0


@pytest.mark.parametrize(
    "bad_action_proposal",
    [
        None,
        SimpleNamespace(intent="Refund", action={"tool": "refund_payment"}),
        SimpleNamespace(
            intent="Refund", action={"tool": "refund_payment", "args": {"x": object()}}
        ),
    ],
)
def test_pic_toolnode_invariant_error_blocks_with_internal_error(monkeypatch, bad_action_proposal):
    monkeypatch.setattr(
        "pic_standard.integrations.langgraph_pic_toolnode.verify_proposal",
        lambda proposal, *, options: SimpleNamespace(
            ok=True,
            action_proposal=bad_action_proposal,
            evidence_report=None,
            impact="money",
            eval_ms=0,
            error=None,
        ),
    )

    sink_tool, calls = _make_refund_sink()
    node = PICToolNode([sink_tool], policy=_refund_policy())

    with pytest.raises(ValueError, match="PIC_INTERNAL_ERROR"):
        _invoke_refund(node, {"payment_id": "pay_A", "amount": 500}, {"id": "p1"})

    assert len(calls) == 0
