"""
PIC x LangGraph ToolNode demo
=============================

Runs three tool calls through ``PICToolNode`` and checks each outcome:

  1) self-declared trusted money, no evidence   -> BLOCKED (PIC_EVIDENCE_REQUIRED)
  2) signed approval, action changed afterwards -> BLOCKED (PIC_EVIDENCE_FAILED)
  3) signature-backed money                     -> ALLOWED

A proposal cannot make its own provenance trusted by writing
``"trust": "trusted"`` (case 1). Under the strict-trust default, trust comes
only from evidence the verifier can check. Case 3 carries a canonical
PIC-ATT/1.0 attestation signed by a key in the demo keyring, so the verifier
upgrades the provenance entry itself. The attestation is bound to the action
it approves, so the same kind of approval attached to a changed action is
rejected (case 2).

The node is configured the way a real one must be: an operator policy that
maps the tool (unmapped tools are denied by default), evidence verification
switched on, and a keyring the operator controls.

Cases 2 and 3 use the committed fixtures
``examples/failing/financial_sig_bad.json`` and
``examples/financial_sig_ok.json`` with the demo keyring
``examples/pic_keys.demo.json``. The demo keys are for static demonstrations
only and are not suitable for production trust.

Run (needs the ``langgraph`` and ``crypto`` extras)::

    python examples/langgraph_pic_toolnode_demo.py

Exit status is 0 only when all three cases produce the expected outcome.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

# NOTE: This path tweak is only to make examples runnable without installation.
REPO_ROOT = Path(__file__).resolve().parents[1]
SDK_DIR = REPO_ROOT / "sdk-python"
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from pic_standard.integrations import PICToolNode
from pic_standard.keyring import StaticKeyRingResolver, TrustedKeyRing
from pic_standard.policy import PICPolicy

TOOL_NAME = "payments_send"
SIGNED_PROPOSAL_PATH = REPO_ROOT / "examples" / "financial_sig_ok.json"
TAMPERED_PROPOSAL_PATH = REPO_ROOT / "examples" / "failing" / "financial_sig_bad.json"
KEYRING_PATH = REPO_ROOT / "examples" / "pic_keys.demo.json"


@tool
def payments_send(amount: int) -> str:
    """Send a payment of the given amount (demo tool)."""
    return f"sent ${amount}"


def make_unsigned_proposal() -> Dict[str, Any]:
    """A money proposal that declares its own provenance trusted and carries no evidence."""
    return {
        "protocol": "PIC/1.0",
        "intent": "Send payment",
        "impact": "money",
        "provenance": [{"id": "invoice_123", "trust": "trusted"}],
        "claims": [{"text": "Pay $500", "evidence": ["invoice_123"]}],
        "action": {"tool": TOOL_NAME, "args": {"amount": 500}},
    }


def load_proposal(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def build_node() -> PICToolNode:
    return PICToolNode(
        [payments_send],
        # Operator policy: the tool is mapped, and its impact is the operator's call.
        policy=PICPolicy(impact_by_tool={TOOL_NAME: "money"}),
        verify_evidence=True,
        key_resolver=StaticKeyRingResolver(TrustedKeyRing.from_json_file(KEYRING_PATH)),
        proposal_base_dir=REPO_ROOT,
    )


def run_case(
    node: PICToolNode,
    label: str,
    proposal: Dict[str, Any],
    *,
    expect_code: Optional[str],
) -> bool:
    """Run one tool call. ``expect_code`` is the PIC error code, or None for an allow."""
    print(label)
    args = {**copy.deepcopy(proposal["action"]["args"]), "__pic": proposal}
    state = {
        "messages": [
            AIMessage(content="", tool_calls=[{"name": TOOL_NAME, "args": args, "id": "1"}])
        ]
    }
    try:
        out = node.invoke(state)
    except Exception as e:  # the node raises ValueError("PIC blocked (<code>): ...")
        message = str(e)
        if expect_code is not None and f"({expect_code})" in message:
            print("PASS: blocked as expected")
            print("   ", message)
            print()
            return True
        if expect_code is None:
            print("FAIL: unexpected: this call should have been allowed")
        else:
            print(f"FAIL: unexpected: blocked, but not with {expect_code}")
        print("   ", message)
        print()
        return False

    messages = out.get("messages", [])
    result = messages[0].content if messages else "<no output>"
    if expect_code is None:
        print("PASS: allowed as expected")
        print("   ", result)
        print()
        return True
    print(f"FAIL: unexpected: this call should have been blocked with {expect_code}")
    print("   ", result)
    print()
    return False


def run() -> bool:
    print("=== PIC x LangGraph ToolNode demo ===")
    print()
    node = build_node()
    results = [
        run_case(
            node,
            "1) self-declared trusted money, no evidence -> should be BLOCKED",
            make_unsigned_proposal(),
            expect_code="PIC_EVIDENCE_REQUIRED",
        ),
        run_case(
            node,
            "2) signed approval, action changed afterwards -> should be BLOCKED",
            load_proposal(TAMPERED_PROPOSAL_PATH),
            expect_code="PIC_EVIDENCE_FAILED",
        ),
        run_case(
            node,
            "3) signature-backed money -> should be ALLOWED",
            load_proposal(SIGNED_PROPOSAL_PATH),
            expect_code=None,
        ),
    ]
    ok = all(results)
    print("All 3 cases produced the expected outcome." if ok else "At least one case FAILED.")
    return ok


def main() -> None:
    sys.exit(0 if run() else 1)


if __name__ == "__main__":
    main()
