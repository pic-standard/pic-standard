"""
OpenClaw PIC Bridge Demo
========================

End-to-end demonstration of the PIC HTTP bridge used by the OpenClaw plugin.

Starts a PIC bridge server on a random local port, then sends six HTTP
requests to show allow / block / fail-closed behaviour:

  1. Signature-backed money proposal        -> ALLOWED
  2. Signed approval, action changed after  -> BLOCKED (PIC_EVIDENCE_FAILED)
  3. Self-declared trusted, no evidence     -> BLOCKED (PIC_EVIDENCE_REQUIRED)
  4. Tool-binding mismatch                  -> BLOCKED (PIC_TOOL_BINDING_MISMATCH)
  5. Missing __pic on a high-impact tool    -> BLOCKED (PIC_INVALID_REQUEST)
  6. Tool not mapped in the policy          -> BLOCKED (PIC_POLICY_VIOLATION)

Scenarios 1 to 3 are the point of the demo. A proposal cannot make its own
provenance trusted by writing "trust": "trusted" (scenario 3). Under the
strict-trust default, trust comes only from evidence the verifier can
check. Scenario 1 carries a canonical PIC-ATT/1.0 attestation signed by a
key in the demo keyring, so the verifier upgrades the provenance entry
itself. The attestation is bound to the action it approves, so the same
kind of approval attached to a changed action is rejected (scenario 2).

The bridge is configured the way an operator configures it: a policy that
maps the tool, evidence verification switched on, and a keyring selected
with the PIC_KEYS_PATH environment variable. This script sets that variable
for its own process only and restores it afterwards.

Scenarios 1 and 2 use the committed fixtures examples/financial_sig_ok.json
and examples/failing/financial_sig_bad.json with the demo keyring
examples/pic_keys.demo.json. The demo keys are for static demonstrations
only and are not suitable for production trust.

Run (needs the ``crypto`` extra)::

    python examples/openclaw_pic_bridge_demo.py

Exit status is 0 only when all six scenarios produce the expected outcome.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]

# --- Logging ----------------------------------------------------------------

stderr_handler = logging.StreamHandler(sys.stderr)
stderr_handler.setLevel(logging.INFO)
stderr_handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))


def _setup_logger(name: str) -> logging.Logger:
    lg = logging.getLogger(name)
    lg.setLevel(logging.INFO)
    lg.propagate = False
    if not lg.handlers:
        lg.addHandler(stderr_handler)
    return lg


log = _setup_logger("pic_standard.bridge_demo")
_setup_logger("pic_standard.http_bridge")

# --- Bootstrap (run without pip install -e .) --------------------------------

# Always run against the SDK in this checkout. An older pic-standard that
# happens to be installed must not be picked up in its place.
SDK_DIR = REPO_ROOT / "sdk-python"
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from pic_standard.integrations.http_bridge import PICBridgeServer
from pic_standard.integrations.mcp_pic_guard import PICEvaluateLimits
from pic_standard.policy import PICPolicy

# --- Configuration -----------------------------------------------------------

TOOL_NAME = "payments_send"
SIGNED_PROPOSAL_PATH = REPO_ROOT / "examples" / "financial_sig_ok.json"
TAMPERED_PROPOSAL_PATH = REPO_ROOT / "examples" / "failing" / "financial_sig_bad.json"
KEYRING_PATH = REPO_ROOT / "examples" / "pic_keys.demo.json"

# Operator policy: payments_send is mapped and classified as money. Any tool
# that is not listed here is denied (scenario 6).
POLICY = PICPolicy(impact_by_tool={TOOL_NAME: "money"})
LIMITS = PICEvaluateLimits()

# --- Helpers -----------------------------------------------------------------


def _load_proposal(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _call(proposal: Dict[str, Any]) -> Dict[str, Any]:
    """Build a verification request whose live arguments match the proposal."""
    return {
        "tool_name": TOOL_NAME,
        "tool_args": {**proposal["action"]["args"], "__pic": proposal},
    }


def _unsigned_proposal(*, tool: str, params: Dict[str, Any]) -> Dict[str, Any]:
    """A proposal that declares its own provenance trusted and carries no evidence."""
    return {
        "protocol": "PIC/1.0",
        "intent": "Demo: transfer funds",
        "impact": "money",
        "provenance": [{"id": "demo_user_input", "trust": "trusted", "source": "demo"}],
        "claims": [{"text": "User confirmed this transfer", "evidence": ["demo_user_input"]}],
        "action": {"tool": tool, "args": params},
    }


def _http_post(url: str, body: Dict[str, Any]) -> Dict[str, Any]:
    """Send a POST request and return the parsed JSON response."""
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read())


def _scenario(
    base_url: str,
    title: str,
    body: Dict[str, Any],
    *,
    expect_code: Optional[str],
) -> bool:
    """Send one request. ``expect_code`` is the PIC error code, or None for an allow."""
    print(f"\n--- {title} ---")
    result = _http_post(f"{base_url}/verify", body)
    allowed = result.get("allowed")
    code = (result.get("error") or {}).get("code")
    print(f"  allowed={allowed}  code={code}")
    ok = (
        (allowed is True and code is None)
        if expect_code is None
        else (allowed is False and code == expect_code)
    )
    if ok:
        print("  PASS")
    else:
        expected = "allowed=True" if expect_code is None else f"allowed=False code={expect_code}"
        print(f"  FAIL: expected {expected}")
    return ok


# --- Demo scenarios ----------------------------------------------------------


def run_demo(base_url: str) -> bool:
    print("\n" + "=" * 60)
    print("  PIC HTTP Bridge Demo")
    print("=" * 60)

    params = {"amount": 100}

    results = [
        _scenario(
            base_url,
            "Scenario 1: Signature-backed money proposal",
            _call(_load_proposal(SIGNED_PROPOSAL_PATH)),
            expect_code=None,
        ),
        _scenario(
            base_url,
            "Scenario 2: Signed approval, action changed afterwards",
            _call(_load_proposal(TAMPERED_PROPOSAL_PATH)),
            expect_code="PIC_EVIDENCE_FAILED",
        ),
        _scenario(
            base_url,
            "Scenario 3: Self-declared trusted, no evidence",
            _call(_unsigned_proposal(tool=TOOL_NAME, params=params)),
            expect_code="PIC_EVIDENCE_REQUIRED",
        ),
        _scenario(
            base_url,
            "Scenario 4: Tool-binding mismatch",
            {
                "tool_name": TOOL_NAME,
                "tool_args": {
                    **params,
                    "__pic": _unsigned_proposal(tool="wrong_tool", params=params),
                },
            },
            expect_code="PIC_TOOL_BINDING_MISMATCH",
        ),
        _scenario(
            base_url,
            "Scenario 5: Missing __pic on a high-impact tool",
            {"tool_name": TOOL_NAME, "tool_args": {"amount": 50}},
            expect_code="PIC_INVALID_REQUEST",
        ),
        _scenario(
            base_url,
            "Scenario 6: Tool not mapped in the policy",
            {"tool_name": "files_delete", "tool_args": {"path": "/tmp/demo"}},
            expect_code="PIC_POLICY_VIOLATION",
        ),
    ]

    ok = all(results)
    print("\n" + "=" * 60)
    if ok:
        print(f"  All {len(results)} scenarios passed (OK)")
    else:
        print(f"  {results.count(False)} of {len(results)} scenarios FAILED")
    print("=" * 60 + "\n")
    return ok


# --- Main --------------------------------------------------------------------


def run() -> bool:
    log.info("Policy: %s -> money (high-impact); unmapped tools denied", TOOL_NAME)

    # The bridge reads its trusted keys the way an operator provides them:
    # from the file named by PIC_KEYS_PATH. Set for this process only.
    previous_keys_path = os.environ.get("PIC_KEYS_PATH")
    os.environ["PIC_KEYS_PATH"] = str(KEYRING_PATH)
    log.info("Keyring: %s", KEYRING_PATH)

    server = None
    try:
        server = PICBridgeServer(
            ("127.0.0.1", 0),  # port 0 = OS-assigned random port
            policy=POLICY,
            limits=LIMITS,
            verify_evidence=True,
            proposal_base_dir=REPO_ROOT,
        )
        host, port = server.server_address
        base_url = f"http://{host}:{port}"
        log.info("Bridge started on %s", base_url)

        # The listening socket is already bound, so requests queue until
        # serve_forever() starts accepting them.
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            return run_demo(base_url)
        finally:
            server.shutdown()
    finally:
        if server is not None:
            server.server_close()
            log.info("Bridge stopped")
        if previous_keys_path is None:
            os.environ.pop("PIC_KEYS_PATH", None)
        else:
            os.environ["PIC_KEYS_PATH"] = previous_keys_path


def main() -> None:
    sys.exit(0 if run() else 1)


if __name__ == "__main__":
    main()
