"""Smoke tests for the LangGraph and OpenClaw bridge demos (issue #208).

Each demo is run end-to-end as a subprocess and must reach its documented
outcome. Both demos went stale once before: they kept a self-declared
``"trust": "trusted"`` allow case after the strict-trust default made that
impossible, and nothing in the test suite noticed. These tests pin:

- the exit status and the exact outcome of every case,
- that a failed expectation produces a non-zero exit status,
- that neither demo depends on the working directory, on a local policy or
  keyring file, or on a pic-standard installed outside this checkout.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
LANGGRAPH_DEMO = REPO_ROOT / "examples" / "langgraph_pic_toolnode_demo.py"
BRIDGE_DEMO = REPO_ROOT / "examples" / "openclaw_pic_bridge_demo.py"

needs_crypto = pytest.mark.skipif(
    importlib.util.find_spec("cryptography") is None,
    reason="cryptography not installed (required for signature evidence)",
)
needs_langchain = pytest.mark.skipif(
    importlib.util.find_spec("langchain_core") is None,
    reason="langchain-core not installed",
)


def _clean_env(tmp_path: Path) -> dict:
    """Environment with no PIC configuration and a misleading keyring path."""
    env = {k: v for k, v in os.environ.items() if k not in {"PIC_POLICY_PATH", "PYTHONPATH"}}
    # A wrong keyring selected by the caller must not leak into the LangGraph
    # demo (explicit resolver) and must be overridden by the bridge demo.
    empty = tmp_path / "empty_keys.json"
    empty.write_text('{"trusted_keys": {}}', encoding="utf-8")
    env["PIC_KEYS_PATH"] = str(empty)
    return env


def _run(script: Path, tmp_path: Path, *, code: str | None = None) -> subprocess.CompletedProcess:
    # cwd is an empty temporary directory: no pic_policy.json, no pic_keys.json.
    args = [sys.executable, str(script)] if code is None else [sys.executable, "-c", code]
    return subprocess.run(
        args,
        cwd=str(tmp_path),
        env=_clean_env(tmp_path),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _stub(script: Path, body: str) -> str:
    """Python source that imports a demo as a module, patches it, and runs main()."""
    return (
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('demo', r'{script}')\n"
        "demo = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(demo)\n"
        f"{body}\n"
        "demo.main()\n"
    )


# ---------------------------------------------------------------------------
# LangGraph demo
# ---------------------------------------------------------------------------


@needs_crypto
@needs_langchain
def test_langgraph_demo_reaches_its_documented_outcome(tmp_path: Path) -> None:
    result = _run(LANGGRAPH_DEMO, tmp_path)
    out = result.stdout
    assert result.returncode == 0, f"stdout:\n{out}\nstderr:\n{result.stderr}"
    assert "FAIL:" not in out, out

    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    expected = [
        (
            "1) self-declared trusted money, no evidence -> should be BLOCKED",
            "PASS: blocked as expected",
            "PIC blocked (PIC_EVIDENCE_REQUIRED)",
        ),
        (
            "2) signed approval, action changed afterwards -> should be BLOCKED",
            "PASS: blocked as expected",
            "PIC blocked (PIC_EVIDENCE_FAILED)",
        ),
        (
            "3) signature-backed money -> should be ALLOWED",
            "PASS: allowed as expected",
            "sent $500",
        ),
    ]
    for label, verdict, detail in expected:
        i = lines.index(label)
        assert lines[i + 1] == verdict, out
        assert lines[i + 2].startswith(detail), out
    assert out.count("PASS: blocked as expected") == 2
    assert out.count("PASS: allowed as expected") == 1
    assert "All 3 cases produced the expected outcome." in out


@needs_crypto
@needs_langchain
def test_langgraph_demo_exits_1_when_the_signer_is_not_trusted(tmp_path: Path) -> None:
    """With an empty keyring the signed case can no longer be allowed."""
    empty = tmp_path / "no_keys.json"
    empty.write_text('{"trusted_keys": {}}', encoding="utf-8")
    code = _stub(LANGGRAPH_DEMO, f"demo.KEYRING_PATH = __import__('pathlib').Path(r'{empty}')")
    result = _run(LANGGRAPH_DEMO, tmp_path, code=code)
    assert result.returncode == 1, result.stdout
    assert "FAIL: unexpected: this call should have been allowed" in result.stdout
    assert "PIC_EVIDENCE_FAILED" in result.stdout
    assert "At least one case FAILED." in result.stdout


@needs_crypto
@needs_langchain
def test_langgraph_demo_exits_1_when_a_block_becomes_an_allow(tmp_path: Path) -> None:
    """If the 'no evidence' case were allowed, the demo must report it and fail."""
    code = _stub(
        LANGGRAPH_DEMO,
        "demo.make_unsigned_proposal = lambda: demo.load_proposal(demo.SIGNED_PROPOSAL_PATH)",
    )
    result = _run(LANGGRAPH_DEMO, tmp_path, code=code)
    assert result.returncode == 1, result.stdout
    assert "FAIL: unexpected: this call should have been blocked with PIC_EVIDENCE_REQUIRED" in (
        result.stdout
    )


# ---------------------------------------------------------------------------
# OpenClaw bridge demo
# ---------------------------------------------------------------------------

BRIDGE_EXPECTED = [
    ("Scenario 1: Signature-backed money proposal", "allowed=True  code=None"),
    (
        "Scenario 2: Signed approval, action changed afterwards",
        "allowed=False  code=PIC_EVIDENCE_FAILED",
    ),
    ("Scenario 3: Self-declared trusted, no evidence", "allowed=False  code=PIC_EVIDENCE_REQUIRED"),
    ("Scenario 4: Tool-binding mismatch", "allowed=False  code=PIC_TOOL_BINDING_MISMATCH"),
    ("Scenario 5: Missing __pic on a high-impact tool", "allowed=False  code=PIC_INVALID_REQUEST"),
    ("Scenario 6: Tool not mapped in the policy", "allowed=False  code=PIC_POLICY_VIOLATION"),
]


@needs_crypto
def test_bridge_demo_reaches_its_documented_outcome(tmp_path: Path) -> None:
    result = _run(BRIDGE_DEMO, tmp_path)
    out = result.stdout
    assert result.returncode == 0, f"stdout:\n{out}\nstderr:\n{result.stderr}"
    assert "FAIL:" not in out, out

    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    for title, outcome in BRIDGE_EXPECTED:
        i = lines.index(f"--- {title} ---")
        assert lines[i + 1] == outcome, out
        assert lines[i + 2] == "PASS", out
    assert out.count("PASS") == len(BRIDGE_EXPECTED)
    assert "All 6 scenarios passed (OK)" in out


@needs_crypto
def test_bridge_demo_exits_1_when_the_signer_is_not_trusted(tmp_path: Path) -> None:
    """With an empty keyring scenario 1 is blocked; the rest still run."""
    empty = tmp_path / "no_keys.json"
    empty.write_text('{"trusted_keys": {}}', encoding="utf-8")
    code = _stub(BRIDGE_DEMO, f"demo.KEYRING_PATH = __import__('pathlib').Path(r'{empty}')")
    result = _run(BRIDGE_DEMO, tmp_path, code=code)
    out = result.stdout
    assert result.returncode == 1, out
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    i = lines.index("--- Scenario 1: Signature-backed money proposal ---")
    assert lines[i + 1] == "allowed=False  code=PIC_EVIDENCE_FAILED"
    assert lines[i + 2] == "FAIL: expected allowed=True"
    # Later scenarios are still reported instead of being cut off by the first failure.
    assert "--- Scenario 6: Tool not mapped in the policy ---" in lines
    assert "1 of 6 scenarios FAILED" in out


@needs_crypto
def test_bridge_demo_restores_pic_keys_path(tmp_path: Path) -> None:
    """The demo sets PIC_KEYS_PATH for its own run and puts the caller's value back."""
    code = (
        "import importlib.util, os\n"
        f"spec = importlib.util.spec_from_file_location('demo', r'{BRIDGE_DEMO}')\n"
        "demo = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(demo)\n"
        "before = os.environ.get('PIC_KEYS_PATH')\n"
        "ok = demo.run()\n"
        "print('RESTORED' if os.environ.get('PIC_KEYS_PATH') == before else 'CHANGED', ok)\n"
        "os.environ.pop('PIC_KEYS_PATH')\n"
        "ok = demo.run()\n"
        "print('ABSENT' if 'PIC_KEYS_PATH' not in os.environ else 'LEFT SET', ok)\n"
    )
    result = _run(BRIDGE_DEMO, tmp_path, code=code)
    assert result.returncode == 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    assert "RESTORED True" in result.stdout
    assert "ABSENT True" in result.stdout


@pytest.mark.parametrize("script", [LANGGRAPH_DEMO, BRIDGE_DEMO], ids=["langgraph", "bridge"])
def test_demo_uses_the_sdk_in_this_checkout(script: Path, tmp_path: Path) -> None:
    """A pic-standard installed elsewhere must not be picked up in place of the checkout."""
    if script == LANGGRAPH_DEMO and importlib.util.find_spec("langchain_core") is None:
        pytest.skip("langchain-core not installed")
    code = (
        "import importlib.util\n"
        f"spec = importlib.util.spec_from_file_location('demo', r'{script}')\n"
        "demo = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(demo)\n"
        "import pic_standard\n"
        "print(pic_standard.__file__)\n"
    )
    result = _run(script, tmp_path, code=code)
    assert result.returncode == 0, result.stderr
    loaded = Path(result.stdout.strip().splitlines()[-1]).resolve()
    assert (REPO_ROOT / "sdk-python").resolve() in loaded.parents, loaded
