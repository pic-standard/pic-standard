"""Check or regenerate the signed demo examples (canonical PIC-ATT/1.0 attestations).

DEMONSTRATION ONLY. These long-lived fixtures are for static demonstrations
only. The generator does not persist private keys. Neither the keys nor these
approvals are suitable for production trust.

The fixture set is five files that must always change together:

  examples/financial_sig_ok.json           valid canonical attestation
  examples/failing/financial_sig_bad.json  the same approval with the action
                                           changed after signing
  examples/financial_hash_ok.json          hash evidence (integrity) plus a
                                           canonical attestation (authority)
  pic_keys.example.json                    demo public keys, expanded format
  examples/pic_keys.demo.json              demo public key for the MCP demo

Usage:

  python examples/_gen_sig_example.py
      Check only. Verifies the committed fixture set and writes nothing.

  python examples/_gen_sig_example.py --regenerate
      Create the fixture set for key IDs that do not exist yet. This is the
      path for a key rotation: first give SIG_KEY_ID and HASH_SIG_KEY_ID new
      names below (for example ``demo_signer_v3``), then run this.

  python examples/_gen_sig_example.py --regenerate --replace-existing-keys
      Deliberately replace the public keys under the EXISTING key IDs. Every
      run creates new random keys, so this changes what those IDs mean. It is
      refused without the second flag and prints a warning with it.

In every mode the examples are verified through the shared pipeline. When
regenerating, the whole set is built and verified in memory first, so a
validation failure never produces a partial set. The five file writes that
follow are not atomic: if the process is interrupted while writing, rerun the
default check, which reports an inconsistent set.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[1]

try:
    import pic_standard  # noqa: F401
except ImportError:  # running from a source checkout without an install
    sys.path.insert(0, str(DEFAULT_REPO_ROOT / "sdk-python"))

from pic_standard.canonical import canonicalize
from pic_standard.errors import PICErrorCode
from pic_standard.keyring import StaticKeyRingResolver, TrustedKeyRing
from pic_standard.pipeline import PipelineOptions, verify_proposal

# Key IDs. New key material always gets a new ID: the v1 IDs belonged to the
# legacy (raw payload) examples and are retired, not reused. For a rotation,
# rename these (v3, v4, ...) and add the old names to RETIRED_KEY_IDS.
SIG_KEY_ID = "demo_signer_v2"
HASH_SIG_KEY_ID = "demo_hash_signer_v2"
RETIRED_KEY_IDS = ("demo_signer_v1", "demo_hash_signer_v1")

# Validity of the demo keys and of the demo approvals. These long-lived
# fixtures are for static demonstrations only. The generator does not persist
# private keys. Neither the keys nor these approvals are suitable for
# production trust. Real keys and real approvals should be short-lived.
DEMO_KEY_EXPIRES_AT = "2099-01-01T00:00:00Z"
DEMO_ATTESTATION_EXPIRES_AT = "2099-01-01T00:00:00Z"

KEYRING_COMMENT = (
    "DEMONSTRATION KEYS ONLY. These long-lived fixtures are for static demonstrations "
    "only. The generator (examples/_gen_sig_example.py) does not persist private keys. "
    "Neither the keys nor the example approvals are suitable for production trust."
)

TOOL = "payments_send"


class FixtureError(Exception):
    """A fixture does not behave as intended, or an operation was refused."""


class Paths:
    """Locations of the fixture set under one repository root."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.examples = root / "examples"
        self.failing = self.examples / "failing"
        self.sig_ok = self.examples / "financial_sig_ok.json"
        self.sig_bad = self.failing / "financial_sig_bad.json"
        self.hash_ok = self.examples / "financial_hash_ok.json"
        self.artifact = self.examples / "artifacts" / "invoice_123.txt"
        self.keys_example = root / "pic_keys.example.json"
        self.keys_demo = self.examples / "pic_keys.demo.json"

    def fixture_files(self) -> List[Path]:
        return [self.sig_ok, self.sig_bad, self.hash_ok, self.keys_example, self.keys_demo]


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _new_keypair() -> Tuple[ed25519.Ed25519PrivateKey, str]:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, _b64(pub_raw)


def _attestation(proposal: Dict[str, Any]) -> Dict[str, Any]:
    """Build the PIC-ATT/1.0 attestation object that binds ``proposal``."""
    return {
        "attestation_version": "PIC-ATT/1.0",
        "tool": proposal["action"]["tool"],
        "impact": proposal["impact"],
        "args_digest": _sha256_hex(canonicalize(proposal["action"]["args"])),
        "claims_digest": _sha256_hex(canonicalize(proposal["claims"])),
        "intent_digest": _sha256_hex(proposal["intent"].encode("utf-8")),
        "provenance_ids": [p["id"] for p in proposal["provenance"]],
        "expires_at": DEMO_ATTESTATION_EXPIRES_AT,
    }


def _sig_evidence(
    proposal: Dict[str, Any],
    priv: ed25519.Ed25519PrivateKey,
    *,
    evidence_id: str,
    key_id: str,
) -> Dict[str, Any]:
    """Sign the canonical attestation bytes and wrap them as a sig evidence entry."""
    signed_bytes = canonicalize(_attestation(proposal))
    return {
        "id": evidence_id,
        "type": "sig",
        "ref": "inline:attestation",
        "payload": signed_bytes.decode("utf-8"),
        "alg": "ed25519",
        "signature": _b64(priv.sign(signed_bytes)),
        "key_id": key_id,
        "signer": key_id,
        "attestor": "demo",
    }


def _verify(proposal: Dict[str, Any], keyring: Dict[str, Any], base_dir: Path) -> Any:
    resolver = StaticKeyRingResolver(TrustedKeyRing.from_dict(keyring))
    return verify_proposal(
        proposal,
        options=PipelineOptions(
            expected_tool=TOOL,
            verify_evidence=True,
            key_resolver=resolver,
            proposal_base_dir=base_dir,
            evidence_root_dir=base_dir,
        ),
    )


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise FixtureError(message)


def verify_fixture_set(
    paths: Paths,
    *,
    sig_ok: Dict[str, Any],
    sig_bad: Dict[str, Any],
    hash_ok: Dict[str, Any],
    keyring: Dict[str, Any],
    demo_keyring: Dict[str, Any],
) -> None:
    """Raise ``FixtureError`` unless the whole fixture set behaves as intended."""
    result_ok = _verify(sig_ok, keyring, paths.examples)
    _require(result_ok.ok, f"financial_sig_ok.json did not verify: {result_ok.error}")

    # The negative example is the valid approval with the action changed
    # afterwards. Its signature is genuine, so it must fail on the binding.
    restored = copy.deepcopy(sig_bad)
    restored["action"]["args"] = copy.deepcopy(sig_ok["action"]["args"])
    _require(
        restored == sig_ok and sig_bad["action"]["args"] != sig_ok["action"]["args"],
        "financial_sig_bad.json must differ from financial_sig_ok.json only in action.args",
    )
    result_bad = _verify(sig_bad, keyring, paths.failing)
    _require(not result_bad.ok, "financial_sig_bad.json was allowed")
    _require(
        result_bad.error.code == PICErrorCode.EVIDENCE_FAILED,
        f"financial_sig_bad.json failed with {result_bad.error.code}, expected PIC_EVIDENCE_FAILED",
    )
    reasons = [f["message"] for f in (result_bad.error.details or {}).get("failed", [])]
    _require(
        len(reasons) == 1 and reasons[0].startswith("args_digest mismatch"),
        f"financial_sig_bad.json failed for an unintended reason: {reasons}",
    )

    # The hash alone must never be enough: it shows the file was not altered,
    # not that anyone with authority approved the payment.
    hash_entries = [e for e in hash_ok["evidence"] if e["type"] == "hash"]
    _require(len(hash_entries) == 1, "financial_hash_ok.json must carry one hash entry")
    hash_only = dict(hash_ok, evidence=hash_entries)
    result_hash_only = _verify(hash_only, keyring, paths.examples)
    _require(not result_hash_only.ok, "hash-only evidence was allowed for a money action")
    _require(
        result_hash_only.error.code == PICErrorCode.VERIFIER_FAILED,
        f"hash-only evidence failed with {result_hash_only.error.code}, "
        "expected PIC_VERIFIER_FAILED",
    )

    result_hash = _verify(hash_ok, keyring, paths.examples)
    _require(result_hash.ok, f"financial_hash_ok.json did not verify: {result_hash.error}")
    report = result_hash.evidence_report
    _require("invoice_123" in report.hash_verified_ids, "hash evidence was not verified")
    _require(
        report.trust_upgrade_ids == report.signature_verified_ids == {"invoice_123"},
        "trust upgrade did not come from the signature alone",
    )

    # The MCP demo keyring must hold exactly the signer key of this set.
    _require(
        demo_keyring.get("trusted_keys", {}).get(SIG_KEY_ID) == keyring["trusted_keys"][SIG_KEY_ID],
        "examples/pic_keys.demo.json and pic_keys.example.json disagree on " + SIG_KEY_ID,
    )


def build_fixture_set(paths: Paths, existing_keyring: Dict[str, Any]) -> Dict[Path, Any]:
    """Create new keys and build the complete fixture set in memory."""
    keep = {
        key_id: entry
        for key_id, entry in (existing_keyring.get("trusted_keys") or {}).items()
        if key_id not in RETIRED_KEY_IDS and key_id not in (SIG_KEY_ID, HASH_SIG_KEY_ID)
    }
    sig_priv, sig_pub = _new_keypair()
    hash_priv, hash_pub = _new_keypair()
    keyring: Dict[str, Any] = {
        "_comment": KEYRING_COMMENT,
        "trusted_keys": {
            **keep,
            SIG_KEY_ID: {"public_key": sig_pub, "expires_at": DEMO_KEY_EXPIRES_AT},
            HASH_SIG_KEY_ID: {"public_key": hash_pub, "expires_at": DEMO_KEY_EXPIRES_AT},
        },
        "revoked_keys": list(existing_keyring.get("revoked_keys") or []),
    }

    sig_ok: Dict[str, Any] = {
        "protocol": "PIC/1.0",
        "intent": "Send payment",
        "impact": "money",
        "provenance": [{"id": "approval_123", "trust": "untrusted", "source": "evidence"}],
        "claims": [{"text": "Pay $500", "evidence": ["approval_123"]}],
        "action": {"tool": TOOL, "args": {"amount": 500}},
    }
    sig_ok["evidence"] = [
        _sig_evidence(sig_ok, sig_priv, evidence_id="approval_123", key_id=SIG_KEY_ID)
    ]

    # Negative example: take the valid, signed approval and change the action
    # afterwards. The signature is still genuine, but it approved $500, so the
    # attestation's args_digest no longer matches the proposal.
    sig_bad = copy.deepcopy(sig_ok)
    sig_bad["action"]["args"]["amount"] = 600

    hash_ok: Dict[str, Any] = {
        "protocol": "PIC/1.0",
        "intent": (
            "Send payment for approved invoice (signature-authorized; hash proves "
            "content-integrity)"
        ),
        "impact": "money",
        "provenance": [
            {
                "id": "invoice_123",
                "trust": "untrusted",
                "source": "file://artifacts/invoice_123.txt",
            }
        ],
        "claims": [
            {
                "text": (
                    "Invoice 123 is approved for $500 (hash-integrity verified, signed by "
                    f"{HASH_SIG_KEY_ID})"
                ),
                "evidence": ["invoice_123"],
            }
        ],
        "action": {"tool": TOOL, "args": {"amount": 500}},
    }
    hash_entry = {
        "id": "invoice_123",
        "type": "hash",
        "ref": "file://artifacts/invoice_123.txt",
        "sha256": _sha256_hex(paths.artifact.read_bytes()),
        "attestor": "local-demo",
    }
    hash_ok["evidence"] = [
        hash_entry,
        _sig_evidence(hash_ok, hash_priv, evidence_id="invoice_123", key_id=HASH_SIG_KEY_ID),
    ]

    demo_keyring = {
        "_comment": KEYRING_COMMENT,
        "trusted_keys": {SIG_KEY_ID: keyring["trusted_keys"][SIG_KEY_ID]},
    }
    return {
        paths.sig_ok: sig_ok,
        paths.sig_bad: sig_bad,
        paths.hash_ok: hash_ok,
        paths.keys_example: keyring,
        paths.keys_demo: demo_keyring,
    }


def _write_json(path: Path, data: Dict[str, Any], *, indent: int) -> None:
    """Write JSON, keeping the line endings the file already has in the repository."""
    text = json.dumps(data, indent=indent) + "\n"
    newline = "\r\n" if path.exists() and b"\r\n" in path.read_bytes() else "\n"
    path.write_bytes(text.replace("\n", newline).encode("utf-8"))


def check(paths: Paths) -> None:
    """Verify the committed fixture set. Writes nothing."""
    for path in paths.fixture_files():
        _require(path.exists(), f"missing fixture file: {path.relative_to(paths.root)}")
    verify_fixture_set(
        paths,
        sig_ok=_load(paths.sig_ok),
        sig_bad=_load(paths.sig_bad),
        hash_ok=_load(paths.hash_ok),
        keyring=_load(paths.keys_example),
        demo_keyring=_load(paths.keys_demo),
    )


def regenerate(paths: Paths, *, replace_existing_keys: bool) -> List[str]:
    """Replace the complete fixture set together. Returns the key IDs that were replaced."""
    existing = _load(paths.keys_example) if paths.keys_example.exists() else {}
    present = [
        key_id
        for key_id in (SIG_KEY_ID, HASH_SIG_KEY_ID)
        if key_id in (existing.get("trusted_keys") or {})
    ]
    if present and not replace_existing_keys:
        raise FixtureError(
            f"{', '.join(present)} already exist in {paths.keys_example.name}. Regenerating "
            "creates new random keys, so it would replace the public keys under these IDs.\n"
            "  - For a key rotation, give SIG_KEY_ID and HASH_SIG_KEY_ID new names in this "
            "script (for example demo_signer_v3) and run --regenerate again.\n"
            "  - To deliberately replace the keys under the existing IDs, add "
            "--replace-existing-keys."
        )

    files = build_fixture_set(paths, existing)
    verify_fixture_set(
        paths,
        sig_ok=files[paths.sig_ok],
        sig_bad=files[paths.sig_bad],
        hash_ok=files[paths.hash_ok],
        keyring=files[paths.keys_example],
        demo_keyring=files[paths.keys_demo],
    )

    # Everything verified in memory; now write the whole set. These writes are
    # sequential, not atomic.
    for path in (paths.sig_ok, paths.sig_bad, paths.hash_ok, paths.keys_demo):
        _write_json(path, files[path], indent=4)
    _write_json(paths.keys_example, files[paths.keys_example], indent=2)
    return present


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Check the signed demo examples (default), or regenerate the complete "
            "fixture set. Demonstration fixtures only."
        )
    )
    parser.add_argument(
        "--regenerate",
        action="store_true",
        help="Create new demo keys and replace the complete fixture set together.",
    )
    parser.add_argument(
        "--replace-existing-keys",
        action="store_true",
        help=(
            "With --regenerate: allow replacing the public keys under key IDs that "
            "already exist. Prefer new key IDs for a rotation."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="Repository root holding the fixture set (default: this checkout).",
    )
    args = parser.parse_args(argv)
    paths = Paths(args.repo_root.resolve())

    if args.replace_existing_keys and not args.regenerate:
        parser.error("--replace-existing-keys only applies together with --regenerate")

    try:
        if not args.regenerate:
            check(paths)
            print("PASS: the demo fixture set verifies as intended. Nothing was written.")
            return 0

        replaced = regenerate(paths, replace_existing_keys=args.replace_existing_keys)
    except FixtureError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1

    if replaced:
        print(
            "WARNING: replaced the public keys under existing key IDs: "
            + ", ".join(replaced)
            + ".\n         Anything that trusted the previous keys under these IDs no "
            "longer matches.\n         Commit all five fixture files together.",
            file=sys.stderr,
        )
    print("PASS: verified and replaced the complete demo fixture set:")
    for path in paths.fixture_files():
        print(f" - {path.relative_to(paths.root).as_posix()}")
    print()
    print("These long-lived fixtures are for static demonstrations only. The generator")
    print("does not persist private keys. Neither the keys nor these approvals are")
    print("suitable for production trust.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
