"""Check retained fixture bytes and signature; does not perform native PIC verification."""

import base64
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
FIELDS = set(
    [
        "schema",
        "contract_revision",
        "run_id",
        "pic_sdk_commit",
        "proposal_file_ref",
        "pic_trust_file_ref",
        "evaluated_at",
        "result",
        "tool",
        "impact",
        "args_digest",
        "claims_digest",
        "intent_digest",
        "error_code",
    ]
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "duplicate JSON member")
        result[key] = value
    return result


def reject(value):
    raise ValueError(f"non-integer JSON number: {value}")


def load(data):
    return json.loads(
        data.decode("utf-8"), object_pairs_hook=pairs, parse_float=reject, parse_constant=reject
    )


def canonical(value):
    # This fixture contains ASCII strings, booleans/null and safe integers only.
    # This restricted encoder is independent of the adapter and SDK canonicalizer.
    def domain(item):
        if isinstance(item, str):
            require(item.isascii(), "non-ASCII string outside this fixture's domain")
        elif type(item) is int:
            require(abs(item) <= 2**53 - 1, "unsafe integer")
        elif isinstance(item, dict):
            for key, val in item.items():
                domain(key)
                domain(val)
        elif isinstance(item, list):
            for val in item:
                domain(val)
        else:
            require(item is None or type(item) is bool, "unsupported JSON type")

    domain(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def main():
    manifest = load((HERE / "MANIFEST.json").read_bytes())
    require(manifest["format"] == "refund-sandbox-pic-fixture/1", "manifest format")
    require(manifest["contract_revision"] == "review-2026-10-23", "manifest revision")
    require(manifest["run_id"] == "admission-2027-01-12", "manifest run")
    require(
        manifest["aps_bundle_commit"] == "0ba996329f3cc4233ce77ed8724b05008385d2cc",
        "APS source pin",
    )
    require(
        set(manifest["files"])
        == {
            "README.md",
            "environment.txt",
            "inputs/pic-proposal.json",
            "inputs/pic-verification.json",
            "trust/pic-keys.json",
            "validation.json",
            "verify_fixture.py",
        },
        "manifest file set",
    )
    for name, entry in manifest["files"].items():
        path = (HERE / name).resolve()
        require(path.is_relative_to(HERE), "manifest path escapes bundle")
        raw = path.read_bytes()
        require(len(raw) == entry["bytes"] and sha(raw) == entry["sha256"], name)
    proposal_raw = (HERE / "inputs/pic-proposal.json").read_bytes()
    ring_raw = (HERE / "trust/pic-keys.json").read_bytes()
    result_raw = (HERE / "inputs/pic-verification.json").read_bytes()
    p, ring, r = map(load, (proposal_raw, ring_raw, result_raw))
    require(set(r) == FIELDS and result_raw == canonical(r), "result field set or bytes")
    expected = {
        "schema": "refund-sandbox-pic-result/0.1",
        "contract_revision": "review-2026-10-23",
        "run_id": "admission-2027-01-12",
        "result": "allow",
        "error_code": None,
        "pic_sdk_commit": "330fdd817ef81d43461ea1787939e0d1cc87d589",
        "tool": "refund",
        "impact": "money",
        "proposal_file_ref": "sha256:" + sha(proposal_raw),
        "pic_trust_file_ref": "sha256:" + sha(ring_raw),
        "args_digest": sha(canonical(p["action"]["args"])),
        "claims_digest": sha(canonical(p["claims"])),
        "intent_digest": sha(p["intent"].encode("utf-8")),
    }
    require(all(r[k] == v for k, v in expected.items()), "result bindings or digests")
    require(
        p["action"]
        == {
            "tool": "refund",
            "args": {"payment_id": "pay_A", "amount_minor": 4000, "currency": "EUR"},
        },
        "refund tuple",
    )
    require(type(p["action"]["args"]["amount_minor"]) is int, "boolean amount")
    require(p["impact"] == "money" and len(p["claims"]) == len(p["evidence"]) == 1, "profile")
    require(p["protocol"] == "PIC/1.0", "protocol")
    require(
        len(p["provenance"]) == 1
        and p["claims"][0]["evidence"] == [p["provenance"][0]["id"]]
        and p["evidence"][0]["id"] == p["provenance"][0]["id"],
        "provenance and citation",
    )
    claim = {
        "approval_ref": "eb572c68330eacb963f80a413299839d13005496bfa793642eac25851692e104",
        "decision_id": "mdec_J01_20270112",
    }
    require(p["claims"][0]["text"].encode() == canonical(claim), "APS claim binding")
    e = p["evidence"][0]
    att_raw = e["payload"].encode("utf-8")
    att = load(att_raw)
    require(att_raw == canonical(att), "attestation canonical bytes")
    require(
        set(att)
        == {
            "attestation_version",
            "tool",
            "impact",
            "provenance_ids",
            "args_digest",
            "claims_digest",
            "intent_digest",
            "expires_at",
        }
        and att["attestation_version"] == "PIC-ATT/1.0"
        and att["provenance_ids"] == [p["provenance"][0]["id"]],
        "attestation profile",
    )
    require(att["expires_at"] == "2027-01-16T00:00:00Z", "fixture expiry")
    for field in ("tool", "impact", "args_digest", "claims_digest", "intent_digest"):
        require(att[field] == r[field], field)
    key = ring["trusted_keys"][e["key_id"]]
    require(e["key_id"] not in ring["revoked_keys"], "fixture key revoked")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
        base64.b64decode(e["signature"], validate=True), att_raw
    )
    evaluated = datetime.fromisoformat(r["evaluated_at"].replace("Z", "+00:00"))
    require(
        re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", r["evaluated_at"]) is not None,
        "evaluated_at format",
    )
    require(
        manifest["native_verification"]
        == {"exit_code": 0, "result": "allow", "evaluated_at": r["evaluated_at"]},
        "manifest native result",
    )
    require(
        manifest["run_window"]
        == {"start": "2027-01-12T14:00:00.000Z", "end": "2027-01-13T22:00:00.000Z"},
        "scheduled window",
    )
    expiry = datetime.fromisoformat(att["expires_at"].replace("Z", "+00:00"))
    for instant in manifest["run_window"].values():
        scheduled = datetime.fromisoformat(instant.replace("Z", "+00:00"))
        require(
            evaluated <= scheduled < expiry,
            "recorded result or expiry does not cover run window",
        )
    print(
        "PASS: manifest, closed result, raw bindings, refund tuple, APS claim, digests, "
        "Ed25519 signature and scheduled-window bounds"
    )
    print("Recorded fixture check only; no native historical verification or live admission.")


if __name__ == "__main__":
    main()
