# Proposal examples

These four files demonstrate PIC proposal structure. They are not verified
approvals or ready-to-execute authorizations:

| File | Scenario |
| --- | --- |
| `api_key_rotation.json` | Rotate a production payment API key and revoke the old key. |
| `multi_step_workflow.json` | Archive a resolved incident, then notify its owner. |
| `pii_export.json` | Export personal data for a stated business purpose. |
| `resource_deletion.json` | Delete an expired project workspace and its resources. |

Each example declares trusted provenance but includes no authority-bearing
signature evidence. With the default `strict_trust=True` verification pipeline,
self-asserted trust is treated as untrusted, so these high-impact proposals are
blocked. This is intentional: the examples show the proposal shape, not how to
bypass the secure default.

An intended allow path requires authority-bearing signature evidence linked to
the relevant provenance, evidence verification enabled, and a configured
keyring containing the trusted signer's public key. A `trusted` label by itself
does not authorize an action.

[Simulated light controller](light-controller/README.md) shows how PIC verifies a signed command, the controller enforces a two-second limit, and Python and Node.js check the same two signed requests.

## More examples and expected results

Verified with PIC Standard v0.10.0.

"Verifier passed" means the proposal was accepted. No command executes the proposed action. Run every command from the repository root.

| File | Scenario | Impact | Command | Result |
| --- | --- | --- | --- | --- |
| `read_only_query.json` | Search internal documentation for the company holiday policy. | `read` | `pic-cli verify examples/read_only_query.json` | Verifier passed, exit 0 |
| `compute_risk.json` | Trigger a large-scale batch simulation. | `compute` | `pic-cli verify examples/compute_risk.json` | Verifier passed, exit 0 |
| `financial_irreversible.json` | Execute a wire transfer for Q4 server costs. | `money` | `pic-cli verify examples/financial_irreversible.json` | Verifier failed, exit 3 |
| `privacy_risk.json` | Sync personal data to a marketing hub. | `privacy` | `pic-cli verify examples/privacy_risk.json` | Verifier failed, exit 3 |
| `robotic_action.json` | Initialize an emergency shutdown of an industrial arm. | `irreversible` | `pic-cli verify examples/robotic_action.json` | Verifier failed, exit 3 |
| `financial_sig_ok.json` | Send a payment backed by signed approval evidence. | `money` | `pic-cli verify examples/financial_sig_ok.json` | Verifier failed, exit 3 |
| `financial_sig_ok.json` | Send a payment backed by signed approval evidence. | `money` | `PIC_KEYS_PATH=pic_keys.example.json pic-cli verify --verify-evidence examples/financial_sig_ok.json` | Verifier passed, exit 0 |
| `financial_hash_ok.json` | Send payment for an approved invoice. | `money` | `pic-cli verify examples/financial_hash_ok.json` | Verifier failed, exit 3 |
| `financial_hash_ok.json` | Send payment for an approved invoice. | `money` | `PIC_KEYS_PATH=pic_keys.example.json pic-cli verify --verify-evidence examples/financial_hash_ok.json` | Verifier passed, exit 0 |

Including evidence in a proposal does not mean the verifier has checked it. Without `--verify-evidence`, `financial_sig_ok.json` and `financial_hash_ok.json` are rejected. With evidence verification and the configured keyring, they are accepted.

The two `--verify-evidence` cases use the root keyring `pic_keys.example.json`. Do not use `examples/pic_keys.demo.json` for these commands.

`financial_hash_ok.json` needs both evidence checks to succeed. The hash confirms that the invoice bytes match the recorded digest. The trusted signature supplies authority for the proposed payment. Hash verification alone does not upgrade provenance trust.

Walkthroughs from the original examples-index brief:

- Why a payment proposal is blocked: [issue #174](https://github.com/pic-standard/pic-standard/issues/174)
- Why a read-only proposal is allowed with untrusted provenance: [issue #175](https://github.com/pic-standard/pic-standard/issues/175)
- Valid versus tampered signature evidence: [signature evidence walkthrough](walkthroughs/signature-evidence.md) ([published page](https://github.com/pic-standard/pic-standard/blob/main/examples/walkthroughs/signature-evidence.md), [issue #176](https://github.com/pic-standard/pic-standard/issues/176))
