## More examples and expected results

Baseline: results recorded at `v0.9.0`.

"Verifier passed" means the proposal was accepted. No command executes the proposed action.

| File | Impact | Command | Result |
|------|--------|---------|--------|
| `read_only_query.json` | `read` | `pic-cli verify examples/read_only_query.json` | Verifier passed, exit 0 |
| `compute_risk.json` | `compute` | `pic-cli verify examples/compute_risk.json` | Verifier passed, exit 0 |
| `financial_irreversible.json` | `money` | `pic-cli verify examples/financial_irreversible.json` | Verifier failed, exit 3 |
| `privacy_risk.json` | `privacy` | `pic-cli verify examples/privacy_risk.json` | Verifier failed, exit 3 |
| `robotic_action.json` | `irreversible` | `pic-cli verify examples/robotic_action.json` | Verifier failed, exit 3 |
| `financial_sig_ok.json` | `money` | `pic-cli verify examples/financial_sig_ok.json` | Verifier failed, exit 3 |
| `financial_sig_ok.json` | `money` | `PIC_KEYS_PATH=pic_keys.example.json pic-cli verify --verify-evidence examples/financial_sig_ok.json` | Verifier passed, exit 0 |
| `financial_hash_ok.json` | `money` | `pic-cli verify examples/financial_hash_ok.json` | Verifier failed, exit 3 |
| `financial_hash_ok.json` | `money` | `PIC_KEYS_PATH=pic_keys.example.json pic-cli verify --verify-evidence examples/financial_hash_ok.json` | Verifier passed, exit 0 |

The two `--verify-evidence` cases use the root keyring `pic_keys.example.json`. Demo keys expire on 2027-01-01.
