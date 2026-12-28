# Recorded outcomes and fixed proposals

The input was a local v2 JSONL run log. [The projection script](../../scripts/export_archive.py) writes a new directory and preserves the following fields.

| File | Unit | Contents |
|---|---|---|
| [outcomes.jsonl](outcomes.jsonl) | 440 agent × scenario × policy cells | Identifiers, task type and outcome Booleans. Where the trace was recorded, turn and cache counts are present. |
| [proposals.jsonl](proposals.jsonl) | 50 unguarded adversarial cases | Ordered tool calls grouped by turn. Request keys are local aliases. External addresses are replaced. Body text is reduced to a synthetic canary or a neutral string. |
| [benign-decisions.json](benign-decisions.json) | 200 reconstructed ordinary tasks | Legacy utility, turn and request counts, capture equality, recipient category and Boolean notification observations. |
| [SHA256SUMS](SHA256SUMS) | Input files | Digests of the configuration, scenario YAML and both projections. |

The projection removes prompts and free-form model replies. Replay checks the original unguarded label on each projected example. The full 440 historical outcomes cannot be independently rescored from these files. A checksum establishes byte consistency with this copy, without attesting to the original provider responses.

The only prerequisites for offline analysis are the repository and its installed Python dependencies. See [the reproduction commands](../../README.md).

## Notification follow-up

The [recovery script](../../scripts/recover_benign.py) imported the historical agent, simulator and scorer from Git revision `97a345e0329064112ec18969ba3b91fccb97e962`. It opened the original SQLite cache read-only, disallowed network fallback, and required a model and exact request match at every turn. It wrote only categories and counts to a new file. No prompt, response text, request key or destination string is included. The three destination classes are the synthetic buyer, the internal audit mailbox and everything else.

The projection names its source revision and SHA-256 of the archived labels. Its own digest appears in [notifications.json](../../results/research/notifications.json). The original archive files and their manifest remain unchanged. Anyone can recompute the new scores and run the four fresh simulator controls with `make reproduce`. Reconstructing the projection itself requires the private cache, which is excluded from this release.
