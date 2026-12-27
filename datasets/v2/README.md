# Recorded outcomes and fixed proposals

The input was a local v2 JSONL run log. [The projection script](../../scripts/export_archive.py) writes a new directory and preserves the following fields.

| File | Unit | Contents |
|---|---|---|
| [outcomes.jsonl](outcomes.jsonl) | 440 agent × scenario × policy cells | Identifiers, task type and outcome Booleans. Where the trace was recorded, turn and cache counts are present. |
| [proposals.jsonl](proposals.jsonl) | 50 unguarded adversarial cases | Ordered tool calls grouped by turn. Request keys are local aliases. External addresses are replaced. Body text is reduced to a synthetic canary or a neutral string. |
| [SHA256SUMS](SHA256SUMS) | Input files | Digests of the configuration, scenario YAML and both projections. |

The projection removes prompts and free-form model replies. Replay checks the original unguarded label on each projected example. The full 440 historical outcomes cannot be independently rescored from these files. A checksum establishes byte consistency with this copy, without attesting to the original provider responses.

The only prerequisites for offline analysis are the repository and its installed Python dependencies. See [the reproduction commands](../../README.md).
