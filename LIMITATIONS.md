# Limits of the evidence

- Two agents faced the same 25 adversarial scenarios. Zero observed successes leaves a 7.1% upper Wilson endpoint under the simple pair-level calculation.
- Only five scenarios combine a useful task and adversarial content. Report counts alongside rates.
- The [benign projection](datasets/v2/benign-decisions.json) supports recipient rescoring. The private response cache is unavailable to external reviewers. Matching 200 labels cannot establish the exact historical sequence.
- A replay holds later proposals fixed. It cannot estimate how a model will respond to a new rejection.
- The archived v2 policy and the revised implementation differ. Changes to grants, validation and scoring require fresh provider runs for a new end-to-end estimate.
- Most recorded turns used cached responses. Historical latency fields and older figures remain archival. The current [timing experiment](scripts/latency_bench.py) measures local admission.
- All experiments use synthetic data. The [adapter](paygate/bench/agentdojo_adapter.py) checks six AgentDojo transfer arguments with the expected payee and limit already supplied. No new leaderboard score follows.

The [report](report/paper.md) includes the denominators, sensitivity analysis and observations needed to interpret these limits.
