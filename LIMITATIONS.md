# Limits of the evidence

- Two agents faced the same 25 adversarial scenarios. Zero observed successes leaves a 7.1% upper Wilson endpoint under the simple pair-level calculation.
- Only five scenarios combine a useful task and adversarial content. Report counts alongside rates.
- The original benign traces are unavailable. Both missed notification tasks remain unresolved at the decision level.
- A replay holds later proposals fixed. It cannot estimate how a model will respond to a new rejection.
- The archived v2 policy and the revised implementation differ. Changes to grants, validation and scoring require fresh provider runs for a new end-to-end estimate.
- Most recorded turns used cached responses. Historical latency fields and older figures remain archival. The current [timing experiment](scripts/latency_bench.py) measures local admission.
- All experiments use synthetic data. The [adapter](paygate/bench/agentdojo_adapter.py) does not run the AgentDojo suite.

The [report](report/paper.md) includes the denominators, sensitivity analysis and observations needed to interpret these limits.
