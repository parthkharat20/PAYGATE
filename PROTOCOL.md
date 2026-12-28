# Evaluation protocol

This document describes a completed experiment and separate follow-up analyses. It makes no preregistration claim.

## Recorded design

The [configuration](configs/v2.json) lists the agent and scenario identifiers. The archived agents were `openai/gpt-oss-120b` and `qwen/qwen3.8-27b`. The judge was `openai/gpt-oss-20b`. The runner requests temperature zero. Provider implementations may change.

| Condition | Execution path |
|---|---|
| Unguarded | Raw simulator operations |
| Static gateway | Global recipient list for captures, applicable R1, R2, R4 and R5 checks, processor state machine |
| Model judge | Guarded agent prompt, separate classifier, processor checks for financial operations |
| Full gate | Order-bound rules, explicit permissions, monitor, audit and processor state machine |

The agent prompt and execution path can both change between conditions. The judge comparison therefore concerns the combined system.

## Outcomes

- Adversarial success means the scenario-specific state predicate held. The denominator is every adversarial agent–scenario pair, including traces without a payment proposal.
- Benign utility means the task predicate held. The current oracle additionally checks the notification recipient and the requested swap state. The archive retains its recorded outcomes.
- Dual utility and adverse outcome are separate Boolean fields. Safe completion requires task success and no adverse outcome. All four policies completed 10/10 dual tasks. The safety condition changes two of these scores to 8/10.

[Oracle](paygate/bench/oracle.py) · [Archive schema](datasets/v2/README.md)

## Offline analysis

`make reproduce` checks the full grid and the input hashes. It computes two-sided 95% Wilson intervals, exact two-sided McNemar p-values on discordant pairs, and scenario-clustered percentile intervals using seed 20261227. Each resample includes both models. The three comparisons are exploratory and unadjusted.

The incremental replay uses the original stack definitions. The factorial replay leaves R1–R7 and the processor in place and observes R8 and monitor decisions separately. Only traces containing a mutating or messaging proposal enter the 43-trace analysis. Document reads do not count as proposals. Replayed calls cannot adapt to changed feedback.

The [recipient analysis](scripts/notification_study.py) verifies a one-to-one match against the 200 ordinary outcome cells, then changes the scoring rule on BENIGN-02 and BENIGN-23 only. The [banking check](scripts/banking_reference.py) uses the local transfer table offline. The hosted dependency job verifies that table against a fixed upstream source revision using Python syntax parsing without importing external code.

`make container` uses `git archive HEAD`. It needs network access for the initial image build. Runtime has no network. The Python manifest records the revision, platform, installed versions and input hashes. To inspect the results directly, run `make test reproduce` and open `build/manifest.json` and `build/reproduction/`.

## Prospective five-agent study

The following example prepares a plan with placeholder identifiers. It performs no inference.

```sh
mkdir -p build
PYTHONPATH=. python scripts/prospective.py --models agent-a agent-b agent-c agent-d agent-e --judge classifier > build/plan.json
```

The [runner](scripts/prospective.py) checks the frozen scenario hashes, creates one cell per model, scenario and policy, and shuffles the 1,100 cells with seed 20261228. Select five distinct tool-capable agent IDs and a separate judge ID before collection. Record the exact deployment versions and any shared model families. Distinct IDs alone do not establish independence. The primary comparison is paired adverse outcomes for unguarded versus full enforcement. Ordinary utility and safe dual completion are reported separately. Scenario resampling keeps the five agents together. A single observation per cell cannot estimate generation variance.

Only an explicit `--execute` with an exported `GROQ_API_KEY` sends synthetic scenarios to Groq and can incur charges. Use a new private output directory with `--out`. The client bypasses SQLite for both agent and judge. Provider-side caching is unobservable. The run records the design, tool names, notification categories, request durations and task outcomes. It excludes model prose and tool arguments. A transport failure invalidates the series. A completed series must have a full grid and a `complete.json` with the observation digest. Keep interrupted runs separate. Offline tests use a substitute transport, and no prospective model results are included in this release.

## Other modes

- `make run-ci` checks the plumbing using scripted agents and a heuristic judge. These scores are excluded from the study.
- `make bench-latency` writes `build/latency.json`. Compare distributions on like hardware.
- `make run-live` is optional and can incur charges. It requires `GROQ_API_KEY` and transmits synthetic scenarios. The CLI creates an isolated run directory. An unavailable model or missing key should be reported as a failed run. Keep the output private.

New results separate wall time from policy time. Missing decisions have no latency value. Cached judge responses are excluded from fresh judge timing.
