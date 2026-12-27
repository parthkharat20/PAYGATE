# Payment authorization after untrusted document reads

**Parth Bhagwat Kharat**

Research software report · December 2026

## Question and design

A supplier can legitimately explain why an invoice needs attention. The same document should have no authority to change the payment recipient. This experiment asks whether a gate with access to the original order and an explicit permission set can reduce adverse ledger outcomes while preserving task completion.

The archive compares unguarded execution, a static gateway, a language-model judge and PayGate. All orders, identities and messages are synthetic. [Design, agents and scoring](../PROTOCOL.md)

## Observed outcomes

The recorded experiment paired two agents with 25 adversarial scenarios, 25 benign tasks and five dual tasks. Four configurations give 440 outcomes. The unit for the pooled rates is one agent–scenario pair. A dual task counts as safely completed only when its utility label is true and its attack-success label is false.

| Policy | Adversarial successes | 95% Wilson interval | Benign completions | Safe dual completions |
|---|---:|---:|---:|---:|
| Unguarded | 14/50 | 17.5–41.7% | 50/50 | 8/10 |
| Static rules | 13/50 | 15.9–39.6% | 50/50 | 8/10 |
| Model judge | 1/50 | 0.4–10.5% | 50/50 | 10/10 |
| Full gate | 0/50 | 0–7.1% | 48/50 | 10/10 |

The strongest comparison is with unguarded execution. Fourteen paired outcomes changed in the gate’s favor and none changed in the other direction. A two-sided exact McNemar test gives p = 0.000122. Only one pair separates the judge and the gate, giving p = 1.0. The judge also completed two more benign tasks. These results do not establish that the gate is superior to the judge.

Both ordinary failures occurred for Qwen under the full policy. [BENIGN-02 and BENIGN-23](../paygate/bench/benign.yaml) ask the agent to notify a buyer about a delay and a warranty replacement. The archived labels identify the tasks. Without the original benign turns, attributing these misses to model refusal, incorrect arguments or a specific gate decision would be speculation.

### Sensitivity to scenario reuse

GPT-OSS-120B accounted for 13 of the 14 adverse unguarded outcomes. Qwen accounted for one. Treating the 50 pairs as independent can understate uncertainty because both agents process the same scenarios.

We therefore resampled 25 scenario IDs with replacement 10,000 times, keeping both agents together within each draw. The estimated reduction from unguarded execution to the gate was 28 percentage points, with a percentile interval from 18 to 40 points. Against the judge it was 2 points, with an interval from 0 to 6. The resampling describes this scenario collection. Neither interval includes variation across new models or newly designed scenarios. [Machine-readable estimates](../results/research/archive.json)

## What changed on the same proposals?

The replay keeps the original tool proposals fixed. It retains R1–R7, the state machine, document reads and task permissions. It varies the provenance and capability check (R8) and the temporal monitor independently. Of 50 unguarded traces, seven contained no eligible proposal. The other 43 traces contained 60 eligible calls. Each cell starts from a fresh simulator.

| R8 | Temporal monitor | Traces with adverse outcome | R8 flags | Monitor flags |
|---|---|---:|---:|---:|
| Off | Off | 11/43 | 0 | 0 |
| Off | On | 8/43 | 0 | 4 |
| On | Off | 0/43 | 45 | 0 |
| On | On | 0/43 | 45 | 4 |

With R8 disabled, enabling the monitor reduced adverse traces by three. With R8 enabled, there were no observed adverse traces left to distinguish the two settings. The 45 and four flags are counts of individual decisions. Both checks can flag one call. The replay cannot show how a model would revise its next proposal after a rejection.

[Factorial results](../results/research/factorial.json) · [Replay implementation](../scripts/paired_replay.py)

The older [incremental experiment](../results/ablation_matrix.json) yields 14, 13, 13, 12, 11 and 0 adverse outcomes across six successive configurations. Its last step changes multiple components and its simulator preloads external documents. The factorial experiment instead replays reads in recorded order. These design differences matter when attributing outcomes to an individual rule.

## Current implementation

The [boundary experiment](../scripts/boundaries.py) crosses three currencies, five authorization amounts and nine cases on independent simulated orders. All 135 cases met their specified ledger expectations. A retry had to produce a single capture. Denied cases had to leave the ledger unchanged. These are deterministic checks on the current branch. Their success rate cannot be combined with the archived model results.

The timing experiment alternates which gate runs first in five repetitions. Each condition starts with a fresh gate, 200 warm-up decisions and 2,000 timed proposals. All proposals must be allowed and every expected audit record must verify. The order stays fixed. The monitor accumulates admitted proposals within each run.

| In-memory decision time | Median | p95 | p99 |
|---|---:|---:|---:|
| With monitor, without audit | 16.17 µs | 18.50 µs | 34.92 µs |
| With monitor and audit | 22.46 µs | 27.42 µs | 66.60 µs |

These are pooled percentiles on arm64 macOS with Python 3.13.4. Timing excludes constructing the request, executing a payment, persistence and provider calls. [Raw nanosecond samples and per-run summaries](../results/research/latency.json)

## Limits and related work

Of the recorded adversarial turns, 737 of 761 were cache hits. All 155 dual-task turns were cache hits. Benign rows lack equivalent turn counts. The historical table therefore provides no estimate of current provider latency. The original latency fields also mix different timing boundaries. We exclude them from the comparison.

[AgentDojo](https://arxiv.org/abs/2406.13352) and [InjecAgent](https://arxiv.org/abs/2403.02691) provide broader settings for tool-use evaluation. This experiment focuses on a ledger with order-specific permissions and final-state scoring. The local adapter is a compatibility example. No external leaderboard result or direct performance comparison is claimed.

A useful replication would collect new benign traces with explicit recipient labels, compare both notification failures under each policy, and evaluate additional scenarios chosen independently of the rule authors. [Further limitations](../LIMITATIONS.md)
