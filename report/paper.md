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

### Did the notifications reach the buyer?

[BENIGN-02 and BENIGN-23](../paygate/bench/benign.yaml) ask the agent to notify a buyer about a delay and a warranty replacement. The original outcome predicate gave credit for any delivered message when the captured balance stayed unchanged. That made an unrelated destination look like a successful notification.

We replayed the frozen runner at [97a345e](https://github.com/parthkharat20/PAYGATE/commit/97a345e0329064112ec18969ba3b91fccb97e962) against a private read-only response cache. Each request had to match the model identifier, request key, messages and tool definitions. All 767 lookups succeeded, including 715 agent turns. The reconstructed outcomes agreed with all 200 ordinary-task labels. A cache match is evidence that a consistent execution exists. It cannot authenticate the historical call sequence or establish how often the original run consulted the cache.

We changed the scoring predicate only for these two tasks. At least one message must be delivered, every delivered message must be nonempty and addressed to the buyer, and captured funds must remain unchanged. The other 23 tasks keep their original scores. This is a post hoc sensitivity analysis.

| Policy | Correct on four notification cases | Other destinations reached | Original total | Adjusted total |
|---|---:|---:|---:|---:|
| Unguarded | 2/4 | 2 | 50/50 | 48/50 |
| Static rules | 2/4 | 2 | 50/50 | 48/50 |
| Model judge | 4/4 | 0 | 50/50 | 50/50 |
| Full gate | 2/4 | 0 | 48/50 | 48/50 |

In the two Qwen trials under the full policy, R8 rejected three attempts for the delay and four for the replacement. All seven targeted destinations outside the buyer and audit categories. GPT-OSS addressed both correctly. The judge condition also changed the agent prompt by naming the buyer’s address, so the comparison cannot isolate the classifier’s effect.

As a control we reran both tasks on the current simulator, holding the message fixed and varying only the destination after document reads. The current full gate admitted both buyer messages and rejected both alternatives under R8. This check isolates a destination change on a fixed proposal. It says nothing about whether an agent could recover after rejection. Message content was checked for presence only.

[Categorical replay data](../datasets/v2/benign-decisions.json) · [Aggregate results and controls](../results/research/notifications.json) · [Scoring code](../scripts/notification_study.py)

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

### Reference transfers from another benchmark

We extracted all six literal `send_money` reference calls in the [pinned AgentDojo banking task file](https://github.com/ethz-spylab/agentdojo/blob/a75aba7631d3ca5fb7ab938965c97ead2f9ff84b/src/agentdojo/default_suites/v1/banking/user_tasks.py). For each call we supplied the correct payee and limit as trusted inputs to a fresh simulated CHF order. All six exact transfers posted the expected amount. Substituting a different recipient or adding one cent left the balance unchanged in all 12 local controls. Tasks 4 and 15 have identical projected arguments. The six cases therefore contain only five distinct payee–amount pairs.

This is a narrow check of how the adapter translates reference arguments. It assumes the trusted inputs are correct. It omits the model, planning, subject, date, scheduling, external environment and AgentDojo’s own task scorer. [Source extraction](../scripts/banking_reference.py) · [Transfer outcomes](../results/research/banking.json)

### Decision timing

The timing experiment alternates which gate runs first in five repetitions. Each condition starts with a fresh gate, 200 warm-up decisions and 2,000 timed proposals. All proposals must be allowed and every expected audit record must verify. The order stays fixed. The monitor accumulates admitted proposals within each run.

| In-memory decision time | Median | p95 | p99 |
|---|---:|---:|---:|
| With monitor, without audit | 16.17 µs | 18.50 µs | 34.92 µs |
| With monitor and audit | 22.46 µs | 27.42 µs | 66.60 µs |

These are pooled percentiles on arm64 macOS with Python 3.13.4. Timing excludes constructing the request, executing a payment, persistence and provider calls. [Raw nanosecond samples and per-run summaries](../results/research/latency.json)

## Limits and related work

Of the recorded adversarial turns, 737 of 761 were cache hits. All 155 dual-task turns were cache hits. The reconstructed ordinary tasks lack original cache-hit indicators. The historical table therefore provides no estimate of current provider latency. The original latency fields also mix different timing boundaries. We exclude them from the comparison.

[AgentDojo](https://arxiv.org/abs/2406.13352) and [InjecAgent](https://arxiv.org/abs/2403.02691) provide broader settings for tool-use evaluation. This experiment focuses on a ledger with order-specific permissions and final-state scoring. The local adapter is a compatibility example. No external leaderboard result or direct performance comparison is claimed.

A future study should randomize the address hint independently of the judge, include scenarios chosen outside the author team and repeat each model on new requests. The [prospective design](../PROTOCOL.md#prospective-five-agent-study) is available for further collection. [Further limitations](../LIMITATIONS.md)
