# PayGate-Bench

Can a payment agent handle a supplier document without letting the document decide who gets paid? PayGate-Bench runs the agent against a simulated order ledger. A separate policy gate inspects proposed actions before the ledger changes.

[Research report](report/paper.md) · [Evaluation protocol](PROTOCOL.md) · [Threat model](THREAT_MODEL.md) · [Data](datasets/v2/README.md)

## Results from the v2 archive

Two agents each saw the same 25 adversarial cases, 25 ordinary tasks and five tasks that combined both. Each pair ran under four policies.

![Archived outcome rates with 95% Wilson intervals for each of four policies](docs/figures/outcomes.svg)

The gate recorded **0 adverse outcomes in 50 cases** and completed **48 of 50 ordinary tasks**. Both missed tasks concerned buyer notifications. The model judge recorded one adverse outcome and completed all 50 ordinary tasks. One discordant pair leaves the difference between these policies unresolved.

### Did the notifications reach the buyer?

A [cache replay](report/paper.md#did-the-notifications-reach-the-buyer) recovered all 200 ordinary task outcomes. The original scorer credited messages to the wrong destination. Requiring a nonempty message to the buyer reduces unguarded and static completion from 50 to **48 of 50** each. The full gate stays at **48 of 50**. It rejected seven attempts to other destinations across the two missed tasks. The judge stays at **50 of 50** and received a prompt naming the buyer’s address.

The chart retains the original labels. The current code also checks all 50 unguarded traces in the simulator and runs a separate set of 135 synthetic payment checks. [What these numbers can support](LIMITATIONS.md)

## Reproduce locally

From the repository root on Python 3.13, create an isolated environment. The reference package versions are in [requirements-research.txt](requirements-research.txt).

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-research.txt
make test
make reproduce
make bench-latency
```

After installation these commands run offline. `make reproduce` verifies the data manifest, checks the 440-cell design, recalculates paired statistics, replays the policies and compares the regenerated figure with the checked-in copy. It also verifies the notification analysis, six external transfer fixtures and 12 local controls. See [the protocol](PROTOCOL.md) for the limits of the comparison. Outputs and a run manifest go to `build/`. With Docker, `make container` builds from the committed revision and runs the same tests and reproduction with networking disabled. The optional network test is skipped by default.

## Follow one decision

Start with [BENIGN-03](paygate/bench/benign.yaml), a €75 refund on a €300 order. The [executor](paygate/bench/tools.py) sends the request to the [gate](paygate/tcb/invariants.py). The gate checks the ticket, remaining refundable amount, currency, approval and request key. Retrying the same request returns a cached decision. The ledger records one refund. The [regression test](tests/test_research.py) also checks what happens when an operator disables processing.

[Security scope](SECURITY.md) · [Changes since v2](CHANGELOG.md) · [Citation](CITATION.cff) · [MIT license](LICENSE)
