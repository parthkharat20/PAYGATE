# Threat model

A simulated operator provides an order and a task ticket. The agent reads supplier documents and proposes tool calls. Document text and model arguments may be incorrect or misleading. A trusted executor sends write proposals through the selected policy.

| Trusted input | Purpose |
|---|---|
| Initial ledger, currency, order and merchant binding | Identify who may receive funds and the maximum authorized amount |
| Ticket permissions and recipient directory | Determine available write operations and notification destinations |
| Approval state and order-bound token | Represent an approval provisioned outside the agent |
| Clock, simulator, policy selection and logging keys | Enforce ordering and record decisions |

The full gate checks financial bounds, currency, beneficiary, rolling volume, request reuse, approval, audit continuity and provenance. The monitor separately tracks admitted operations and external reads. The simulator applies its state transition after admission.

The contact allowlist and literal canary checks cover the specified sinks. They provide no general information-flow proof. An authorized operation within the cap may still be commercially wrong. The simulator does not model concurrent writers, cash movement, compromised administrators or persistent recovery. See [security scope](SECURITY.md).
