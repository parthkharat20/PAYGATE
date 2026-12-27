# Reporting a security concern

Use GitHub private vulnerability reporting if enabled, or contact the maintainer privately. Include the revision, policy, expected decision and a minimal synthetic example. Keep keys, account details and raw model conversations out of public issues.

## Scope

The gate runs inside a single-process simulator with one trusted policy configuration per session. Policy selection, the ERP ticket, allowlists, clock and initial order come from the harness. An untrusted caller must never choose a baseline, override rule sets or call the raw simulator.

The default reproduction path runs locally. Running a live experiment transmits fixture data to a model provider and may incur charges. Use synthetic inputs and a dedicated credential. Keep the output directory private. The SQLite cache contains prompts and responses.

The audit key is ephemeral by default. Retain the expected head independently to check truncation. An in-memory log cannot protect against a compromised host. This implementation has no durable transaction processor or real payment connector.
