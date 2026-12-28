# Changes after the v2 experiment

The archive retains the original labels. The current runner requires explicit write permissions, validates tool arguments against the declared schema, checks processor state before recording a successful admission and prevents repeated refunds. The judge requires a Boolean decision. An expected audit head can be supplied for suffix checks.

The new offline path recomputes descriptive statistics, checks 50 unguarded outcomes, reproduces the incremental experiment and varies R8 and the monitor independently. The latency experiment records individual samples. New live outputs use fresh run directories.

Live runs now write `asr_vs_utility_tradeoff.svg` and `latency_cdf.svg`. The latency curve steps up once per positive measurement, including tied observations. The SVG writer uses the Python standard library, so running the benchmark no longer installs Matplotlib or Pillow. The archived counts and figure are unchanged.
