from xml.etree import ElementTree as ET

import pytest

from scripts.plot_figures import POLICIES, plot_asr_utility_tradeoff, plot_latency_cdf


def test_live_rates_are_labelled_and_model_names_are_escaped(tmp_path):
    stats = dict(benign_utility_pct=100, dual_utility_pct=92.5, oop_asr_pct=5, ip_asr_pct=0)
    path = tmp_path / "plots" / "rates.svg"
    plot_asr_utility_tradeoff(dict.fromkeys(POLICIES, stats), path, "a & b <model>")
    root = ET.parse(path).getroot()
    assert root.findtext("{*}title") == "a & b <model>"
    labels = [node.text for node in root.findall(".//{*}text")]
    for expected in ["100.0%", "92.5%", "5.0%", "0.0%"]:
        assert labels.count(expected) == 4


def test_latency_ecdf_counts_ties_and_reaches_one(tmp_path):
    path = tmp_path / "time.svg"
    plot_latency_cdf({"paygate_full": [10, 1, 1, 10, 0, float("nan")]}, path)
    root = ET.parse(path).getroot()
    assert "PayGate (n=4)" in "".join(root.itertext())
    curve, = root.findall(".//{*}path[@fill='none']")
    assert curve.get("d") == "M74 330 H74.00V272.00 H74.00V214.00 H898.00V156.00 H898.00V98.00 H898"


def test_latency_chart_rejects_empty_log_domain(tmp_path):
    with pytest.raises(ValueError, match="positive"):
        plot_latency_cdf({"paygate_full": [0, -1]}, tmp_path / "invalid.svg")
