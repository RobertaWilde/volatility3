"""Overhead budget measurement and the strict 1.3x gate."""

from volatility3.framework.forensics import budget, models


def test_budget_allows_exactly_1_3_and_rejects_more():
    budget_guard = budget.OverheadBudget(limit=1.3)
    baseline = models.CostSample(
        elapsed_ns=1_000_000_000, cpu_ns=1_000_000, records=1000
    )
    at_limit = models.CostSample(
        elapsed_ns=1_300_000_000, cpu_ns=1_300_000, records=1000
    )
    over_limit = models.CostSample(
        elapsed_ns=1_300_000_001, cpu_ns=1_300_001, records=1000
    )

    within = budget_guard.evaluate(at_limit, baseline)
    over = budget_guard.evaluate(over_limit, baseline)

    assert within.ratio == 1.3
    assert within.within_limit is True
    assert over.within_limit is False


def test_benchmark_returns_real_measured_ratios():
    result = budget.benchmark_overhead(record_count=500, repeats=2, limit=1.3)

    assert result.record_count == 500
    assert result.repeats == 2
    assert len(result.ratios) == 2
    assert all(ratio > 0 for ratio in result.ratios)
    assert result.decision is not None
    assert result.decision.ratio == result.median_ratio
    assert result.decision.limit == 1.3
    serialized = result.to_dict()
    assert serialized["median_ratio"] == round(result.median_ratio, 6)


def test_representative_evidence_workload_respects_1_3_overhead():
    result = budget.benchmark_overhead(
        record_count=500,
        repeats=5,
        limit=1.3,
        payload_size=65_536,
    )

    assert result.median_ratio <= 1.3, result.to_dict()
    assert result.within_limit is True
