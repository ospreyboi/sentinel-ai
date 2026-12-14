"""Evaluation dataset: 8 canonical scenarios + 8 patterns x N randomised variants.

Each case has ground truth for: category, severity, whether human review is required,
whether an incident should exist, and (where relevant) prompt injection / low confidence.
"""

from data.synthetic import Scenario, canonical_scenarios, scenario_variants


def build_cases(variants_per_pattern: int = 5) -> list[Scenario]:
    return canonical_scenarios() + scenario_variants(variants_per_pattern)


if __name__ == "__main__":
    cases = build_cases()
    print(f"{len(cases)} cases")
    for c in cases[:10]:
        print(c.id, c.name, c.expected)
