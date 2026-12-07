"""Tenant plans: what each kind of company gets after it pays.

The billing server copies a plan's features and limits into the signed
licence, so a custom deal (an infra customer with extra clusters, say) is a
licence change, not a code change. Prices live only here, on the server
side: a checkout never trusts an amount sent by the browser.

Prices are in paise (INR x 100). Change them to your real price list.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Every gated capability of the CLI.
# Free shows every hole (scan, viz, json, intel, report); paid closes them and keeps them closed.
FEATURES = ("scan", "viz", "json", "intel", "switch", "fix", "lock", "chokepoints", "gate", "mirror")

CYCLES = {"monthly": 30, "yearly": 365}  # days of access one payment buys


@dataclass(frozen=True)
class Plan:
    id: str
    name: str
    tenant_type: str                     # who it is for
    features: tuple[str, ...]
    limits: dict = field(default_factory=dict)   # 0 = unlimited
    prices: dict = field(default_factory=dict)   # cycle -> paise; empty = not sold online
    currency: str = "INR"

    def price(self, cycle: str) -> int:
        if cycle not in self.prices:
            raise ValueError(f"plan {self.id!r} has no {cycle!r} price")
        return self.prices[cycle]


PLANS: dict[str, Plan] = {p.id: p for p in [
    Plan("free", "Free", "anyone trying it",
         ("scan", "viz", "json", "intel"),
         {"max_resources": 100, "max_clusters": 1, "max_repos": 1, "ask_per_day": 3}),
    Plan("startup", "Startup", "small business",
         ("scan", "viz", "json", "intel", "switch", "fix", "lock", "chokepoints"),
         {"max_resources": 500, "max_clusters": 1},
         {"monthly": 2_099_00, "yearly": 20_990_00}),
    Plan("business", "Business", "growing company with production clusters",
         ("scan", "viz", "json", "intel", "switch", "fix", "lock", "chokepoints", "gate", "mirror"),
         {"max_resources": 5_000, "max_clusters": 5},
         {"monthly": 10_999_00, "yearly": 1_09_990_00}),
    Plan("infra", "Infra", "infrastructure / platform business",
         FEATURES,
         {"max_resources": 0, "max_clusters": 0},
         {"monthly": 25_999_00, "yearly": 2_59_990_00}),
]}

FREE = PLANS["free"]


def get_plan(plan_id: str) -> Plan:
    try:
        return PLANS[plan_id]
    except KeyError:
        raise ValueError(f"unknown plan {plan_id!r}; choose one of {', '.join(PLANS)}") from None


def cheapest_plan_with(feature: str) -> Plan | None:
    sold = [p for p in PLANS.values() if feature in p.features and p.prices]
    return min(sold, key=lambda p: p.prices["monthly"], default=None)
