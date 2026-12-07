/** Mirrors engine/securenetes/plans.py (prices in rupees). The server-side price list stays the source of truth. */
export type Plan = { id: string; name: string; forWhom: string; monthly: number; yearly: number; features: string[] };

export const FREE_FEATURES = [
  "Kubernetes, CI/CD, dependency and database scan",
  "PR report, attack paths, ATT&CK intel",
  "Choke-point count, ask 3 times a day",
  "100 resources, 1 repo",
];

export const PLANS: Plan[] = [
  {
    id: "startup", name: "Startup", forWhom: "Small business", monthly: 2099, yearly: 20990,
    features: ["Everything in Free", "Auto-fix + fix pull requests", "Regression lock", "Full choke-point list", "Unlimited ask", "500 resources, 1 cluster"],
  },
  {
    id: "business", name: "Business", forWhom: "Production clusters", monthly: 10999, yearly: 109990,
    features: ["Everything in Startup", "Admission gate", "Mirror verify (dual gate)", "5,000 resources, 5 clusters"],
  },
  {
    id: "infra", name: "Infra", forWhom: "Infra / platform business", monthly: 25999, yearly: 259990,
    features: ["Everything in Business", "Unlimited resources and clusters", "Custom limits per deal"],
  },
];

export const rupees = (n: number) => "₹" + n.toLocaleString("en-IN");
