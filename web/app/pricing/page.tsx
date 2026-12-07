import { FREE_FEATURES, PLANS, rupees } from "@/lib/plans";

export default function Pricing() {
  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>Plans</h2>
        <p className="muted">One payment unlocks every repo and cluster of your company. Yearly = 2 months free.</p>
      </section>
      <section className="grid">
        <div className="card">
          <h3 style={{ margin: 0 }}>Free</h3>
          <div className="muted">See every hole</div>
          <div className="big">{rupees(0)}</div>
          <div className="muted">forever</div>
          <ul>{FREE_FEATURES.map((f) => <li key={f}>{f}</li>)}</ul>
        </div>
        {PLANS.map((p) => (
          <div className="card" key={p.id}>
            <h3 style={{ margin: 0 }}>{p.name}</h3>
            <div className="muted">{p.forWhom}</div>
            <div className="big">{rupees(p.monthly)}<span className="muted" style={{ fontSize: 14 }}>/month</span></div>
            <div className="muted">or {rupees(p.yearly)}/year</div>
            <ul>{p.features.map((f) => <li key={f}>{f}</li>)}</ul>
          </div>
        ))}
      </section>
    </>
  );
}
