export default async function Login({ searchParams }: { searchParams: Promise<{ error?: string }> }) {
  const { error } = await searchParams;
  return (
    <section className="card" style={{ maxWidth: 460 }}>
      <h2 style={{ marginTop: 0 }}>Sign in</h2>
      <p className="muted">Use your company API key (snk_…). GitHub sign-in comes with the GitHub App.</p>
      {error && <p className="bad">That key was not accepted.</p>}
      <form method="post" action="/api/session" style={{ display: "grid", gap: 10 }}>
        <input name="key" type="password" autoComplete="off" placeholder="snk_..." required />
        <button type="submit">Sign in</button>
      </form>
    </section>
  );
}
