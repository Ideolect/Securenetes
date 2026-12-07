import { notFound, redirect } from "next/navigation";
import { api, ApiError, type Report } from "@/lib/api";

export const dynamic = "force-dynamic";

export default async function RepoPage({ params }: { params: Promise<{ owner: string; name: string }> }) {
  const { owner, name } = await params;
  let reports: Report[];
  try {
    reports = (await api.reports(owner, name)).reports;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) redirect("/login");
    if (e instanceof ApiError && e.status === 404) notFound();
    throw e;
  }
  const latest = reports[0];

  return (
    <>
      <section className="card">
        <h2 style={{ marginTop: 0 }}>{owner}/{name}</h2>
        {latest ? (
          <p>
            Latest scan <code>{latest.sha.slice(0, 7)}</code>: <b>{latest.total}</b> holes,{" "}
            <b className={latest.critical_high ? "bad" : "ok"}>{latest.critical_high}</b> critical/high,{" "}
            <b className="ok">{latest.fixable}</b> fixable automatically.
          </p>
        ) : (
          <p className="muted">No scan yet. Open a pull request or push to trigger one.</p>
        )}
      </section>

      {latest && (
        <section className="card">
          <h3 style={{ marginTop: 0 }}>Report (solution first)</h3>
          {/* Rendered as text on purpose: report content is never injected as HTML. */}
          <pre>{latest.body}</pre>
        </section>
      )}

      {reports.length > 1 && (
        <section className="card">
          <h3 style={{ marginTop: 0 }}>History</h3>
          <table>
            <thead><tr><th>Commit</th><th>Holes</th><th>Critical/high</th><th>When</th></tr></thead>
            <tbody>
              {reports.map((r) => (
                <tr key={`${r.sha}-${r.created_at}`}>
                  <td><code>{r.sha.slice(0, 7)}</code></td>
                  <td>{r.total}</td>
                  <td>{r.critical_high}</td>
                  <td>{new Date(r.created_at * 1000).toLocaleString("en-IN")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </>
  );
}
