import Link from "next/link";
import { redirect } from "next/navigation";
import { api, ApiError, type Repo } from "@/lib/api";

export const dynamic = "force-dynamic";

export default async function Home() {
  let repos: Repo[];
  try {
    repos = (await api.repos()).repos;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) redirect("/login");
    return <div className="card bad">Could not reach the Securenetes API. Check SECURENETES_API_URL.</div>;
  }

  const holes = repos.reduce((n, r) => n + (r.holes ?? 0), 0);
  const severe = repos.reduce((n, r) => n + (r.critical_high ?? 0), 0);

  return (
    <>
      <section className="grid">
        <div className="card"><div className="muted">Repos connected</div><div className="big">{repos.length}</div></div>
        <div className="card"><div className="muted">Open holes</div><div className="big">{holes}</div></div>
        <div className="card"><div className="muted">Critical / high</div><div className={`big ${severe ? "bad" : "ok"}`}>{severe}</div></div>
      </section>

      <section className="card">
        <h2 style={{ marginTop: 0 }}>Repositories</h2>
        {repos.length === 0 ? (
          <p className="muted">
            No repos yet. <Link href="/connect">Connect GitHub</Link>; every push and pull request will be scanned.
          </p>
        ) : (
          <table>
            <thead><tr><th>Repository</th><th>Holes</th><th>Critical/high</th><th>Scans queued</th></tr></thead>
            <tbody>
              {repos.map((r) => {
                const [owner, name] = r.full_name.split("/");
                return (
                  <tr key={r.full_name}>
                    <td><Link href={`/repos/${owner}/${name}`}>{r.full_name}</Link></td>
                    <td>{r.holes ?? "not scanned yet"}</td>
                    <td className={r.critical_high ? "bad" : ""}>{r.critical_high ?? "-"}</td>
                    <td>{r.queued}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
