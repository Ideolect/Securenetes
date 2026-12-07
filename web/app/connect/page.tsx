import { redirect } from "next/navigation";
import { api, ApiError } from "@/lib/api";

export const dynamic = "force-dynamic";

export default async function Connect() {
  let url: string;
  try {
    url = (await api.installUrl()).url;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) redirect("/login");
    throw e;
  }
  return (
    <section className="card">
      <h2 style={{ marginTop: 0 }}>Connect GitHub</h2>
      <ol>
        <li>Install the Securenetes GitHub App on the repos you want protected.</li>
        <li>GitHub sends you back here and the installation is linked to your company.</li>
        <li>Every push and pull request is scanned; fixes come back as a pull request.</li>
      </ol>
      <a href={url}><button>Install the GitHub App</button></a>
      <p className="muted">Your code stays in your CI: the runner sends only findings to Securenetes.</p>
    </section>
  );
}
