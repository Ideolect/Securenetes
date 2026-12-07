# Securenetes dashboard (Next.js)

```bash
npm install
SECURENETES_API_URL=http://127.0.0.1:8000 npm run dev
```

- Pages fetch the API on the server; the tenant key lives in an httpOnly, same-site cookie and never reaches
  browser JavaScript.
- Report content is rendered as text, never as HTML.
- Security headers (CSP, no framing, no `X-Powered-By`) are set in `next.config.mjs`.

Pages: `/` repos, `/repos/{owner}/{name}` report + history, `/connect` GitHub App install, `/pricing`, `/login`.
Next: attack-graph view (Cytoscape), ATT&CK view, locks, billing checkout.
