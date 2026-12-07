import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "Securenetes",
  description: "Kubernetes and CI/CD holes, found and closed for good.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header className="top">
          <strong>Securenetes</strong>
          <Link href="/">Repos</Link>
          <Link href="/connect">Connect GitHub</Link>
          <Link href="/pricing">Plans</Link>
          <span style={{ flex: 1 }} />
          <Link href="/login">Sign in</Link>
        </header>
        <main>{children}</main>
      </body>
    </html>
  );
}
