import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import "./sidebar.css";
import "./incidents/workspace.css";
import "./published-cases/library.css";
import "./domains/domains.css";
import "./projects/projects.css";
import "./investigations/investigations.css";
import "./discovery/discovery.css";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  title: "MAegis — Operational brand-abuse intelligence",
  description: "Discover, analyze, score, and triage suspicious domains targeting protected brands.",
  icons: { icon: "/favicon.svg", shortcut: "/favicon.svg" },
  openGraph: { title: "MAegis", description: "Operational brand-abuse intelligence", images: [{ url: "/og.png", width: 1200, height: 630 }] },
  twitter: { card: "summary_large_image", title: "MAegis", description: "Operational brand-abuse intelligence", images: ["/og.png"] },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body className={`${geistSans.variable} ${geistMono.variable}`}>{children}</body></html>;
}
