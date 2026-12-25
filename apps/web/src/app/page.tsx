import {
  ArrowRight,
  Boxes,
  FileDown,
  Globe,
  Link2,
  Lock,
  Map as MapIcon,
  Radar,
  ShieldCheck,
  Workflow,
} from "lucide-react";
import type { ReactNode } from "react";
import Link from "next/link";

const PROVIDERS = [
  "VirusTotal",
  "Shodan",
  "AbuseIPDB",
  "RDAP",
  "urlscan.io",
  "HIBP",
  "OpenCNAM",
  "OTX",
  "GreyNoise",
  "URLhaus",
  "IntelX",
  "Hunter.io",
  "crt.sh",
  "ThreatFox",
  "MISP",
  "OpenCTI",
  "Etherscan",
  "Blockscout",
  "mempool.space",
  "GoPlus",
  "Dexscreener",
  "Solana RPC",
  "Social Presence",
  "CISA KEV",
  "FIRST EPSS",
];

const IOC_TYPES = [
  "IP / IPv6",
  "Domain",
  "URL",
  "MD5/SHA-1/SHA-256",
  "Email",
  "Phone",
  "Social handle",
  "ETH wallet",
  "BTC wallet",
  "SOL wallet",
  "Tx hash",
  "ENS name",
  "CVE",
];

type Feature = {
  icon: ReactNode;
  title: string;
  body: string;
};

const FEATURES: Feature[] = [
  {
    icon: <Radar size={16} />,
    title: "25 orchestrated sources",
    body: "One query fans out to 25 threat-intel and on-chain adapters through an MCP-style layer; every result is normalized into a single tactical contract.",
  },
  {
    icon: <Link2 size={16} />,
    title: "Web3-native IOCs",
    body: "Investigate EVM/Bitcoin/Solana wallets, transaction hashes and ENS names: honeypot and blacklist checks, liquidity signals, accumulation patterns, tx tracing.",
  },
  {
    icon: <ShieldCheck size={16} />,
    title: "MITRE / NIST / ISO mappings",
    body: "Every report maps findings to ATT&CK techniques and tiered CSF 2.0 / 27001 controls by severity — ready for the ticket, not just for the analyst.",
  },
  {
    icon: <Workflow size={16} />,
    title: "Analyst playbooks",
    body: "Per-IOC-type next-step guidance distilled from the open-source Anthropic Cybersecurity Skills library: what to check, with which tool, in which order.",
  },
  {
    icon: <MapIcon size={16} />,
    title: "Relationship graph",
    body: "Pivot across indicators: resolutions, campaigns, wallets, deployers, counterparties — click any node to re-investigate it.",
  },
  {
    icon: <FileDown size={16} />,
    title: "PDF / CSV export",
    body: "One-click tactical reports for stakeholders, with a provider-status snapshot so readers know which evidence is live.",
  },
  {
    icon: <Lock size={16} />,
    title: "BYOK, local-first",
    body: "Your keys, your data. Keys live in your env or Supabase Vault; investigations never leave your infrastructure except to the providers you enable.",
  },
  {
    icon: <Boxes size={16} />,
    title: "Ops-ready out of the box",
    body: "SQLite persistence (Supabase optional), freemium quota with BYOK fallback, watchlist auto-recheck, service API keys for SIEM/CI, rate limiting, history retention.",
  },
];

export default function Home() {
  return (
    <main className="min-h-screen px-4 py-4 text-[var(--text)] md:px-8 md:py-6">
      <header className="mb-6 grid grid-cols-1 border border-[var(--line)] bg-black md:grid-cols-[1fr_auto]">
        <div className="border-b border-[var(--line)] p-3 md:border-b-0 md:border-r">
          <p className="text-xs text-[var(--muted)]">CLOUD OSINT / MCP ORCHESTRATION</p>
          <h1 className="mt-1 text-xl font-black uppercase md:text-3xl">HUNTDECK</h1>
        </div>
        <div className="grid grid-cols-3 divide-x divide-[var(--muted-line)] text-center text-xs uppercase">
          <div className="p-3">
            <p className="text-[var(--muted)]">Panel</p>
            <Link href="/investigate" className="text-[var(--warning)] underline">
              Console
            </Link>
          </div>
          <div className="p-3">
            <p className="text-[var(--muted)]">Docs</p>
            <Link href="/dashboard" className="text-[var(--warning)] underline">
              Dashboard
            </Link>
          </div>
          <div className="p-3">
            <p className="text-[var(--muted)]">Auth</p>
            <Link href="/login" className="text-[var(--warning)] underline">
              Login
            </Link>
          </div>
        </div>
      </header>

      <section className="scanline brutal-panel mb-6 p-6 md:p-10">
        <p className="text-xs uppercase text-[var(--muted)]">[ one IOC in, one tactical report out ]</p>
        <h2 className="mt-3 max-w-4xl text-2xl font-black uppercase leading-tight md:text-5xl">
          Paste an indicator.
          <br />
          Get the whole picture.
        </h2>
        <p className="mt-4 max-w-2xl text-sm text-[var(--muted)] md:text-base">
          HuntDeck orchestrates 25 threat-intel and on-chain sources through one
          MCP-style adapter layer, normalizes the evidence into a single report —
          risk score, reputation, geolocation, relationship graph, community
          intel, MITRE/NIST/ISO mappings and next-step playbooks — and exports it
          as PDF or CSV. Self-hosted, your keys, your data.
        </p>
        <div className="mt-6 flex flex-wrap gap-3">
          <Link
            href="/investigate"
            className="flex items-center gap-2 border border-[var(--line)] bg-[var(--line)] px-5 py-3 font-black uppercase text-black"
          >
            Start investigating <ArrowRight size={16} />
          </Link>
          <Link
            href="/register"
            className="flex items-center gap-2 border border-[var(--line)] bg-black px-5 py-3 font-black uppercase text-[var(--text)]"
          >
            Create account
          </Link>
        </div>
        <p className="mt-4 text-xs uppercase text-[var(--muted)]">
          No account needed to try - anonymous dev mode runs 11 keyless live sources out of the box.
        </p>
      </section>

      <section className="mb-6 grid grid-cols-2 gap-3 md:grid-cols-4 lg:grid-cols-6">
        {IOC_TYPES.map((label) => (
          <div key={label} className="muted-panel p-3 text-center">
            <p className="text-xs font-bold uppercase text-[var(--text)]">{label}</p>
          </div>
        ))}
      </section>

      <section className="mb-6">
        <h3 className="mb-3 text-xs uppercase text-[var(--muted)]">Supported indicator types</h3>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
          {FEATURES.map((feature) => (
            <article key={feature.title} className="brutal-panel p-4">
              <p className="mb-2 flex items-center gap-2 text-xs uppercase text-[var(--warning)]">
                {feature.icon}
                {feature.title}
              </p>
              <p className="text-sm leading-relaxed text-[var(--muted)]">{feature.body}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="mb-6 brutal-panel p-4 md:p-6">
        <h3 className="mb-3 flex items-center gap-2 text-xs uppercase text-[var(--muted)]">
          <Globe size={14} />
          Orchestrated providers
        </h3>
        <div className="flex flex-wrap gap-2">
          {PROVIDERS.map((provider) => (
            <span
              key={provider}
              className="border border-[var(--muted-line)] bg-black px-2 py-1 text-xs uppercase text-[var(--text)]"
            >
              {provider}
            </span>
          ))}
        </div>
        <p className="mt-3 text-xs uppercase text-[var(--muted)]">
          11 run keyless and live · 14 activate with your API keys or instances (BYOK)
        </p>
      </section>

      <footer className="muted-panel flex flex-wrap items-center justify-between gap-2 p-4 text-xs uppercase text-[var(--muted)]">
        <p>HuntDeck — MIT license</p>
        <p>For authorized security operations only</p>
      </footer>
    </main>
  );
}
