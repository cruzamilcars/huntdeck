import { Coins, TrendingDown, TrendingUp } from "lucide-react";

import { WEB3_IOC_TYPES } from "@/lib/api/types";
import type { InvestigationResponse } from "@/lib/api/types";

/**
 * Parses wei/lamports integer strings into a human-readable token amount.
 * Returns null for non-numeric values (provider errors keep their raw text).
 */
function formatTokenAmount(wei: unknown): string | null {
  if (typeof wei !== "string" || !/^\d+$/.test(wei)) return null;
  const units = Number(wei) / 1e18;
  if (units === 0) return "0";
  if (units < 0.000001) return `${wei} (raw)`;
  return `${Number(units.toPrecision(6))}`;
}

type OnchainRow = {
  label: string;
  value: string | null | undefined;
  danger?: boolean;
  warn?: boolean;
  ok?: boolean;
  icon?: React.ReactNode;
};

function rowsFor(source: string, raw: Record<string, unknown>): OnchainRow[] {
  const rows: OnchainRow[] = [];
  const get = (key: string) => {
    const value = raw[key];
    return value === null || value === undefined ? null : String(value);
  };

  if (get("error")) {
    rows.push({ label: "status", value: get("error"), danger: true });
    return rows;
  }

  const balanceWei = formatTokenAmount(raw.balance_wei ?? raw.coin_balance_wei);
  if (balanceWei !== null) rows.push({ label: "balance", value: `${balanceWei} ETH` });
  const lamports = get("lamports");
  if (lamports !== null) {
    rows.push({ label: "balance", value: `${Number(lamports) / 1e9} SOL` });
    rows.push({ label: "recent txs", value: get("signatures_scan_limit") });
  }

  // Blockscout / etherscan address + ENS fields
  for (const key of [
    "is_scam",
    "reputation",
    "ens_domain_name",
    "resolved_address",
    "token_name",
    "token_symbol",
    "latest_tx_hash",
  ]) {
    const value = get(key);
    if (value === null) continue;
    rows.push({
      label: key.replace(/_/g, " "),
      value,
      danger: key === "is_scam" && value.toLowerCase() === "true",
      warn: key === "reputation" && value === "suspicious",
      ok: key === "reputation" && value === "ok",
    });
  }

  // mempool.space address stats (sats)
  if (get("received_sats") !== null) {
    rows.push(
      { label: "received", value: `${Number(get("received_sats")) / 1e8} BTC` },
      { label: "spent", value: `${Number(get("spent_sats")) / 1e8} BTC` },
      { label: "tx count", value: get("tx_count") },
      { label: "utxos", value: get("confirmed_utxos") },
    );
  }

  // Etherscan/Blockscout transaction details
  if (get("value_wei") !== null) {
    const value = formatTokenAmount(raw.value_wei);
    rows.push(
      { label: "value", value: value === null ? get("value_wei") : `${value} ETH` },
      { label: "block", value: get("block_number") },
      { label: "from", value: get("from") },
      { label: "to", value: get("to") },
      { label: "status", value: get("status") },
    );
  }

  // GoPlus token/wallet security booleans (nested)
  const security = raw.token_security ?? raw.address_security;
  if (security && typeof security === "object") {
    for (const [key, value] of Object.entries(security as Record<string, unknown>)) {
      if (typeof value !== "boolean" || value === false) continue;
      rows.push({ label: key.replace(/_/g, " "), value: "flagged", danger: true });
    }
  }

  // Dexscreener trading signals
  const liquidity = get("liquidity_usd");
  if (liquidity !== null) {
    rows.push({
      label: "liquidity",
      value: `$${liquidity}`,
      danger: Number(liquidity) < 1000,
    });
  }
  const priceChange = get("price_change_24h");
  if (priceChange !== null) {
    rows.push({
      label: "24h change",
      value: `${priceChange}%`,
      icon: Number(priceChange) < 0 ? <TrendingDown size={12} /> : <TrendingUp size={12} />,
    });
  }
  const txns = raw.txns_24h;
  if (txns && typeof txns === "object") {
    const { buys, sells } = txns as { buys?: unknown; sells?: unknown };
    rows.push({ label: "buys 24h", value: buys === null ? null : String(buys) });
    rows.push({ label: "sells 24h", value: sells === null ? null : String(sells) });
  }

  return rows.filter((row) => row.value !== null && row.value !== undefined);
}

const PROVIDER_LABELS: Record<string, string> = {
  "mcp-etherscan": "Etherscan",
  "mcp-blockscout": "Blockscout",
  "mcp-mempoolspace": "mempool.space",
  "mcp-goplus": "GoPlus Security",
  "mcp-dexscreener": "Dexscreener",
  "mcp-solana": "Solana RPC",
};

export function OnchainPanel({ result }: { result: InvestigationResponse }) {
  const onchain = result.modules.onchain;
  const entries = Object.entries(onchain);

  if (entries.length === 0) return null;
  if (!WEB3_IOC_TYPES.has(result.ioc.type)) return null;

  return (
    <section className="brutal-panel p-4 md:col-span-2 xl:col-span-2">
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-xs uppercase text-[var(--muted)]">
          <Coins size={14} />
          On-chain evidence
        </h2>
        <p className="text-xs uppercase text-[var(--muted)]">
          {entries.length} chain sources · raw
        </p>
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
        {entries.map(([source, raw]) => {
          const rows = rowsFor(source, raw);
          return (
            <div key={source} className="border border-[var(--muted-line)] p-3">
              <p className="mb-2 text-xs font-black uppercase text-[var(--warning)]">
                {PROVIDER_LABELS[source] ?? source}
              </p>
              {rows.length === 0 ? (
                <p className="text-xs uppercase text-[var(--muted)]">no signal</p>
              ) : (
                <dl className="space-y-1.5">
                  {rows.map((row) => (
                    <div key={row.label} className="grid grid-cols-[110px_1fr] gap-2 text-xs">
                      <dt className="uppercase text-[var(--muted)]">
                        {row.icon ? <span className="mr-1 inline-block align-middle">{row.icon}</span> : null}
                        {row.label}
                      </dt>
                      <dd
                        className={`break-all ${
                          row.danger
                            ? "text-[var(--danger)]"
                            : row.warn
                              ? "text-[var(--warning)]"
                              : row.ok
                                ? "text-[var(--ok)]"
                                : ""
                        }`}
                      >
                        {row.value}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
