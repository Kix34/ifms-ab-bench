/** Formats integer cents (bigint from protobuf int64) as a decimal amount. */
export function money(cents: bigint): string {
  const negative = cents < 0n;
  const abs = negative ? -cents : cents;
  const units = abs / 100n;
  const rest = (abs % 100n).toString().padStart(2, "0");
  return `${negative ? "-" : ""}${units.toLocaleString("en-US")}.${rest}`;
}

/**
 * Parses a user-entered amount ("12", "12.5", "12.50") into cents.
 * Returns null for invalid input; the backend re-validates the value.
 */
export function parseMoney(input: string): bigint | null {
  const m = /^\s*(\d{1,12})(?:[.,](\d{1,2}))?\s*$/.exec(input);
  if (!m) return null;
  return BigInt(m[1]) * 100n + BigInt((m[2] ?? "0").padEnd(2, "0"));
}

export function dateTime(rfc3339: string): string {
  if (!rfc3339) return "";
  const d = new Date(rfc3339);
  return Number.isNaN(d.getTime()) ? rfc3339 : d.toLocaleString();
}
