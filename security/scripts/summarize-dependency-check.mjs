// Prints a compact table of Dependency-Check findings from dependency-check-report.json.
// Usage: node security/scripts/summarize-dependency-check.mjs <report.json> [> summary.md]
import fs from "node:fs";

const file = process.argv[2];
if (!file) {
  console.error("usage: summarize-dependency-check.mjs <dependency-check-report.json>");
  process.exit(2);
}
const report = JSON.parse(fs.readFileSync(file, "utf8"));
const rows = [];
for (const dep of report.dependencies ?? []) {
  for (const v of dep.vulnerabilities ?? []) {
    const score = v.cvssv3?.baseScore ?? v.cvssv4?.baseScore ?? v.cvssv2?.score ?? "";
    const cves = (v.references ?? [])
      .map((r) => /CVE-\d{4}-\d+/.exec(r.name ?? r.url ?? "")?.[0])
      .filter(Boolean);
    if (/^CVE-\d{4}-\d+$/.test(v.name ?? "")) cves.push(v.name);
    rows.push({
      dependency: dep.fileName,
      id: v.name,
      source: v.source ?? "",
      severity: v.severity ?? "",
      score: typeof score === "number" ? score.toFixed(1) : score,
      cves: [...new Set(cves)].join(" "),
    });
  }
}
rows.sort((a, b) => Number(b.score || 0) - Number(a.score || 0));
console.log(`Report: ${file}`);
console.log(`Scanned dependencies: ${(report.dependencies ?? []).length}; findings: ${rows.length}\n`);
console.log("| Dependency | ID | Source | Severity | CVSS | CVE refs |");
console.log("|---|---|---|---|---|---|");
for (const r of rows) {
  console.log(`| ${r.dependency} | ${r.id} | ${r.source} | ${r.severity} | ${r.score} | ${r.cves} |`);
}
