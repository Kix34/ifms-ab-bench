#!/usr/bin/env node
// Builds summary.md (Ukrainian, for chapter 3.6) from summary.json written by run.mjs.
//   node security/tools/dast-transport/summarize.mjs <out-dir>
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const OUT = resolve(process.argv[2] ?? "security/reports/dast-transport/run");
const { generated, commit, results } = JSON.parse(readFileSync(join(OUT, "summary.json"), "utf8"));

const NAMES = {
  Z1: "ZAP, gRPC-Web (бінарний)",
  Z2: "ZAP + доповнення gRPC, gRPC-Web (бінарний)",
  Z3: "ZAP + доповнення gRPC, gRPC-Web-text (base64)",
  Z4: "ZAP, JSON",
  S1: "SQLMap, gRPC-Web (бінарний)",
  S2: "SQLMap, gRPC-Web, точку ін'єкції позначено вручну",
  S3: "SQLMap, JSON",
};
const yes = (b) => (b ? "так" : "ні");
const get = (cond, defect) => results.find((r) => r.condition === cond && r.defect === defect);
const conds = [...new Set(results.map((r) => r.condition))];

const verdict = (r) => {
  if (!r) return "—";
  if (r.error) return `помилка: ${r.error}`;
  if (r.verdict) return r.verdict;
  return r.detected ? r.sqli_alerts.map((a) => a.name).filter((v, i, a) => a.indexOf(v) === i).join("; ") : "SQLi не виявлено";
};

const lines = [
  "# Експеримент DAST за транспортом: JSON проти gRPC-Web",
  "",
  `- Згенеровано (UTC): ${generated}`,
  `- git commit: ${commit}`,
  "- Об'єкт: лабораторний стенд, той самий код серверної частини; контрольований дефект EXP-01 (SQL-ін'єкція в пошуку товарів).",
  "- Умова «дефект є»: `IFMS_LAB_VULNS` містить `sqli`; умова «дефекту немає» (контроль хибних тривог): безпечна реалізація пошуку.",
  "- Звернень до вразливого SQL і помилок SQL під час сканування — за журналом серверної частини.",
  "",
  "| Умова | Дефект | Виявив SQLi | Вердикт інструмента | Запитів сканера | Звернень до вразливого SQL | Помилок SQL | Тривалість, с |",
  "|---|---|---|---|---|---|---|---|",
];
for (const c of conds) {
  for (const d of ["on", "off"]) {
    const r = get(c, d);
    if (!r) continue;
    lines.push(
      `| ${c} ${NAMES[c] ?? c} | ${d === "on" ? "є" : "немає"} | ${yes(r.detected)} | ${verdict(r)} | ${r.scanner_requests ?? "—"} | ${r.backend?.vulnerable_sql_executions ?? "—"} | ${r.backend?.sql_errors ?? "—"} | ${r.scan_duration_s ?? r.duration_s ?? "—"} |`,
    );
  }
}
lines.push("", "Встановлені доповнення ZAP і стан початкових запитів (seed) — у `result.json` кожної умови.");
writeFileSync(join(OUT, "summary.md"), `${lines.join("\n")}\n`);
console.log(lines.join("\n"));
