// Automated security regression: runs the project's end-to-end security checks against a
// deployed stand and maps every step to the OWASP ASVS 5.0.0 requirement it verifies.
//
//   NODE_EXTRA_CA_CERTS=<ca.crt> node security/tools/regression/run-regression.mjs prod https://localhost:9443
//   NODE_EXTRA_CA_CERTS=<ca.crt> node security/tools/regression/run-regression.mjs lab  https://localhost:8443
// Both stands are tested over HTTPS (security/tls/, security/lab/header-variants/); the
// self-signed localhost certificate is trusted via NODE_EXTRA_CA_CERTS (security/tls/export-ca.sh),
// TLS verification is never disabled.
//
// prod: every step must hold its SECURE expectation -> exit 1 otherwise (CI gate).
// lab:  report which controlled lab defects the suite detects (a step that fails on the
//       vulnerable stand = defect detected); always exit 0 unless a script cannot run.
// Needs IFMS_DEMO_PASSWORD (seed password); never prints secrets. Writes
// security/reports/regression/regression-<mode>.{json,md}.
// The scripts are paused between each other (PAUSE_SECONDS, default 30) because nginx limits
// Login/ChangePassword to 30 requests per minute per IP.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const [mode, baseUrl] = process.argv.slice(2);
if (!["prod", "lab"].includes(mode) || !baseUrl) {
  console.error("usage: run-regression.mjs <prod|lab> <base-url>");
  process.exit(2);
}
if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") {
  console.error("NODE_TLS_REJECT_UNAUTHORIZED=0 is not allowed: trust the stand certificate via NODE_EXTRA_CA_CERTS");
  process.exit(2);
}
if (baseUrl.startsWith("https://") && !process.env.NODE_EXTRA_CA_CERTS) {
  console.error("HTTPS stand: set NODE_EXTRA_CA_CERTS to the stand certificate (security/tls/export-ca.sh)");
  process.exit(2);
}
if (!process.env.IFMS_DEMO_PASSWORD) {
  console.error("IFMS_DEMO_PASSWORD is not set");
  process.exit(2);
}

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const pause = Number(process.env.PAUSE_SECONDS ?? 30);
// url-safety does not touch the stand (static check of the frontend URL builder, V1.2.2).
// xss-csrf and mfa steps carry their ASVS id in the JSON line ("asvs"). mfa reads the e-mailed
// codes from the stand Mailpit (IFMS_MAILPIT_URL; defaults: prod :8025, lab :8026).
const SCRIPTS = ["url-safety", "auth", "bola", "jwt-forgery", "features", "xss-csrf", "mfa"];
const mailpitUrl = process.env.IFMS_MAILPIT_URL ?? (mode === "lab" ? "http://127.0.0.1:8026" : "http://127.0.0.1:8025");

// Step -> ASVS requirement it verifies (steps without an entry are functional set-up steps).
const STEP_ASVS = {
  "WhoAmI without token": "V8.3.1",
  "Login with wrong password": "V6.3.1",
  "WhoAmI with revoked token": "V7.4.1",
  "WhoAmI with the token replaced by re-login": "V7.2.4",
  "WhoAmI with alg=none token": "V9.1.2",
  "A lists products: only own organization": "V8.2.2",
  "A product search with SQL injection: only own organization": "V1.2.4",
  "A GetProduct(B product id)": "V8.2.2",
  "A UpdateProduct(B product id)": "V8.2.2",
  "A DeleteProduct(B product id)": "V8.2.2",
  "A GetOrder(B order id)": "V8.2.2",
  "A ChangeOrderStatus(B order id -> CANCELLED)": "V8.2.2",
  "A ReceiveStock into B warehouse": "V8.2.2",
  "A CreateOrder with B product": "V8.2.2",
  "B order still unchanged": "V8.2.2",
  "A dashboard reflects only Company A": "V8.2.2",
  "VIEWER CreateProduct": "V8.2.1",
  "VIEWER IssueStock": "V8.2.1",
  "OPERATOR ListAuditLogs": "V8.2.1",
  "VIEWER deletes a document": "V8.2.1",
  "Login admin_a sets hardened cookie": "V3.3.1",
  "Cross-origin request gets no Access-Control-Allow-Origin": "V3.4.2",
  "Order link encodes untrusted id": "V1.2.2",
  "Link targets come from href() or literals; no unsafe URL schemes": "V1.2.2",
  "RPC response is typed gRPC-Web with nosniff": "V3.2.1",
  "Document download by direct GET is refused": "V3.2.1",
  "Upload executable disguised as .pdf": "V5.2.2",
  "Upload disallowed extension .html": "V5.2.2",
  "Upload with path in name ../": "V5.3.2",
  "Upload larger than 5 MiB": "V5.2.1",
  "Business RPC before changing the initial password": "V6.4.1",
  "Change password with a WRONG current password": "V6.2.3",
  "Change password with a common password": "V6.2.4",
  "Change password to the current password itself": "V6.4.1",
};
// Steps whose outcome on the lab depends on timing (same-second token issue), reported but
// not used as detection evidence: invalidation of other sessions is ASVS V7.4.3 (L2).
const INFORMATIONAL = new Set(["Old session after password change"]);
// Requirements that a stand-level run cannot exercise; covered by backend integration tests
// that run in CI (cargo test). Through nginx every request from one host has the same IP.
const OTHER_EVIDENCE = {
  "V6.3.1": "per (e-mail, IP) lockout: backend/tests/lockout.rs (prod), backend/tests/lab_flags.rs (lab flag)",
};

const sleep = (s) => new Promise((r) => setTimeout(r, s * 1000));
// Run each e2e script exactly as its package.json entry does, but directly with this Node
// binary (no shell): the entries are plain "node <flags> <script>" commands.
const pkgScripts = JSON.parse(fs.readFileSync(path.join(root, "frontend/package.json"), "utf8")).scripts;
function nodeArgs(name) {
  const cmd = pkgScripts[`e2e:${name}`];
  if (!cmd?.startsWith("node ")) throw new Error(`unexpected e2e:${name} entry: ${cmd}`);
  return cmd.split(/\s+/).slice(1);
}
const results = [];
for (const [i, name] of SCRIPTS.entries()) {
  if (i > 0 && pause > 0) await sleep(pause);
  const run = spawnSync(process.execPath, [...nodeArgs(name), baseUrl], {
    cwd: path.join(root, "frontend"),
    encoding: "utf8",
    env: { ...process.env, NODE_NO_WARNINGS: "1", IFMS_MAILPIT_URL: mailpitUrl },
  });
  const lines = (run.stdout ?? "").split(/\r?\n/).filter((l) => l.startsWith("{"));
  const steps = lines.map((l) => JSON.parse(l)).filter((o) => o.step);
  if (steps.length === 0) {
    console.error(`e2e:${name} produced no steps:\n${run.stderr}`);
    process.exit(2);
  }
  for (const s of steps) {
    const label = s.asvs ?? STEP_ASVS[s.step] ?? null;
    results.push({ script: name, step: s.step, asvs: label ? label.split("/") : [], expected: s.expected, actual: s.actual, pass: s.pass, informational: INFORMATIONAL.has(s.step) });
  }
}

const failed = results.filter((r) => !r.pass && !r.informational);
const byReq = new Map();
for (const r of results.filter((x) => !x.informational)) {
  for (const req of r.asvs) {
    const e = byReq.get(req) ?? { req, steps: 0, failed: 0 };
    e.steps++;
    if (!r.pass) e.failed++;
    byReq.set(req, e);
  }
}
const reqs = [...byReq.values()].sort((a, b) => a.req.localeCompare(b.req, "en", { numeric: true }));

// Lab: compare with the ground truth of the ASVS study (requirements violated by lab flags).
// L1 (ground-truth.csv, the coverage ladder) and the selected L2 requirements (l2-selected.csv)
// are kept apart so that the L1 figures stay comparable with the published theses.
const labViolations = (file) => {
  const f = path.join(root, "research/asvs-coverage/v2", file);
  if (mode !== "lab" || !fs.existsSync(f)) return [];
  return fs.readFileSync(f, "utf8").replace(/^﻿/, "").split(/\r?\n/).slice(1)
    .map((l) => l.split(",")).filter((c) => c[1] === "violated" && c[2]?.startsWith("lab:"))
    .map((c) => ({ req: c[0], flag: c[2].slice(4) }));
};
const expectedLab = labViolations("ground-truth.csv");
const expectedLabL2 = labViolations("l2-selected.csv");
const detected = new Set(reqs.filter((r) => r.failed > 0).map((r) => r.req));

const out = path.join(root, "security/reports/regression");
fs.mkdirSync(out, { recursive: true });
const summary = {
  mode, baseUrl, at: new Date().toISOString(),
  steps: results.length, failedSteps: failed.length,
  requirementsCovered: reqs.length,
  ...(mode === "lab" ? {
    labDefects: expectedLab.length,
    labDefectsDetected: expectedLab.filter((d) => detected.has(d.req)).length,
    notDetectedByE2e: expectedLab.filter((d) => !detected.has(d.req)).map((d) => `${d.req} (${d.flag})`),
    coveredByIntegrationTests: OTHER_EVIDENCE,
    labDefectsL2: expectedLabL2.length,
    labDefectsL2Detected: expectedLabL2.filter((d) => detected.has(d.req)).length,
  } : {}),
};
fs.writeFileSync(path.join(out, `regression-${mode}.json`), JSON.stringify({ summary, requirements: reqs, results }, null, 2));

const md = [
  `# Security regression — ${mode} (${baseUrl})`, "", `Run: ${summary.at}`, "",
  "| Requirement | Steps | Failed |", "|---|---|---|",
  ...reqs.map((r) => `| ${r.req} | ${r.steps} | ${r.failed} |`), "",
];
if (mode === "lab") {
  md.push(`Lab defects (ground truth): ${summary.labDefects}; detected by the e2e suite: ${summary.labDefectsDetected}.`, "");
  md.push("| Requirement | Lab flag | Detected |", "|---|---|---|");
  for (const d of expectedLab) {
    const how = detected.has(d.req) ? "yes" : OTHER_EVIDENCE[d.req] ? `no (stand-level); integration tests: ${OTHER_EVIDENCE[d.req]}` : "no";
    md.push(`| ${d.req} | ${d.flag} | ${how} |`);
  }
  md.push("");
  if (expectedLabL2.length) {
    md.push(`Selected L2 lab defects (l2-selected.csv): ${summary.labDefectsL2}; detected by the e2e suite: ${summary.labDefectsL2Detected}.`, "");
    md.push("| Requirement (L2) | Lab flag | Detected |", "|---|---|---|");
    for (const d of expectedLabL2) md.push(`| ${d.req} | ${d.flag} | ${detected.has(d.req) ? "yes" : "no"} |`);
    md.push("");
  }
} else {
  md.push(failed.length === 0 ? "All secure expectations hold." : `FAILED steps: ${failed.map((f) => `${f.script}: ${f.step}`).join("; ")}`);
}
fs.writeFileSync(path.join(out, `regression-${mode}.md`), md.join("\n") + "\n");

console.log(JSON.stringify(summary));
process.exit(mode === "prod" && failed.length > 0 ? 1 : 0);
