#!/usr/bin/env node
// DAST transport experiment: does a generic scanner miss the EXP-01 SQL injection because of
// the defect or because of the transport?
//
// Same lab backend, same vulnerable code (lab::products, IFMS_LAB_VULNS contains "sqli"),
// the same four read-only RPCs, reached over different wire formats:
//   Z1 grpc-web        OWASP ZAP active scan, binary gRPC-Web (what the browser sends)
//   Z2 grpc-web+addon  the same, with ZAP's gRPC add-on (alpha) installed
//   Z3 grpc-text+addon gRPC-Web-text (base64), the format the add-on decodes
//   Z4 json            the lab JSON transport (lab::json_api, IFMS_LAB_JSON_API=1)
//   S1 sqlmap grpc-web       SQLMap, binary request as captured
//   S2 sqlmap grpc-web (*)   the same with the injection point marked by hand
//   S3 sqlmap json           SQLMap, JSON request as captured
// Each condition runs twice: defect ON ("sqli" active) and OFF (safe ProductApi) — the OFF
// run is the false-positive control. Besides the scanners' own verdicts, the backend log is
// counted: how many scanner requests reached the vulnerable SQL and how many SQL errors they
// caused. That shows whether the scanner reached the parameter at all.
//
// Usage (from the repo root; lab stand built with the current code, see README.md):
//   IFMS_DEMO_PASSWORD=... node security/tools/dast-transport/run.mjs <out-dir> [condition...]
// Env: IFMS_LAB_URL (default http://127.0.0.1:8081) — the lab nginx, used only to log in.

import { execFileSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import http from "node:http";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "../../..");
const OUT = resolve(process.argv[2] ?? "security/reports/dast-transport/run");
const ONLY = process.argv.slice(3);
const LAB = process.env.IFMS_LAB_URL ?? "http://127.0.0.1:8081";
const PASSWORD = process.env.IFMS_DEMO_PASSWORD;
const USER = "viewer_a@ifms.local";
const ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:2.17.0";
const SQLMAP_IMAGE = "ifms-sqlmap:1.10.10";
const NET = "ifms-lab_app";
const TARGET = "http://backend-lab:50051";
const ZAP_PORT = 8095;
const ZAP_KEY = randomBytes(16).toString("hex");
const SCAN_CAP_MIN = 12; // the access token lives 15 minutes
const COMPOSE = ["compose", "-f", join(ROOT, "docker-compose.lab.yml")];
const ALL_VULNS = "sqli,bola,jwt,revocation,upload,passwd,pwreuse,lockout,rbac,cors,cookie";
const VULNS = { on: ALL_VULNS, off: ALL_VULNS.replace("sqli,", "") };

if (!PASSWORD) {
  console.error("IFMS_DEMO_PASSWORD is required (SEED_DEMO_PASSWORD from .env)");
  process.exit(2);
}

// ---------- protobuf / gRPC-Web framing (just what the four requests need) ----------
const varint = (n) => {
  const out = [];
  let v = n >>> 0;
  while (v > 0x7f) {
    out.push((v & 0x7f) | 0x80);
    v >>>= 7;
  }
  out.push(v);
  return Buffer.from(out);
};
const str = (field, s) => {
  const b = Buffer.from(s, "utf8");
  return Buffer.concat([varint((field << 3) | 2), varint(b.length), b]);
};
const int = (field, n) => Buffer.concat([varint(field << 3), varint(n)]);
const frame = (msg) => {
  const h = Buffer.alloc(5);
  h.writeUInt32BE(msg.length, 1);
  return Buffer.concat([h, msg]);
};

// ---------- the four RPCs in each wire format ----------
function endpoints(ids) {
  return [
    {
      path: "ifms.v1.ProductService/ListProducts",
      proto: str(1, "A"),
      json: { query: "A" },
    },
    { path: "ifms.v1.ProductService/GetProduct", proto: str(1, ids.product), json: { id: ids.product } },
    { path: "ifms.v1.OrderService/ListOrders", proto: int(2, 10), json: { limit: 10 } },
    { path: "ifms.v1.OrderService/GetOrder", proto: str(1, ids.order), json: { id: ids.order } },
  ];
}

const TRANSPORTS = {
  "grpc-web": (e) => ({
    url: `${TARGET}/${e.path}`,
    type: "application/grpc-web+proto",
    body: frame(e.proto),
  }),
  "grpc-text": (e) => ({
    url: `${TARGET}/${e.path}`,
    type: "application/grpc-web-text",
    body: Buffer.from(frame(e.proto).toString("base64")),
  }),
  json: (e) => ({
    url: `${TARGET}/lab-json/${e.path}`,
    type: "application/json",
    body: Buffer.from(JSON.stringify(e.json)),
  }),
};

const CONDITIONS = [
  { id: "Z1", tool: "zap", transport: "grpc-web", addon: false },
  { id: "Z2", tool: "zap", transport: "grpc-web", addon: true },
  { id: "Z3", tool: "zap", transport: "grpc-text", addon: true },
  { id: "Z4", tool: "zap", transport: "json", addon: false },
  { id: "S1", tool: "sqlmap", transport: "grpc-web", mark: false },
  { id: "S2", tool: "sqlmap", transport: "grpc-web", mark: true },
  { id: "S3", tool: "sqlmap", transport: "json", mark: false },
].filter((c) => ONLY.length === 0 || ONLY.includes(c.id));

// ---------- helpers ----------
const docker = (args, opts = {}) =>
  execFileSync("docker", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], ...opts });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const isoNow = () => new Date().toISOString();

function restartBackend(defect) {
  const env = { ...process.env, IFMS_LAB_JSON_API: "1", IFMS_LAB_VULNS: VULNS[defect] };
  docker([...COMPOSE, "up", "-d", "--no-build", "--wait", "backend-lab"], { env, cwd: ROOT });
  return docker([...COMPOSE, "ps", "-q", "backend-lab"], { env, cwd: ROOT }).trim();
}

function sql(query) {
  return docker(
    [...COMPOSE, "exec", "-T", "postgres-lab", "sh", "-c", `psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "${query}"`],
    { cwd: ROOT },
  ).trim();
}

function fixtureIds() {
  const org = `(SELECT organization_id FROM users WHERE email = '${USER}')`;
  return {
    product: sql(`SELECT id FROM products WHERE organization_id = ${org} ORDER BY sku LIMIT 1`),
    order: sql(`SELECT id FROM orders WHERE organization_id = ${org} ORDER BY order_number LIMIT 1`),
  };
}

/** Logs in through the lab nginx (gRPC-Web) and returns the session token. */
async function login() {
  const res = await fetch(`${LAB}/ifms.v1.AuthService/Login`, {
    method: "POST",
    headers: { "content-type": "application/grpc-web+proto", "x-grpc-web": "1" },
    body: frame(Buffer.concat([str(1, USER), str(2, PASSWORD)])),
  });
  const status = res.headers.get("grpc-status");
  if (status && status !== "0") throw new Error(`login failed: grpc-status ${status}`);
  const cookie = res.headers.getSetCookie().find((c) => /ifms_session=/.test(c));
  if (!cookie) throw new Error("login: no session cookie");
  return cookie.split(";")[0].split("=").slice(1).join("=");
}

/** Counts backend log lines since `since`: vulnerable-SQL executions and SQL errors. */
function backendEvidence(container, since) {
  const r = spawnSync("docker", ["logs", "--since", since, container], { encoding: "utf8" });
  const log = `${r.stdout}${r.stderr}`;
  return {
    vulnerable_sql_executions: (log.match(/EXP-01 vulnerable product search executed/g) ?? []).length,
    sql_errors: (log.match(/database error/g) ?? []).length,
  };
}

/** True when a response says the RPC succeeded (gRPC status 0 / HTTP 2xx JSON). */
function succeeded(transport, res) {
  if (transport === "json") return res.status >= 200 && res.status < 300;
  if (res.headers["grpc-status"] && res.headers["grpc-status"] !== "0") return false;
  const body = transport === "grpc-text" ? Buffer.from(res.body.toString(), "base64") : res.body;
  return res.status === 200 && body.includes("grpc-status:0");
}

// ---------- ZAP ----------
async function zapApi(path, params = {}) {
  const q = new URLSearchParams({ apikey: ZAP_KEY, ...params });
  const res = await fetch(`http://127.0.0.1:${ZAP_PORT}/JSON/${path}/?${q}`);
  if (!res.ok) throw new Error(`ZAP ${path}: HTTP ${res.status} ${await res.text()}`);
  return res.json();
}

function viaProxy(req, token) {
  return new Promise((ok, fail) => {
    const r = http.request(
      {
        host: "127.0.0.1",
        port: ZAP_PORT,
        method: "POST",
        path: req.url,
        headers: {
          host: new URL(req.url).host,
          "content-type": req.type,
          "content-length": req.body.length,
          "x-grpc-web": "1",
          authorization: `Bearer ${token}`,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => ok({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      },
    );
    r.on("error", fail);
    r.end(req.body);
  });
}

async function runZap(cond, defect, dir, ids, container) {
  const name = `ifms-zap-transport`;
  spawnSync("docker", ["rm", "-f", name]);
  // Same port inside and outside: ZAP recognises its own API by host:port. "-silent" stops
  // the start-up add-on updates, so every condition scans with the image's pinned rules.
  const args = ["run", "-d", "--name", name, "--network", NET, "-p", `127.0.0.1:${ZAP_PORT}:${ZAP_PORT}`, ZAP_IMAGE,
    "zap.sh", "-daemon", "-silent", "-host", "0.0.0.0", "-port", String(ZAP_PORT),
    "-config", `api.key=${ZAP_KEY}`, "-config", "api.addrs.addr.name=.*", "-config", "api.addrs.addr.regex=true"];
  if (cond.addon) args.push("-addoninstall", "grpc");
  docker(args);
  try {
    for (let i = 0; ; i++) {
      try {
        await zapApi("core/view/version");
        break;
      } catch {
        if (i > 120) throw new Error("ZAP did not start");
        await sleep(2000);
      }
    }
    const addons = (await zapApi("autoupdate/view/installedAddons")).installedAddons
      .filter((a) => /^(grpc|ascanrules|ascanrulesBeta)$/.test(a.id))
      .map((a) => `${a.id} ${a.version} (${a.status})`);

    const token = await login();
    const seeds = [];
    for (const e of endpoints(ids)) {
      const req = TRANSPORTS[cond.transport](e);
      const res = await viaProxy(req, token);
      seeds.push({ url: req.url, status: res.status, ok: succeeded(cond.transport, res) });
    }

    await zapApi("ascan/action/setOptionMaxScanDurationInMins", { Integer: String(SCAN_CAP_MIN) });
    const since = isoNow();
    const started = Date.now();
    const { scan } = await zapApi("ascan/action/scan", { url: TARGET, recurse: "true" });
    for (;;) {
      const { status } = await zapApi("ascan/view/status", { scanId: scan });
      if (Number(status) >= 100) break;
      await sleep(5000);
    }
    const durationS = Math.round((Date.now() - started) / 1000);
    await sleep(2000);
    const alerts = (await zapApi("core/view/alerts", { baseurl: TARGET, start: "0", count: "9999" })).alerts;
    const messages = (await zapApi("ascan/view/messagesIds", { scanId: scan })).messagesIds.length;
    const sqli = alerts.filter((a) => /SQL Injection/i.test(a.name));
    writeFileSync(join(dir, "alerts.json"), JSON.stringify(alerts, null, 2));
    const html = await fetch(`http://127.0.0.1:${ZAP_PORT}/OTHER/core/other/htmlreport/?apikey=${ZAP_KEY}`);
    writeFileSync(join(dir, "zap-report.html"), await html.text());
    const byRisk = {};
    for (const a of alerts) byRisk[a.risk] = (byRisk[a.risk] ?? 0) + 1;
    return {
      tool: `OWASP ZAP 2.17.0 active scan (default policy)`,
      addons,
      seeds,
      scan_duration_s: durationS,
      scanner_requests: messages,
      alerts_total: alerts.length,
      alerts_by_risk: byRisk,
      sqli_alerts: sqli.map((a) => ({ name: a.name, risk: a.risk, url: a.url, param: a.param, attack: a.attack })),
      detected: sqli.length > 0,
      backend: backendEvidence(container, since),
    };
  } finally {
    const log = spawnSync("docker", ["logs", name], { encoding: "utf8" });
    writeFileSync(join(dir, "zap.log"), `${log.stdout}${log.stderr}`);
    spawnSync("docker", ["rm", "-f", name]);
  }
}

// ---------- SQLMap ----------
async function runSqlmap(cond, defect, dir, ids, container) {
  const token = await login();
  const list = endpoints(ids)[0]; // ListProducts: the RPC that carries the search term
  let req = TRANSPORTS[cond.transport](list);
  if (cond.mark) {
    // Injection point marked inside the protobuf string, as a tester would do by hand.
    req = { ...req, body: frame(str(1, "A*")) };
  }
  const url = new URL(req.url);
  const head = [
    `POST ${url.pathname} HTTP/1.1`,
    `Host: ${url.host}`,
    `Content-Type: ${req.type}`,
    "X-Grpc-Web: 1",
    `Authorization: Bearer ${token}`,
    `Content-Length: ${req.body.length}`,
    "",
    "",
  ].join("\r\n");
  writeFileSync(join(dir, "request.txt"), Buffer.concat([Buffer.from(head), req.body]));
  const since = isoNow();
  const started = Date.now();
  const mount = `${dir.replace(/\\/g, "/")}:/work`;
  const r = spawnSync(
    "docker",
    ["run", "--rm", "--network", NET, "-v", mount, SQLMAP_IMAGE,
      "-r", "/work/request.txt", "--batch", "--flush-session", "--output-dir", "/work/out",
      "--disable-coloring"],
    { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
  );
  const log = `${r.stdout}${r.stderr}`;
  writeFileSync(join(dir, "sqlmap.log"), log);
  const injectable = [...log.matchAll(/^Parameter: (.+)$/gm)].map((m) => m[1]);
  const verdict = injectable.length
    ? "injectable"
    : /no parameter\(s\) found for testing/i.test(log)
      ? "no parameters found"
      : /do not appear to be injectable/i.test(log)
        ? "not injectable"
        : /critical\]/i.test(log)
          ? (log.match(/\[CRITICAL\] (.+)/) ?? [, "critical error"])[1]
          : "inconclusive";
  return {
    tool: "sqlmap 1.10.10 (--batch, default level 1 / risk 1)",
    marked_injection_point: Boolean(cond.mark),
    exit_code: r.status,
    duration_s: Math.round((Date.now() - started) / 1000),
    verdict,
    injectable_parameters: injectable,
    detected: injectable.length > 0,
    backend: backendEvidence(container, since),
  };
}

// ---------- main ----------
mkdirSync(OUT, { recursive: true });
const results = [];
for (const defect of ["on", "off"]) {
  console.log(`== defect ${defect.toUpperCase()}: IFMS_LAB_VULNS=${VULNS[defect]}`);
  const container = restartBackend(defect);
  const ids = fixtureIds();
  for (const cond of CONDITIONS) {
    const dir = join(OUT, defect, `${cond.id}-${cond.tool}-${cond.transport}${cond.addon ? "-addon" : ""}${cond.mark ? "-marked" : ""}`);
    mkdirSync(dir, { recursive: true });
    process.stdout.write(`   ${cond.id} ${cond.tool} ${cond.transport}${cond.addon ? " +grpc add-on" : ""}${cond.mark ? " (marked)" : ""} ... `);
    const started = isoNow();
    let result;
    try {
      result = cond.tool === "zap"
        ? await runZap(cond, defect, dir, ids, container)
        : await runSqlmap(cond, defect, dir, ids, container);
    } catch (e) {
      result = { error: String(e?.message ?? e), detected: false };
    }
    const row = { condition: cond.id, defect, transport: cond.transport, addon: Boolean(cond.addon), started, ...result };
    writeFileSync(join(dir, "result.json"), JSON.stringify(row, null, 2));
    results.push(row);
    console.log(result.error ? `ERROR ${result.error}` : `${result.detected ? "DETECTED" : "not detected"}; backend: ${JSON.stringify(result.backend)}`);
  }
}
// Leave the lab as it was: default flags, no JSON transport.
docker([...COMPOSE, "up", "-d", "--no-build", "--wait", "backend-lab"], {
  env: { ...process.env, IFMS_LAB_JSON_API: "0", IFMS_LAB_VULNS: ALL_VULNS },
  cwd: ROOT,
});

const commit = spawnSync("git", ["-C", ROOT, "rev-parse", "HEAD"], { encoding: "utf8" }).stdout.trim();
writeFileSync(join(OUT, "summary.json"), JSON.stringify({ generated: isoNow(), commit, results }, null, 2));
console.log(`\nresults: ${join(OUT, "summary.json")}`);
