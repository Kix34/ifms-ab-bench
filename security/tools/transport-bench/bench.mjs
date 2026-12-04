// Size and latency of one RPC over three transports of the same lab backend:
//   grpc-web   binary gRPC-Web (what the browser sends)
//   grpc-text  gRPC-Web-text (base64)
//   json       lab JSON gateway (lab::json_api, IFMS_LAB_JSON_API=1)
// Runs inside the lab Docker network and calls backend-lab:50051 directly, so nginx
// is not in the path for any transport. The "sqli" lab flag must be OFF.
//
// Usage (from run.sh): node bench.mjs <out-dir>
// Env: TARGET (default http://backend-lab:50051), BENCH_USER, IFMS_DEMO_PASSWORD,
//      N (measured requests per transport, default 200), WARMUP (default 20).

import { gzipSync } from "node:zlib";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const OUT = process.argv[2] ?? "/out";
const TARGET = process.env.TARGET ?? "http://backend-lab:50051";
const USER = process.env.BENCH_USER ?? "viewer_a@ifms.local";
const PASSWORD = process.env.IFMS_DEMO_PASSWORD;
const N = Number(process.env.N ?? 200);
const WARMUP = Number(process.env.WARMUP ?? 20);
const QUERY = process.env.QUERY ?? "";
if (!PASSWORD) throw new Error("IFMS_DEMO_PASSWORD is required");

// ---------- protobuf / gRPC-Web framing ----------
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
const frame = (msg) => {
  const h = Buffer.alloc(5);
  h.writeUInt32BE(msg.length, 1);
  return Buffer.concat([h, msg]);
};

/** Data frame payload of a gRPC-Web response (flag 0x00); trailers frame is skipped. */
function dataMessage(body) {
  let i = 0;
  while (i + 5 <= body.length) {
    const flag = body[i];
    const len = body.readUInt32BE(i + 1);
    if (flag === 0) return body.subarray(i + 5, i + 5 + len);
    i += 5 + len;
  }
  return Buffer.alloc(0);
}

/** Number of top-level occurrences of a length-delimited field (repeated message). */
function countField(msg, field) {
  let i = 0;
  let n = 0;
  const readVarint = () => {
    let shift = 0;
    let v = 0;
    for (;;) {
      const b = msg[i++];
      v += (b & 0x7f) * 2 ** shift;
      if (b < 0x80) return v;
      shift += 7;
    }
  };
  while (i < msg.length) {
    const key = readVarint();
    const f = Math.floor(key / 8);
    const wt = key & 7;
    if (wt === 0) readVarint();
    else if (wt === 2) {
      const len = readVarint();
      if (f === field) n++;
      i += len;
    } else if (wt === 1) i += 8;
    else if (wt === 5) i += 4;
    else throw new Error(`unsupported wire type ${wt}`);
  }
  return n;
}

const PATH = "ifms.v1.ProductService/ListProducts";
const TRANSPORTS = {
  "grpc-web": {
    url: `${TARGET}/${PATH}`,
    type: "application/grpc-web+proto",
    body: frame(str(1, QUERY)),
    items: (b) => countField(dataMessage(b), 1),
  },
  "grpc-text": {
    url: `${TARGET}/${PATH}`,
    type: "application/grpc-web-text",
    body: Buffer.from(frame(str(1, QUERY)).toString("base64")),
    // Each frame is base64-encoded separately, so padding can appear mid-body.
    items: (b) =>
      countField(
        dataMessage(Buffer.concat(b.toString().split(/(?<==)(?=[^=])/).map((c) => Buffer.from(c, "base64")))),
        1,
      ),
  },
  json: {
    url: `${TARGET}/lab-json/${PATH}`,
    type: "application/json",
    body: Buffer.from(JSON.stringify({ query: QUERY })),
    items: (b) => (JSON.parse(b.toString()).products ?? []).length,
  },
};

async function login() {
  const res = await fetch(`${TARGET}/ifms.v1.AuthService/Login`, {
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

async function call(t, token) {
  const start = performance.now();
  const res = await fetch(t.url, {
    method: "POST",
    // Without "accept", tonic-web answers a gRPC-Web-text request in binary; a real
    // text client asks for text explicitly.
    headers: { "content-type": t.type, accept: t.type, "x-grpc-web": "1", authorization: `Bearer ${token}` },
    body: t.body,
  });
  const body = Buffer.from(await res.arrayBuffer());
  const ms = performance.now() - start;
  if (res.status !== 200) throw new Error(`HTTP ${res.status}: ${body.toString().slice(0, 200)}`);
  const gs = res.headers.get("grpc-status");
  if (gs && gs !== "0") throw new Error(`grpc-status ${gs}`);
  return { ms, body };
}

const pct = (sorted, p) => sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
const round = (x, d = 2) => Math.round(x * 10 ** d) / 10 ** d;

const token = await login();
const results = {};
// Interleave transports round-robin so that drift (cache, GC, DB) affects all equally.
const names = Object.keys(TRANSPORTS);
for (const name of names) results[name] = { times: [], sample: null };
for (let i = 0; i < WARMUP; i++) for (const name of names) await call(TRANSPORTS[name], token);
for (let i = 0; i < N; i++) {
  for (const name of names) {
    const r = await call(TRANSPORTS[name], token);
    results[name].times.push(r.ms);
    results[name].sample ??= r.body;
  }
}

const summary = { target: TARGET, rpc: PATH, query: QUERY, n: N, warmup: WARMUP, at: new Date().toISOString(), transports: {} };
for (const name of names) {
  const t = TRANSPORTS[name];
  const s = results[name];
  const sorted = [...s.times].sort((a, b) => a - b);
  const mean = s.times.reduce((a, b) => a + b, 0) / s.times.length;
  summary.transports[name] = {
    items: t.items(s.sample),
    request_bytes: t.body.length,
    response_bytes: s.sample.length,
    response_bytes_gzip: gzipSync(s.sample).length,
    latency_ms: { p50: round(pct(sorted, 50)), p95: round(pct(sorted, 95)), mean: round(mean), min: round(sorted[0]) },
  };
}

mkdirSync(OUT, { recursive: true });
writeFileSync(join(OUT, "summary.json"), `${JSON.stringify(summary, null, 2)}\n`);
console.log(JSON.stringify(summary, null, 2));
