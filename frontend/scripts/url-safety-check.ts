// ASVS 5.0.0 V1.2.2 check (security regression, stand-independent):
//  1) the only URL builder (src/lib/route.ts, href) encodes untrusted path data and parseRoute
//     restores it exactly;
//  2) every link target in src/ is built by href() or is a literal; no javascript:/data:/vbscript:
//     URLs and no dynamic location/window.open targets.
// Usage: node --experimental-transform-types --no-warnings --import ./scripts/ts-resolve.mjs scripts/url-safety-check.ts
// Prints one JSON line per step (same format as the e2e scripts); exit 1 on failure.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { href, parseRoute } from "../src/lib/route.ts";

let failures = 0;
function step(name: string, fn: () => string) {
  let pass = true;
  let detail: string;
  try {
    detail = fn();
  } catch (e) {
    pass = false;
    detail = (e as Error).message;
  }
  if (!pass) failures++;
  console.log(JSON.stringify({ step: name, expected: "OK", actual: pass ? "OK" : "FAILED", pass, detail }));
}

step("Order link encodes untrusted id", () => {
  const nasty = "../x?y=1#z/ &\"<script>";
  const link = href({ page: "order", id: nasty });
  if (!link.startsWith("#/orders/") || /[?#/ "<>&]/.test(link.slice("#/orders/".length)))
    throw new Error(`not encoded: ${link}`);
  const back = parseRoute(link);
  if (back.page !== "order" || back.id !== nasty) throw new Error(`round trip changed the id: ${JSON.stringify(back)}`);
  return link;
});

step("Link targets come from href() or literals; no unsafe URL schemes", () => {
  const src = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src");
  const bad: string[] = [];
  const walk = (d: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        if (e.name !== "gen") walk(p);
      } else if (/\.(ts|tsx)$/.test(e.name)) {
        fs.readFileSync(p, "utf8").split("\n").forEach((line, i) => {
          const at = `${path.relative(src, p)}:${i + 1}`;
          // a scheme at the start of a string literal (comments and object keys like "data:" are not URLs)
          if (/["'`]\s*(javascript|vbscript|data):(?!image\/)/i.test(line)) bad.push(`${at} unsafe scheme`);
          for (const m of line.matchAll(/\bhref=\{([^}]*)\}/g))
            if (!/^\s*href\(/.test(m[1]) && !/^\s*["'`][^$]*["'`]\s*$/.test(m[1])) bad.push(`${at} dynamic href={${m[1]}}`);
          if (/\b(location\.(href|assign|replace)\s*(=|\()|window\.open\()/.test(line)) bad.push(`${at} dynamic navigation`);
        });
      }
    }
  };
  walk(src);
  if (bad.length) throw new Error(bad.join("; "));
  return "ok";
});

process.exit(failures ? 1 : 0);
