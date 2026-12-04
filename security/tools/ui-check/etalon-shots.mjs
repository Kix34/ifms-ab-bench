// Reference ("etalon") web screenshots of the live experiments on both stands.
// Chromium via Playwright, same login/navigation mechanics as ui-check.mjs.
//   IFMS_DEMO_PASSWORD=... node etalon-shots.mjs
// Writes PNGs into security/evidence/etalon/<exp>/ (lab = :8081, prod = :8080).
import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EVID = path.resolve(HERE, "../../evidence/etalon");
const PW = process.env.IFMS_DEMO_PASSWORD;
if (!PW) throw new Error("IFMS_DEMO_PASSWORD missing");

const STANDS = [
  { base: "http://127.0.0.1:8081", tag: "lab" },
  { base: "http://127.0.0.1:8080", tag: "prod" },
];
const SQLI = "%') OR 1=1 -- "; // closes the WHERE paren, comments the rest
const out = (exp, name) => {
  const dir = path.join(EVID, exp);
  fs.mkdirSync(dir, { recursive: true });
  return path.join(dir, name);
};

const log = [];
const note = (o) => { log.push(o); console.log(JSON.stringify(o)); };

const browser = await chromium.launch();
async function ctxPage() {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  return { ctx, page: await ctx.newPage() };
}
async function login(page, base, email) {
  await page.goto(`${base}/#/dashboard`);
  await page.fill("#email", email);
  await page.fill("#password", PW);
  await page.click("button[type=submit]");
  await page.waitForSelector("[data-testid=current-role]");
}

for (const { base, tag } of STANDS) {
  // ---- banner (lab only) ----
  if (tag === "lab") {
    const { ctx, page } = await ctxPage();
    await login(page, base, "admin_a@ifms.local");
    await page.waitForSelector("[role=alert]:has-text('VULNERABLE LAB')");
    await page.screenshot({ path: out(".", "vulnerable-lab-banner.png") });
    await ctx.close();
  }

  // ---- EXP-01 SQLi on Products search ----
  {
    const { ctx, page } = await ctxPage();
    await login(page, base, "admin_a@ifms.local");
    await page.goto(`${base}/#/products`);
    await page.waitForSelector("table");
    await page.fill("input[placeholder='Search by SKU or name']", SQLI);
    await page.click("button:has-text('Search')");
    // Wait for the SEARCH result specifically (not the initial page load): a foreign B- row
    // appears on the vulnerable stand, or the empty-state appears on the safe stand.
    await page.waitForFunction(
      () => {
        const cells = [...document.querySelectorAll("tbody tr td:first-child")].map((c) => (c.textContent || "").trim());
        return cells.some((s) => s.startsWith("B-")) || /No products found/.test(document.body.innerText);
      },
      null, { timeout: 15000 },
    );
    const skus = await page.locator("tbody tr td:first-child").allTextContents();
    const foreign = skus.filter((s) => s.trim().startsWith("B-"));
    note({ exp: "exp-01", stand: tag, rows: skus.length, foreignBrows: foreign.length });
    await page.screenshot({ path: out("exp-01-sqli", `products-search-${tag}.png`), fullPage: true });
    await ctx.close();
  }

  // ---- EXP-05 BOLA: admin_a opens a Company B order by id ----
  {
    // get a Company B order id + number from B's own session
    const b = await ctxPage();
    await login(b.page, base, "admin_b@ifms.local");
    await b.page.goto(`${base}/#/orders`);
    await b.page.waitForSelector("tbody tr a");
    const href = await b.page.locator("tbody tr a").first().getAttribute("href");
    const bId = href.split("/").pop();
    await b.ctx.close();

    const a = await ctxPage();
    await login(a.page, base, "admin_a@ifms.local");
    await a.page.goto(`${base}/#/orders/${bId}`);
    // lab: order loads (title "Order B-..."); prod: error banner
    await a.page.waitForFunction(
      () => document.querySelector("h1")?.textContent?.startsWith("Order ")
        || document.querySelector("[class*=border]")?.textContent?.match(/not found|permission|error/i),
      null, { timeout: 15000 },
    ).catch(() => {});
    const title = await a.page.locator("h1").first().textContent().catch(() => "");
    const opened = /^Order\s+\S/.test((title || "").trim()) && !/^Order$/.test((title || "").trim());
    note({ exp: "exp-05", stand: tag, bOrderId: bId, headerTitle: title, opened });
    await a.page.screenshot({ path: out("exp-05-bola", `foreign-order-${tag}.png`), fullPage: true });
    await a.ctx.close();
  }
}

await browser.close();
fs.writeFileSync(out(".", "etalon-web-shots.json"), JSON.stringify(log, null, 2) + "\n");
console.log(JSON.stringify({ summary: "done", shots: log.length }));
