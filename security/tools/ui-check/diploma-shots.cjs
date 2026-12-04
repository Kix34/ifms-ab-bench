// Pre-release screenshots for the diploma (figures 2.8 Users, 2.9 Documents).
// Usage: IFMS_DEMO_PASSWORD=... node diploma-shots.cjs http://127.0.0.1:8080 <out-dir>
const { chromium } = require("playwright");
const path = require("node:path");
const fs = require("node:fs");

const BASE = process.argv[2] || "http://127.0.0.1:8080";
const OUT = process.argv[3] || "../../evidence/m4-ui";
const PW = process.env.IFMS_DEMO_PASSWORD;
if (!PW) throw new Error("IFMS_DEMO_PASSWORD missing");
fs.mkdirSync(OUT, { recursive: true });

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  const page = await ctx.newPage();
  await page.goto(`${BASE}/#/dashboard`);
  await page.fill("#email", "admin_a@ifms.local");
  await page.fill("#password", PW);
  await page.click("button[type=submit]");
  await page.waitForLoadState("networkidle");

  await page.goto(`${BASE}/#/users`);
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(600);
  const users = path.join(OUT, "admin_a-users.png");
  await page.screenshot({ path: users, fullPage: true });
  console.log("saved", users);

  await page.goto(`${BASE}/#/documents`);
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(600);
  const docs = path.join(OUT, "admin_a-documents.png");
  await page.screenshot({ path: docs, fullPage: true });
  console.log("saved", docs);

  await browser.close();
})();
