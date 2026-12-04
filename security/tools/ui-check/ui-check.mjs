// Real-browser UI verification of IFMS (Chromium via Playwright).
// Usage: IFMS_DEMO_PASSWORD=... node ui-check.mjs http://127.0.0.1:8080 <screenshot-dir>
import { chromium } from "playwright";
import fs from "node:fs";
import path from "node:path";

const BASE = process.argv[2] ?? "http://127.0.0.1:8080";
const SHOTS = process.argv[3] ?? "./shots";
const PW = process.env.IFMS_DEMO_PASSWORD;
if (!PW) throw new Error("IFMS_DEMO_PASSWORD missing");
fs.mkdirSync(SHOTS, { recursive: true });

let failures = 0;
const results = [];
function check(name, ok, detail = "") {
  if (!ok) failures++;
  results.push({ check: name, pass: !!ok, ...(detail ? { detail } : {}) });
  console.log(JSON.stringify(results.at(-1)));
}

const browser = await chromium.launch();

async function newPage() {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  const problems = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`console: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
  return { ctx, page, problems };
}

async function login(page, email, password = PW) {
  await page.goto(`${BASE}/#/dashboard`);
  await page.fill("#email", email);
  await page.fill("#password", password);
  await page.click("button[type=submit]");
}

async function go(page, hash) {
  await page.goto(`${BASE}/${hash}`);
}

const visible = async (page, selector) => (await page.locator(selector).count()) > 0 && (await page.locator(selector).first().isVisible());

// ------------------------------------------------------------------ role matrix, 6 accounts
const ACCOUNTS = [
  { email: "admin_a@ifms.local", org: "Company A", role: "ADMIN" },
  { email: "operator_a@ifms.local", org: "Company A", role: "OPERATOR" },
  { email: "viewer_a@ifms.local", org: "Company A", role: "VIEWER" },
  { email: "admin_b@ifms.local", org: "Company B", role: "ADMIN" },
  { email: "operator_b@ifms.local", org: "Company B", role: "OPERATOR" },
  { email: "viewer_b@ifms.local", org: "Company B", role: "VIEWER" },
];

for (const acc of ACCOUNTS) {
  const { ctx, page, problems } = await newPage();
  const tag = acc.email.split("@")[0];
  await login(page, acc.email);
  await page.waitForSelector("[data-testid=current-role]");
  const org = await page.textContent("[data-testid=current-org]");
  const role = await page.textContent("[data-testid=current-role]");
  check(`${tag}: header shows org/role`, org === acc.org && role === acc.role, `${org} / ${role}`);

  await page.waitForFunction(() => document.querySelector("[data-testid=stat-products]")?.textContent !== "–");
  const products = await page.textContent("[data-testid=stat-products]");
  check(`${tag}: dashboard stats loaded`, Number(products) > 0, `products=${products}`);

  const navAudit = await visible(page, "nav a[href='#/audit']");
  check(`${tag}: Audit nav ${acc.role === "ADMIN" ? "visible" : "hidden"}`, navAudit === (acc.role === "ADMIN"));

  await go(page, "#/products");
  await page.waitForSelector("table");
  const skus = await page.locator("tbody tr td:first-child").allTextContents();
  const foreign = acc.org === "Company A" ? "B-" : "A-";
  check(`${tag}: products list has no foreign SKUs`, skus.length > 0 && !skus.some((s) => s.startsWith(foreign)), `${skus.length} rows`);
  const canWrite = acc.role !== "VIEWER";
  check(`${tag}: New product button ${canWrite ? "visible" : "hidden"}`, (await visible(page, "text=New product")) === canWrite);
  check(`${tag}: Edit/Delete ${canWrite ? "visible" : "hidden"}`, (await visible(page, "button:has-text('Delete')")) === canWrite);

  await go(page, "#/warehouses");
  await page.waitForSelector("table");
  check(`${tag}: warehouse create form ${acc.role === "ADMIN" ? "visible" : "hidden"}`, (await visible(page, "text=New warehouse")) === (acc.role === "ADMIN"));

  await go(page, "#/inventory");
  await page.waitForSelector("text=Stock balances");
  check(`${tag}: stock form ${canWrite ? "visible" : "hidden"}`, (await visible(page, "text=Receive / issue stock")) === canWrite);

  await go(page, "#/orders");
  await page.waitForSelector("table");
  check(`${tag}: New order ${canWrite ? "visible" : "hidden"}`, (await visible(page, "button:has-text('New order')")) === canWrite);
  await page.locator("tbody tr", { hasText: "NEW" }).first().locator("a").click();
  await page.waitForSelector("h2:has-text('Details')");
  const statusButtons = await visible(page, "button:has-text('Cancel order')");
  check(`${tag}: order status actions ${acc.role === "ADMIN" ? "visible" : "hidden"}`, statusButtons === (acc.role === "ADMIN"));

  if (acc.role !== "ADMIN") {
    await go(page, "#/audit");
    check(`${tag}: direct #/audit blocked in UI`, await visible(page, "text=You do not have permission"));
  }
  if (tag === "viewer_b" || tag === "operator_a") {
    await go(page, "#/products");
    await page.waitForSelector("table");
    await page.screenshot({ path: path.join(SHOTS, `${tag}-products.png`), fullPage: true });
  }
  check(`${tag}: no console errors / CSP violations`, problems.length === 0, problems.join(" | "));
  await ctx.close();
}

// ------------------------------------------------------------------ ADMIN functional flow (Company A)
{
  const { ctx, page, problems } = await newPage();
  await login(page, "admin_a@ifms.local");
  await page.waitForSelector("[data-testid=current-role]");
  await page.waitForFunction(() => document.querySelector("[data-testid=stat-products]")?.textContent !== "–");
  await page.screenshot({ path: path.join(SHOTS, "admin_a-dashboard.png"), fullPage: true });

  const sku = `UI-${Date.now().toString(36).toUpperCase()}`;
  await go(page, "#/products");
  await page.click("text=New product");
  const form = page.locator("form", { hasText: "Unit price" }).first();
  await form.locator("input").nth(0).fill(sku);
  await form.locator("input").nth(1).fill("UI test product");
  await form.locator("input").nth(2).fill("abc");
  await form.locator("button[type=submit]").click();
  check("admin: client-side price validation", await page.locator("text=Price must be a number").isVisible());
  await form.locator("input").nth(2).fill("12.50");
  await form.locator("button[type=submit]").click();
  await page.waitForSelector(`text=Product ${sku} created.`);
  check("admin: product created", await visible(page, `td:has-text('${sku}')`));

  // Duplicate SKU -> backend AlreadyExists shown
  await page.click("text=New product");
  const form2 = page.locator("form", { hasText: "Unit price" }).first();
  await form2.locator("input").nth(0).fill(sku);
  await form2.locator("input").nth(1).fill("dup");
  await form2.locator("input").nth(2).fill("1");
  await form2.locator("button[type=submit]").click();
  await page.waitForSelector("text=An item with the same code already exists.");
  check("admin: duplicate SKU error displayed", true);
  await form2.locator("button:has-text('Cancel')").click();

  // Edit
  const row = page.locator("tr", { hasText: sku });
  await row.locator("button:has-text('Edit')").click();
  const editForm = page.locator("form", { hasText: "Unit price" }).first();
  await editForm.locator("input").nth(1).fill("UI test product (edited)");
  await editForm.locator("button:has-text('Save')").click();
  await page.waitForSelector("text=Product updated.");
  check("admin: product edited", await visible(page, "td:has-text('UI test product (edited)')"));
  await page.screenshot({ path: path.join(SHOTS, "admin_a-products.png"), fullPage: true });

  // Inventory: receive 10, issue 11 -> error, issue 4
  await go(page, "#/inventory");
  await page.waitForSelector("text=Receive / issue stock");
  const stock = page.locator("form", { hasText: "Quantity" }).first();
  await stock.locator("select").nth(0).selectOption({ index: 1 });
  await page.waitForFunction((s) => [...document.querySelectorAll("option")].some((o) => o.textContent?.startsWith(s)), sku);
  const optValue = await stock.locator("select").nth(1).locator("option", { hasText: sku }).getAttribute("value");
  await stock.locator("select").nth(1).selectOption(optValue);
  await stock.locator("input[type=number]").fill("10");
  await stock.locator("button:has-text('Receive')").click();
  await page.waitForSelector("text=New balance: 10.");
  check("admin: stock received", true);
  await stock.locator("input[type=number]").fill("11");
  await stock.locator("button:has-text('Issue')").click();
  await page.waitForSelector("text=insufficient stock");
  check("admin: negative stock prevented, error shown", true);
  await stock.locator("input[type=number]").fill("4");
  await stock.locator("button:has-text('Issue')").click();
  await page.waitForSelector("text=New balance: 6.");
  check("admin: stock issued", true);
  await page.screenshot({ path: path.join(SHOTS, "admin_a-inventory.png"), fullPage: true });

  // Order: create (3 units), confirm, complete -> balance 3
  await go(page, "#/orders");
  await page.click("button:has-text('New order')");
  const of = page.locator("form", { hasText: "Add line" }).first();
  await of.locator("select").nth(0).selectOption({ index: 1 });
  await page.waitForFunction((s) => [...document.querySelectorAll("option")].some((o) => o.textContent?.startsWith(s)), sku);
  const ov = await of.locator("select").nth(1).locator("option", { hasText: sku }).getAttribute("value");
  await of.locator("select").nth(1).selectOption(ov);
  await of.locator("input[type=number]").fill("3");
  await of.locator("button:has-text('Create order')").click();
  await page.waitForSelector("text=/Order ORD-.* created\\./");
  check("admin: order created", true);
  await page.locator("tbody tr a").first().click();
  await page.waitForSelector("h2:has-text('Details')");
  await page.click("button:has-text('Confirm')");
  await page.waitForSelector("text=Status changed to CONFIRMED.");
  await page.click("button:has-text('Complete (issue stock)')");
  await page.waitForSelector("text=Status changed to COMPLETED.");
  await page.waitForSelector("dd span:has-text('COMPLETED')");
  check("admin: order confirmed and completed", true);
  await page.screenshot({ path: path.join(SHOTS, "admin_a-order-detail.png"), fullPage: true });

  await go(page, "#/inventory");
  await page.waitForSelector("text=Stock balances");
  const balanceRow = page.locator("tr", { hasText: sku }).first();
  await balanceRow.waitFor();
  const qty = (await balanceRow.locator("td").last().textContent())?.trim();
  check("admin: completion issued stock (6 - 3 = 3)", qty === "3", `qty=${qty}`);

  // Delete product in use -> FailedPrecondition message
  await go(page, "#/products");
  page.once("dialog", (d) => d.accept());
  await page.locator("tr", { hasText: sku }).locator("button:has-text('Delete')").click();
  await page.waitForSelector("text=cannot be deleted");
  check("admin: delete of product in use rejected with message", true);

  // Audit log
  await go(page, "#/audit");
  await page.waitForSelector("table");
  const actions = await page.locator("tbody tr td:nth-child(3)").allTextContents();
  for (const a of ["PRODUCT_CREATED", "PRODUCT_UPDATED", "STOCK_RECEIVED", "STOCK_ISSUED", "ORDER_CREATED", "ORDER_STATUS_CHANGED", "LOGIN_SUCCEEDED"]) {
    check(`admin: audit shows ${a}`, actions.includes(a));
  }
  await page.screenshot({ path: path.join(SHOTS, "admin_a-audit.png"), fullPage: true });

  // Token only in memory
  const storage = await page.evaluate(() => ({ ls: localStorage.length, ss: sessionStorage.length, cookie: document.cookie }));
  check("token not in localStorage/sessionStorage/cookies", storage.ls === 0 && storage.ss === 0 && storage.cookie === "", JSON.stringify(storage));
  await page.reload();
  await page.waitForSelector("#email");
  check("page reload requires re-authentication", true);

  // Logout
  await login(page, "admin_a@ifms.local");
  await page.waitForSelector("[data-testid=current-role]");
  await page.click("button:has-text('Sign out')");
  await page.waitForSelector("text=You have been signed out.");
  check("logout returns to login page", true);
  check("admin flow: no console errors / CSP violations", problems.length === 0, problems.join(" | "));
  await ctx.close();
}

// ------------------------------------------------------------------ token expiry (fake clock)
{
  const { ctx, page } = await newPage();
  await page.clock.install();
  await login(page, "viewer_a@ifms.local");
  await page.waitForSelector("[data-testid=current-role]");
  await page.clock.fastForward("15:05");
  await page.waitForSelector("text=Your session has expired", { timeout: 10000 });
  check("expired token -> re-authentication required", true);
  await page.screenshot({ path: path.join(SHOTS, "session-expired.png") });
  await ctx.close();
}

// ------------------------------------------------------------------ invalid password & lockout UI (fake account)
{
  const { ctx, page } = await newPage();
  await login(page, "admin_a@ifms.local", "wrong-password");
  await page.waitForSelector("text=Invalid email or password.");
  check("invalid password message", true);
  // Reset the counter for the real account by a successful login, then test lockout on a fake e-mail.
  await login(page, "admin_a@ifms.local");
  await page.waitForSelector("[data-testid=current-role]");
  await ctx.close();

  const second = await newPage();
  for (let i = 0; i < 5; i++) {
    await login(second.page, "lockout-ui-test@ifms.local", "wrong");
    await second.page.waitForSelector("text=Invalid email or password.");
  }
  await login(second.page, "lockout-ui-test@ifms.local", "wrong");
  await second.page.waitForSelector("text=Too many failed attempts");
  check("lockout message after 5 failures", true);
  await second.page.screenshot({ path: path.join(SHOTS, "login-lockout.png") });
  await second.ctx.close();
}

// ------------------------------------------------------------------ network error
{
  const { ctx, page } = await newPage();
  await page.goto(`${BASE}/#/dashboard`);
  await page.route("**/ifms.v1.**", (r) => r.abort("connectionrefused"));
  await page.fill("#email", "admin_a@ifms.local");
  await page.fill("#password", PW);
  await page.click("button[type=submit]");
  await page.waitForSelector("text=The server is unreachable");
  check("network error message", true);
  await ctx.close();
}

await browser.close();
console.log(JSON.stringify({ summary: failures === 0 ? "PASS" : "FAIL", checks: results.length, failures }));
process.exit(failures === 0 ? 0 : 1);
