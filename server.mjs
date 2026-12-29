#!/usr/bin/env node
// auth-mcp: account-slot browser broker for MCP agents.
// Owns persistent Chromium profiles per slot, keeps credentials/cookies out
// of the model context, and exposes browser actions + login helpers over MCP.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const __filename = fileURLToPath(import.meta.url);
const BASE_DIR = process.env.AUTH_MCP_HOME || process.env.AUTH_MCP_BASE || path.dirname(__filename);

const LOCK_TTL_MS = 30 * 60 * 1000;
const slotsInUse = new Map(); // slotId -> { context, page, lockPath, idleTimer, lastUsed, cdp }
const ownLocks = new Set();

function log(...args) {
  try { process.stderr.write(`[auth-mcp] ${args.join(" ")}\n`); } catch {}
}

function readJson(file, fallback = null) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return fallback; }
}

function loadConfig() {
  const raw = readJson(path.join(BASE_DIR, "slots.json"));
  if (!raw || !Array.isArray(raw.slots)) throw new Error("auth-mcp: invalid slots.json");
  const secrets = readJson(path.join(BASE_DIR, "secrets.json"), {}) || {};
  const slots = raw.slots.map((s) => {
    const sec = secrets[s.id] || {};
    return {
      ...s,
      password: s.password || sec.password || process.env[`AUTH_${s.id.replace(/-/g, "_").toUpperCase()}_PASSWORD`] || "",
      totpSecret: s.totpSecret || sec.totpSecret || process.env[`AUTH_${s.id.replace(/-/g, "_").toUpperCase()}_TOTP`] || "",
      profileDir: path.resolve(BASE_DIR, s.profile || `profiles/${s.id}`),
    };
  });
  return {
    proxy: process.env.AUTH_MCP_PROXY !== undefined ? process.env.AUTH_MCP_PROXY : (raw.proxy ?? ""),
    headless: process.env.AUTH_MCP_HEADLESS !== undefined ? process.env.AUTH_MCP_HEADLESS !== "false" : raw.headless !== false,
    userAgent: raw.userAgent || "",
    extraHeaders: raw.extraHeaders && typeof raw.extraHeaders === "object" ? raw.extraHeaders : {},
    idleCloseSeconds: Number.isFinite(raw.idleCloseSeconds) ? raw.idleCloseSeconds : 900,
    slots,
  };
}

function slotById(config, id) {
  const slot = config.slots.find((s) => s.id === id || s.label === id);
  if (!slot) throw new Error(`unknown slot "${id}". Known: ${config.slots.map((s) => s.id).join(", ")}`);
  return slot;
}

function lockPathFor(slotId) {
  return path.join(BASE_DIR, "locks", `${slotId}.lock`);
}

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; }
}

function acquireLock(slotId, purpose) {
  fs.mkdirSync(path.join(BASE_DIR, "locks"), { recursive: true });
  const lockFile = lockPathFor(slotId);
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const fd = fs.openSync(lockFile, "wx", 0o600);
      fs.writeSync(fd, JSON.stringify({ pid: process.pid, slotId, purpose, startedAt: new Date().toISOString() }));
      fs.closeSync(fd);
      ownLocks.add(lockFile);
      return lockFile;
    } catch (e) {
      if (e.code !== "EEXIST") throw e;
      let info = null;
      try { info = JSON.parse(fs.readFileSync(lockFile, "utf8")); } catch {}
      const age = Date.now() - (fs.existsSync(lockFile) ? fs.statSync(lockFile).mtimeMs : 0);
      const stale = !info || age > LOCK_TTL_MS || !pidAlive(info.pid);
      if (stale) {
        try { fs.unlinkSync(lockFile); } catch {}
        continue;
      }
      throw new Error(`slot ${slotId} is busy (used by pid ${info.pid}, purpose "${info.purpose || "?"}", locked ${Math.round(age / 1000)}s ago)`);
    }
  }
  throw new Error(`could not lock slot ${slotId}`);
}

function touchLock(slotId) {
  const p = lockPathFor(slotId);
  try { const now = new Date(); fs.utimesSync(p, now, now); } catch {}
}

function releaseLock(slotId) {
  const p = lockPathFor(slotId);
  try {
    const info = JSON.parse(fs.readFileSync(p, "utf8"));
    if (info.pid === process.pid) fs.unlinkSync(p);
  } catch {}
  ownLocks.delete(p);
}

function base32Decode(input) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = String(input).toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error("invalid base32 TOTP secret");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function totpCode(secret) {
  const key = base32Decode(secret);
  const counter = Math.floor(Date.now() / 30000);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 0x100000000), 0);
  buf.writeUInt32BE(counter >>> 0, 4);
  const hmac = crypto.createHmac("sha1", key).update(buf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code = (((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3]) % 1000000;
  return String(code).padStart(6, "0");
}

function resetIdleTimer(slot, state) {
  clearTimeout(state.idleTimer);
  const config = loadConfig();
  const ms = Math.max(30, config.idleCloseSeconds) * 1000;
  state.idleTimer = setTimeout(async () => {
    log(`idle timeout for ${slot.id}; closing context`);
    try { await closeSlot(slot.id, "idle timeout"); } catch {}
  }, ms);
  if (state.idleTimer.unref) state.idleTimer.unref();
}

async function openSlot(slot, purpose) {
  const config = loadConfig();
  if (slotsInUse.has(slot.id)) {
    const st = slotsInUse.get(slot.id);
    touchLock(slot.id);
    resetIdleTimer(slot, st);
    return st;
  }
  const lockPath = acquireLock(slot.id, purpose);
  try {
    fs.mkdirSync(slot.profileDir, { recursive: true });
    const launchOptions = {
      headless: config.headless,
      viewport: { width: 1366, height: 900 },
      ignoreHTTPSErrors: true,
      locale: "en-US",
      args: ["--no-sandbox", "--disable-dev-shm-usage", "--ignore-certificate-errors"],
    };
    if (config.userAgent) launchOptions.userAgent = config.userAgent;
    if (config.proxy) launchOptions.proxy = { server: config.proxy };
    const applyHeaders = async (ctx) => {
      if (config.extraHeaders && Object.keys(config.extraHeaders).length) {
        await ctx.setExtraHTTPHeaders(config.extraHeaders).catch(() => {});
      }
    };
    if (slot.cdpUrl) {
      const browser = await chromium.connectOverCDP(slot.cdpUrl);
      const context = browser.contexts()[0] || (await browser.newContext({ userAgent: config.userAgent || undefined }));
      await applyHeaders(context);
      const page = context.pages()[0] || (await context.newPage());
      const st = { context, page, lockPath, idleTimer: null, lastUsed: Date.now(), cdpBrowser: browser, cdp: true };
      slotsInUse.set(slot.id, st);
      resetIdleTimer(slot, st);
      return st;
    }
    const context = await chromium.launchPersistentContext(slot.profileDir, launchOptions);
    await applyHeaders(context);
    const page = context.pages()[0] || (await context.newPage());
    const st = { context, page, lockPath, idleTimer: null, lastUsed: Date.now(), cdp: false };
    slotsInUse.set(slot.id, st);
    resetIdleTimer(slot, st);
    return st;
  } catch (e) {
    releaseLock(slot.id);
    throw e;
  }
}

async function closeSlot(slotId, reason = "close") {
  const st = slotsInUse.get(slotId);
  if (!st) { releaseLock(slotId); return false; }
  clearTimeout(st.idleTimer);
  slotsInUse.delete(slotId);
  try {
    if (st.cdp) { try { await st.cdpBrowser.close(); } catch {} }
    else { await st.context.close(); }
  } catch (e) { log(`close error ${slotId}: ${String(e)}`); }
  releaseLock(slotId);
  log(`closed ${slotId} (${reason})`);
  return true;
}

async function closeAll() {
  for (const id of [...slotsInUse.keys()]) {
    try { await closeSlot(id, "process exit"); } catch {}
  }
}

function activePage(st) {
  const pages = st.context.pages().filter((p) => !p.isClosed());
  if (pages.length) {
    st.page = pages[pages.length - 1];
  }
  return st.page;
}

async function settle(page, ms = 1200) {
  try { await page.waitForLoadState("domcontentloaded", { timeout: 15000 }); } catch {}
  const timeout = new Promise((r) => setTimeout(r, ms));
  await Promise.race([page.waitForLoadState("networkidle", { timeout: ms + 2500 }).catch(() => {}), timeout]);
  await page.waitForTimeout(300).catch(() => {});
}

async function waitForContent(page, timeout = 8000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    try {
      const hasText = await page.evaluate(() => {
        const t = document.body && document.body.innerText ? document.body.innerText.trim() : "";
        return t.length > 0;
      });
      if (hasText) return true;
    } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  return false;
}

async function waitForPageChange(st, prevUrl, prevTitle, timeout = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const p = activePage(st);
    const url = p.url();
    const title = await p.title().catch(() => "");
    const changed = url !== prevUrl || title !== prevTitle;
    // Skip transient same-host OAuth entry URLs while the redirect chain settles.
    const transient = /\/oauth\/login\/|\/oauth\/callback\//.test(url) && !/(^|\.)google\.com$/.test((() => { try { return new URL(url).hostname; } catch { return ""; } })());
    if (changed && !transient) return p;
    await new Promise((r) => setTimeout(r, 500));
  }
  return activePage(st);
}

async function snapshot(page, maxText = 7000) {
  let data;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      data = await snapshotOnce(page, maxText);
      break;
    } catch (e) {
      if (attempt === 2) {
        data = { title: "", url: page.url(), text: `[snapshot failed: ${String(e).slice(0, 200)}]`, interactive: [] };
      } else {
        await new Promise((r) => setTimeout(r, 700));
        await page.waitForLoadState("domcontentloaded", { timeout: 5000 }).catch(() => {});
      }
    }
  }
  return data;
}

async function snapshotOnce(page, maxText = 7000) {
  return page.evaluate((limit) => {
    const visible = (el) => {
      const r = el.getBoundingClientRect();
      const s = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none";
    };
    document.querySelectorAll("[data-auth-ref]").forEach((el) => el.removeAttribute("data-auth-ref"));
    const selector = 'a[href],button,input,select,textarea,[role="button"],[role="link"],[role="menuitem"],[role="tab"],[contenteditable="true"]';
    const nodes = [...document.querySelectorAll(selector)].filter(visible).slice(0, 140);
    let n = 0;
    const interactive = nodes.map((el) => {
      const ref = "e" + ++n;
      el.setAttribute("data-auth-ref", ref);
      const tag = el.tagName.toLowerCase();
      const type = el.getAttribute("type") || "";
      const rawValue = tag === "input" || tag === "textarea" || tag === "select" ? (el.value || "") : "";
      return {
        ref,
        tag,
        type,
        text: (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 140),
        name: el.getAttribute("name") || "",
        id: el.id || "",
        placeholder: el.getAttribute("placeholder") || "",
        ariaLabel: el.getAttribute("aria-label") || "",
        href: (el.getAttribute("href") || "").slice(0, 300),
        value: type === "password" ? "" : rawValue.slice(0, 100),
        disabled: !!el.disabled,
        checked: tag === "input" && (type === "checkbox" || type === "radio") ? !!el.checked : undefined,
      };
    });
    const text = (document.body && document.body.innerText ? document.body.innerText : "")
      .replace(/\n{3,}/g, "\n\n")
      .slice(0, limit);
    return { title: document.title, url: location.href, text, interactive };
  }, maxText);
}

function looksLikeSelector(s) {
  return /^[#.\[]|^[a-zA-Z]+\[[^\]]+\]/.test(s) || / > |::|:has\(/.test(s);
}

async function resolveLocator(page, target, kind = "click") {
  const t = String(target || "").trim();
  if (!t) throw new Error("target is required");
  if (/^e\d+$/.test(t)) {
    const loc = page.locator(`[data-auth-ref="${t}"]`).first();
    if ((await loc.count()) > 0) return loc;
  }
  if (looksLikeSelector(t)) {
    try {
      const loc = page.locator(t).first();
      if ((await loc.count()) > 0) return loc;
    } catch {}
  }
  const escaped = t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const rx = new RegExp(escaped, "i");
  for (const role of kind === "click" ? ["button", "link", "menuitem", "tab"] : ["textbox", "searchbox", "combobox"]) {
    try {
      const loc = page.getByRole(role, { name: rx }).first();
      if ((await loc.count()) > 0) return loc;
    } catch {}
  }
  if (kind === "fill") {
    for (const how of ["getByLabel", "getByPlaceholder"]) {
      try {
        const loc = page[how](rx).first();
        if ((await loc.count()) > 0) return loc;
      } catch {}
    }
  }
  const textLoc = page.getByText(rx).first();
  if ((await textLoc.count()) > 0) return textLoc;
  throw new Error(`no ${kind} target matched "${t}"`);
}

async function fillTarget(page, target, value) {
  const loc = await resolveLocator(page, target, "fill");
  await loc.scrollIntoViewIfNeeded().catch(() => {});
  await loc.click({ timeout: 8000 }).catch(() => {});
  await loc.fill(String(value), { timeout: 10000 });
  return loc;
}

async function maybeAcceptCookies(page) {
  const names = [/^(accept all|accept cookies|accept|allow all|allow|agree|akkoord|alles accepteren|accepteren|toestaan)$/i];
  for (const name of names) {
    try {
      const buttons = page.getByRole("button", { name });
      const count = Math.min(await buttons.count(), 4);
      for (let i = 0; i < count; i++) {
        const b = buttons.nth(i);
        if (await b.isVisible().catch(() => false)) {
          await b.click({ timeout: 3000 }).catch(() => {});
          await page.waitForTimeout(500).catch(() => {});
          return true;
        }
      }
    } catch {}
  }
  return false;
}

async function findAndClickGoogleButton(page) {
  const deadline = Date.now() + 25000;
  while (Date.now() < deadline) {
    const candidates = [
      page.locator('[aria-label*="continue with google" i], [aria-label*="sign in with google" i], [aria-label*="log in with google" i], [class*="LoginButton"][aria-label*="Google" i]'),
      page.getByRole("button", { name: /sign in with google|continue with google|log in with google/i }),
      page.getByRole("link", { name: /sign in with google|continue with google|log in with google/i }),
      page.locator('a[href*="accounts.google.com"], button[data-provider="google"], [data-auth-provider="google"]'),
      page.locator('button:has-text("Continue with Google"), div[role="button"]:has-text("Continue with Google"), a:has-text("Continue with Google")'),
      page.getByText(/sign in with google|continue with google|log in with google|inloggen met google/i),
    ];
    for (const loc of candidates) {
      try {
        const count = Math.min(await loc.count(), 8);
        for (let i = 0; i < count; i++) {
          const el = loc.nth(i);
          if (!(await el.isVisible().catch(() => false))) continue;
          const text = ((await el.innerText().catch(() => "")) || "").trim();
          const aria = (await el.getAttribute("aria-label").catch(() => "")) || "";
          if (text.length > 140) continue;
          await el.click({ timeout: 8000, noWaitAfter: true });
          return text || aria || "google button";
        }
      } catch {}
    }
    await page.waitForTimeout(400).catch(() => {});
  }
  return null;
}

async function clickLoginEntry(page) {
  for (const rx of [/^(log ?in|sign ?in|inloggen)$/i, /(log ?in|sign ?in)/i]) {
    try {
      const loc = page.getByRole("link", { name: rx }).first();
      if ((await loc.count()) > 0 && (await loc.isVisible().catch(() => false))) {
        await loc.click({ timeout: 6000, noWaitAfter: true });
        return true;
      }
      const btn = page.getByRole("button", { name: rx }).first();
      if ((await btn.count()) > 0 && (await btn.isVisible().catch(() => false))) {
        await btn.click({ timeout: 6000, noWaitAfter: true });
        return true;
      }
    } catch {}
  }
  return false;
}

async function selectGoogleAccount(page, slot) {
  const email = slot.email;
  // Account chooser: click the entry containing this slot's email.
  try {
    const byEmail = page.getByText(email, { exact: false }).first();
    if ((await byEmail.count()) > 0 && (await byEmail.isVisible().catch(() => false))) {
      await byEmail.click({ timeout: 5000 });
      return `account:${email}`;
    }
  } catch {}
  // Sometimes the chooser only exposes an avatar/display name; try data attributes.
  try {
    const loc = page.locator(`[data-email="${email}"], [data-identifier="${email}"]`).first();
    if ((await loc.count()) > 0 && (await loc.isVisible().catch(() => false))) {
      await loc.click({ timeout: 5000 });
      return `account:${email}`;
    }
  } catch {}
  // If there is an email input, type the address.
  const inputs = [
    page.locator('input[type="email"]:visible').first(),
    page.locator("#identifierId").first(),
    page.getByLabel(/email or phone|email|e-mail/i).first(),
  ];
  for (const input of inputs) {
    try {
      if ((await input.count()) > 0 && (await input.isVisible().catch(() => false))) {
        await input.fill(email);
        const next = page.locator("#identifierNext, button:has-text('Next'), button:has-text('Volgende')").first();
        if ((await next.count()) > 0) await next.click(); else await input.press("Enter");
        return `email-input:${email}`;
      }
    } catch {}
  }
  return null;
}

async function findLoginButton(page) {
  for (const rx of [/use another account|ander account|other account/i]) {
    try {
      const loc = page.getByText(rx).first();
      if ((await loc.count()) > 0 && (await loc.isVisible().catch(() => false))) {
        await loc.click({ timeout: 4000 });
        return true;
      }
    } catch {}
  }
  return false;
}

async function handleGoogleStep(page, slot, secretsKnown) {
  const url = page.url();
  const text = ((await page.locator("body").innerText({ timeout: 3000 }).catch(() => "")) || "").slice(0, 4000);
  const lower = text.toLowerCase();
  const host = (() => { try { return new URL(url).hostname; } catch { return ""; } })();

  const title = await page.title().catch(() => "");
  const isGoogle = /(^|\.)google\.com$/.test(host) && (host.includes("accounts") || host.includes("signin") || host === "accounts.google.com")
    || /sign in\s*-\s*google accounts/i.test(title)
    || (await page.locator('[data-auth-provider="google"]').count()) > 0;
  if (!isGoogle) return { done: false, google: false };

  // Blocked / human verification paths: report instead of trying to defeat them.
  if (/this browser or app may not be secure|couldn't sign you in|could not sign you in|couldn't find your google account|enter a valid email|reCAPTCHA|verify it.?s you|confirm you.?re not a robot|unusual activity|browser is not secure/i.test(text)) {
    return { done: true, needsManual: true, reason: "Google requested human verification, rejected the browser, or did not recognize the account", url, text };
  }

  // Account chooser or email step.
  let action = await selectGoogleAccount(page, slot);
  if (action) return { done: false, google: true, action };

  // Password step.
  const pwInput = page.locator('input[type="password"]:visible').first();
  if ((await pwInput.count()) > 0) {
    if (!slot.password) return { done: true, needsManual: true, reason: "Google password required (add password to secrets.json)", url, text };
    await pwInput.fill(slot.password);
    const next = page.locator("#passwordNext, button:has-text('Next'), button:has-text('Volgende')").first();
    if ((await next.count()) > 0) await next.click(); else await pwInput.press("Enter");
    return { done: false, google: true, action: "password" };
  }

  // 2FA / TOTP code input.
  const codeInput = page.locator('input[name="totpPin"], input[type="tel"]:visible, input[autocomplete="one-time-code"]').first();
  if ((await codeInput.count()) > 0 && /(verify|verification|2-step|two-step|authenticator|totp|code|bevestig)/i.test(lower)) {
    if (!slot.totpSecret) return { done: true, needsManual: true, reason: "Google 2FA/TOTP required (add totpSecret to secrets.json)", url, text };
    await codeInput.fill(totpCode(slot.totpSecret));
    const next = page.locator("#totpNext, button:has-text('Next'), button:has-text('Verify'), button:has-text('Volgende')").first();
    if ((await next.count()) > 0) await next.click(); else await codeInput.press("Enter");
    return { done: false, google: true, action: "totp" };
  }

  // Consent / "Continue as ..." / app authorization.
  for (const rx of [/^(continue|allow|accept|confirm|yes|toestaan|doorgaan|akkoord|agree)$/i, /continue as/i, /allow access/i]) {
    try {
      const btn = page.getByRole("button", { name: rx }).first();
      if ((await btn.count()) > 0 && (await btn.isVisible().catch(() => false))) {
        await btn.click({ timeout: 5000 });
        return { done: false, google: true, action: "consent" };
      }
      const link = page.getByRole("link", { name: rx }).first();
      if ((await link.count()) > 0 && (await link.isVisible().catch(() => false))) {
        await link.click({ timeout: 5000 });
        return { done: false, google: true, action: "consent" };
      }
    } catch {}
  }

  if (await findLoginButton(page)) return { done: false, google: true, action: "use-another-account" };

  return { done: true, needsManual: true, reason: "unrecognised Google login step", url, text };
}

async function performLogin(slot, url, opts = {}) {
  const config = loadConfig();
  const st = await openSlot(slot, "auth_login");
  const page = activePage(st);
  const steps = [];
  await page.goto(url, { waitUntil: "domcontentloaded", timeout: 45000 }).catch((e) => { steps.push(`goto-error:${String(e).slice(0, 120)}`); });
  await settle(page);
  await waitForContent(page, 8000);
  await maybeAcceptCookies(page);
  let clickedGoogle = null;
  if (opts.provider !== "none") {
    const prevUrl = page.url();
    const prevTitle = await page.title().catch(() => "");
    clickedGoogle = await findAndClickGoogleButton(page);
    if (!clickedGoogle && await clickLoginEntry(page)) {
      steps.push("clicked-login-entry");
      await waitForPageChange(st, prevUrl, prevTitle, 10000);
      await settle(activePage(st));
      await waitForContent(activePage(st), 8000);
      clickedGoogle = await findAndClickGoogleButton(activePage(st));
    }
    steps.push(clickedGoogle ? `clicked-google:${clickedGoogle}` : "google-button-not-found");
    if (clickedGoogle) {
      await waitForPageChange(st, prevUrl, prevTitle, 20000);
      await settle(activePage(st));
      await waitForContent(activePage(st), 12000);
    }
  }
  let needsManual = false;
  let reason = "";
  let lastStepSignature = "";
  for (let i = 0; i < 10; i++) {
    const p = activePage(st);
    const step = await handleGoogleStep(p, slot, true);
    if (step.needsManual) { needsManual = true; reason = step.reason; break; }
    if (step.google) {
      if (step.action) {
        const sig = `${p.url()}|${await p.title().catch(() => "")}|${step.action}`;
        if (sig === lastStepSignature) {
          steps.push(`stuck:${step.action}`);
          needsManual = true;
          reason = `Google login step repeated without progress (${step.action})`;
          break;
        }
        lastStepSignature = sig;
        steps.push(step.action);
        const u = p.url();
        const t = await p.title().catch(() => "");
        await waitForPageChange(st, u, t, 8000);
        await settle(activePage(st), 700);
        await waitForContent(activePage(st), 6000);
      }
      continue;
    }
    // Not a Google page anymore. Accept target-side consent buttons once.
    const accepted = await maybeAcceptCookies(p);
    if (accepted) { steps.push("target-consent"); await settle(p, 700); continue; }
    // If target still shows a Google button, click it once.
    if (!clickedGoogle) {
      const u = p.url();
      const t = await p.title().catch(() => "");
      const g = await findAndClickGoogleButton(p);
      if (g) {
        steps.push(`clicked-google-late:${g}`);
        clickedGoogle = g;
        await waitForPageChange(st, u, t, 10000);
        await settle(activePage(st), 700);
        await waitForContent(activePage(st), 6000);
        continue;
      }
    }
    break;
  }
  const p = activePage(st);
  const snap = await snapshot(p, 5000);
  const result = {
    slot: slot.id,
    email: slot.email,
    url: p.url(),
    title: snap.title,
    steps,
    needsManual,
    reason: needsManual ? reason : undefined,
    snapshot: snap,
    credentialsConfigured: { password: !!slot.password, totp: !!slot.totpSecret },
  };
  const stateDir = path.join(BASE_DIR, "state");
  fs.mkdirSync(stateDir, { recursive: true });
  fs.writeFileSync(path.join(stateDir, `${slot.id}.json`), JSON.stringify({
    slot: slot.id, email: slot.email, lastLogin: new Date().toISOString(), url: p.url(), title: snap.title, steps, needsManual,
  }, null, 2));
  return result;
}

async function toolStatus() {
  const config = loadConfig();
  const locksDir = path.join(BASE_DIR, "locks");
  const stateDir = path.join(BASE_DIR, "state");
  const slots = config.slots.map((s) => {
    let lock = null;
    const lp = lockPathFor(s.id);
    if (fs.existsSync(lp)) {
      try {
        const info = JSON.parse(fs.readFileSync(lp, "utf8"));
        lock = { pid: info.pid, purpose: info.purpose, startedAt: info.startedAt, alive: pidAlive(info.pid), ageSeconds: Math.round((Date.now() - fs.statSync(lp).mtimeMs) / 1000) };
      } catch { lock = { unreadable: true }; }
    }
    const last = readJson(path.join(stateDir, `${s.id}.json`), null);
    return {
      id: s.id,
      label: s.label || s.id,
      email: s.email,
      profileDir: s.profileDir,
      profileExists: fs.existsSync(s.profileDir),
      credentialsConfigured: { password: !!s.password, totp: !!s.totpSecret },
      lock,
      openInThisProcess: slotsInUse.has(s.id),
      lastLogin: last || null,
    };
  });
  return {
    baseDir: BASE_DIR,
    proxy: config.proxy,
    headless: config.headless,
    idleCloseSeconds: config.idleCloseSeconds,
    slots,
  };
}

const TOOLS = [
  {
    name: "auth_status",
    description: "List configured account slots, lock/busy state, whether credentials/TOTP are configured, and last login summary. Never returns passwords or cookies.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "auth_open",
    description: "Open a URL in a slot's authenticated browser profile and return page snapshot (title, URL, text, interactive elements with refs). Use slot-1/slot-2/slot-3 to choose the account.",
    inputSchema: {
      type: "object",
      properties: {
        slot: { type: "string", description: "Slot id, e.g. slot-1" },
        url: { type: "string", description: "URL to open" },
        screenshot: { type: "boolean", description: "Also save a screenshot PNG (path returned)" },
      },
      required: ["slot", "url"],
    },
  },
  {
    name: "auth_snapshot",
    description: "Get current page snapshot (title, URL, visible text, interactive elements with e1/e2 refs) for a slot.",
    inputSchema: {
      type: "object",
      properties: {
        slot: { type: "string" },
        maxText: { type: "number", description: "Max text characters (default 7000)" },
      },
      required: ["slot"],
    },
  },
  {
    name: "auth_click",
    description: "Click an element in a slot's page by ref (e1), CSS selector, visible text, or accessible name. Returns the resulting snapshot.",
    inputSchema: {
      type: "object",
      properties: {
        slot: { type: "string" },
        target: { type: "string", description: "ref like e3, CSS selector, text, or accessible name" },
      },
      required: ["slot", "target"],
    },
  },
  {
    name: "auth_fill",
    description: "Fill an input in a slot's page by ref (e1), CSS selector, label, or placeholder. Optionally click a submit target afterwards.",
    inputSchema: {
      type: "object",
      properties: {
        slot: { type: "string" },
        target: { type: "string" },
        value: { type: "string" },
        submit: { type: "string", description: "Optional ref/text/selector to click after filling" },
      },
      required: ["slot", "target", "value"],
    },
  },
  {
    name: "auth_press",
    description: "Press a key (e.g. Enter, Tab, Escape) on a slot's active page, optionally after focusing a target.",
    inputSchema: {
      type: "object",
      properties: {
        slot: { type: "string" },
        key: { type: "string" },
        target: { type: "string" },
      },
      required: ["slot", "key"],
    },
  },
  {
    name: "auth_wait",
    description: "Wait for a number of milliseconds, or for text to appear on the page.",
    inputSchema: {
      type: "object",
      properties: {
        slot: { type: "string" },
        ms: { type: "number" },
        text: { type: "string" },
      },
      required: ["slot"],
    },
  },
  {
    name: "auth_login",
    description: "Start login at url in a slot's profile: click the 'Sign in with Google' button if present, select the slot's Google account, fill stored password/TOTP if configured, and handle consent screens. Returns snapshot; if human verification is needed it returns needsManual=true without trying to bypass it.",
    inputSchema: {
      type: "object",
      properties: {
        slot: { type: "string" },
        url: { type: "string", description: "Target login page URL" },
        provider: { type: "string", description: "google (default) or none to skip clicking a Google button" },
      },
      required: ["slot", "url"],
    },
  },
  {
    name: "auth_http",
    description: "Send an HTTP request using the slot's browser context cookies (authenticated session) without exposing cookies. Returns status, headers, and body.",
    inputSchema: {
      type: "object",
      properties: {
        slot: { type: "string" },
        method: { type: "string", description: "GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE" },
        url: { type: "string" },
        headers: { type: "object", additionalProperties: { type: "string" } },
        body: { type: "string" },
        maxBody: { type: "number", description: "Max body characters (default 60000)" },
      },
      required: ["slot", "method", "url"],
    },
  },
  {
    name: "auth_evaluate",
    description: "Evaluate a JavaScript expression in a slot's current page and return the JSON-serializable result. Do not use to read cookies/passwords.",
    inputSchema: {
      type: "object",
      properties: {
        slot: { type: "string" },
        expression: { type: "string" },
      },
      required: ["slot", "expression"],
    },
  },
  {
    name: "auth_close",
    description: "Close a slot's browser context, persist its profile, and release its slot lock.",
    inputSchema: {
      type: "object",
      properties: { slot: { type: "string" } },
      required: ["slot"],
    },
  },
];

async function saveScreenshot(slot, page) {
  const dir = path.join(BASE_DIR, "shots");
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${slot.id}-${Date.now()}.png`);
  await page.screenshot({ path: file, fullPage: false }).catch(() => {});
  return file;
}

async function callTool(name, args = {}) {
  const config = loadConfig();
  switch (name) {
    case "auth_status":
      return await toolStatus();

    case "auth_open": {
      const slot = slotById(config, args.slot);
      const st = await openSlot(slot, "auth_open");
      const page = activePage(st);
      await page.goto(String(args.url), { waitUntil: "domcontentloaded", timeout: 45000 });
      await settle(page);
      await waitForContent(page, 8000);
      const snap = await snapshot(page, 7000);
      if (args.screenshot) snap.screenshot = await saveScreenshot(slot, page);
      return { slot: slot.id, email: slot.email, ...snap };
    }

    case "auth_snapshot": {
      const slot = slotById(config, args.slot);
      const st = await openSlot(slot, "auth_snapshot");
      const page = activePage(st);
      const snap = await snapshot(page, Number(args.maxText) > 0 ? Number(args.maxText) : 7000);
      return { slot: slot.id, email: slot.email, ...snap };
    }

    case "auth_click": {
      const slot = slotById(config, args.slot);
      const st = await openSlot(slot, "auth_click");
      const page = activePage(st);
      const loc = await resolveLocator(page, args.target, "click");
      await loc.scrollIntoViewIfNeeded().catch(() => {});
      const prevUrl = page.url();
      const prevTitle = await page.title().catch(() => "");
      await loc.click({ timeout: 15000, noWaitAfter: true });
      await waitForPageChange(st, prevUrl, prevTitle, 10000);
      await settle(activePage(st), 900);
      await waitForContent(activePage(st), 6000);
      const snap = await snapshot(activePage(st), 7000);
      return { slot: slot.id, clicked: args.target, ...snap };
    }

    case "auth_fill": {
      const slot = slotById(config, args.slot);
      const st = await openSlot(slot, "auth_fill");
      const page = activePage(st);
      await fillTarget(page, args.target, args.value);
      if (args.submit) {
        const loc = await resolveLocator(page, args.submit, "click");
        await loc.click({ timeout: 10000 });
        await settle(page, 800);
      }
      const snap = await snapshot(page, 7000);
      return { slot: slot.id, filled: args.target, ...snap };
    }

    case "auth_press": {
      const slot = slotById(config, args.slot);
      const st = await openSlot(slot, "auth_press");
      const page = activePage(st);
      if (args.target) {
        const loc = await resolveLocator(page, args.target, "click");
        await loc.focus().catch(() => {});
      }
      await page.keyboard.press(String(args.key));
      await settle(page, 600);
      const snap = await snapshot(page, 7000);
      return { slot: slot.id, pressed: args.key, ...snap };
    }

    case "auth_wait": {
      const slot = slotById(config, args.slot);
      const st = await openSlot(slot, "auth_wait");
      const page = activePage(st);
      if (args.text) await page.getByText(String(args.text), { exact: false }).first().waitFor({ timeout: 30000 }).catch(() => {});
      else await page.waitForTimeout(Math.min(Math.max(Number(args.ms) || 1000, 50), 60000));
      await settle(page, 500);
      const snap = await snapshot(page, 7000);
      return { slot: slot.id, ...snap };
    }

    case "auth_login": {
      const slot = slotById(config, args.slot);
      return await performLogin(slot, args.url, { provider: args.provider || "google" });
    }

    case "auth_http": {
      const slot = slotById(config, args.slot);
      const st = await openSlot(slot, "auth_http");
      const method = String(args.method || "GET").toUpperCase();
      const reqOptions = { method, failOnStatusCode: false, timeout: 45000, maxRedirects: 10 };
      if (args.headers) reqOptions.headers = args.headers;
      if (args.body !== undefined && method !== "GET" && method !== "HEAD") reqOptions.data = args.body;
      const resp = await st.context.request.fetch(String(args.url), reqOptions);
      const headers = resp.headers();
      const safeHeaders = {};
      for (const [k, v] of Object.entries(headers)) {
        if (k.toLowerCase() === "set-cookie") safeHeaders[k] = "[redacted]";
        else safeHeaders[k] = v;
      }
      const bodyText = await resp.text().catch(() => "");
      const limit = Number(args.maxBody) > 0 ? Math.min(Number(args.maxBody), 200000) : 60000;
      return {
        slot: slot.id,
        email: slot.email,
        status: resp.status(),
        url: resp.url(),
        headers: safeHeaders,
        body: bodyText.slice(0, limit),
        truncated: bodyText.length > limit,
        bodyLength: bodyText.length,
      };
    }

    case "auth_evaluate": {
      const slot = slotById(config, args.slot);
      const st = await openSlot(slot, "auth_evaluate");
      const page = activePage(st);
      const result = await page.evaluate(String(args.expression));
      return { slot: slot.id, result };
    }

    case "auth_close": {
      const slot = slotById(config, args.slot);
      const wasOpen = await closeSlot(slot.id, "auth_close");
      return { slot: slot.id, closed: wasOpen };
    }

    default:
      throw new Error(`unknown tool ${name}`);
  }
}

const server = new Server(
  { name: "auth-mcp", version: "0.1.0" },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  try {
    const result = await callTool(name, args || {});
    return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
  } catch (e) {
    log(`tool ${name} error: ${e && e.stack ? e.stack : String(e)}`);
    return {
      isError: true,
      content: [{ type: "text", text: JSON.stringify({ error: String(e && e.message ? e.message : e) }, null, 2) }],
    };
  }
});

process.on("exit", () => {
  for (const p of ownLocks) { try { fs.unlinkSync(p); } catch {} }
});
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, async () => { try { await closeAll(); } catch {} process.exit(0); });
}
process.stdin.on("end", async () => { try { await closeAll(); } catch {} process.exit(0); });

const transport = new StdioServerTransport();
await server.connect(transport);
log("started");
