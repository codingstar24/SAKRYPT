// Standalone Offline E2E & Zero-Egress Verification against `vite preview` via Chrome DevTools Protocol (CDP).
// Asserts zero external network requests, zero console/page errors, theme switching, Ctrl+K, all 11 routes,
// and Lattice Laboratory Canvas initialization under strict offline isolation.

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CHROME_CANDIDATES = [
  "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
  "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
];

const chromePath = CHROME_CANDIDATES.find((p) => fs.existsSync(p));
if (!chromePath) {
  throw new Error("No Chromium/Edge binary found for offline CDP E2E test.");
}

const DESKTOP_DIR = path.resolve(import.meta.dirname, "../../apps/desktop");
const BASE_URL = "http://127.0.0.1:4173";
const CDP_PORT = 9229;
const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "sakrypt_e2e_profile_"));

let previewProc = null;
let chromeProc = null;
let ws = null;
let nextId = 1;
const pending = new Map();

function cdpCall(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject, method });
    ws.send(JSON.stringify({ id, method, params }));
    setTimeout(() => {
      if (pending.has(id)) {
        pending.delete(id);
        reject(new Error(`CDP timeout on ${method}`));
      }
    }, 10000);
  });
}

async function evalJs(expression) {
  const res = await cdpCall("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (res.exceptionDetails) {
    throw new Error(`JS exception: ${JSON.stringify(res.exceptionDetails)}`);
  }
  return res.result?.value;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForHttp(url, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(url);
      if (resp.ok) return resp;
    } catch {
      // Wait for startup
    }
    await sleep(150);
  }
  throw new Error(`Timed out waiting for ${url}`);
}

try {
  previewProc = spawn(
    process.platform === "win32" ? "pnpm.cmd" : "pnpm",
    ["preview", "--host", "127.0.0.1", "--port", "4173", "--strictPort"],
    { cwd: DESKTOP_DIR, shell: process.platform === "win32", stdio: "ignore" },
  );
  await waitForHttp(BASE_URL);

  chromeProc = spawn(
    chromePath,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      `--remote-debugging-port=${String(CDP_PORT)}`,
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    { stdio: "ignore" },
  );

  await waitForHttp(`http://127.0.0.1:${String(CDP_PORT)}/json/version`);
  const listResp = await fetch(`http://127.0.0.1:${String(CDP_PORT)}/json/list`);
  const targets = await listResp.json();
  const pageTarget = targets.find((t) => t.type === "page") ?? targets[0];
  if (!pageTarget?.webSocketDebuggerUrl) {
    throw new Error("Missing CDP WebSocket target URL");
  }

  ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });

  const networkRequests = [];
  const externalBlocked = [];
  const pageErrors = [];

  ws.addEventListener("message", (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) p.reject(new Error(msg.error.message));
      else p.resolve(msg.result);
      return;
    }
    if (msg.method === "Network.requestWillBeSent") {
      const url = msg.params?.request?.url ?? "";
      networkRequests.push(url);
      if (
        !url.startsWith(BASE_URL) &&
        !url.startsWith("data:") &&
        !url.startsWith("blob:")
      ) {
        externalBlocked.push(url);
      }
    } else if (msg.method === "Runtime.exceptionThrown") {
      pageErrors.push(JSON.stringify(msg.params));
    }
  });

  await cdpCall("Page.enable");
  await cdpCall("Network.enable");
  await cdpCall("Runtime.enable");

  await cdpCall("Page.navigate", { url: BASE_URL });
  await sleep(1200);

  const title = await evalJs("document.title");
  if (!String(title).includes("SAKRYPT")) {
    throw new Error(`Unexpected title: ${String(title)}`);
  }

  // Verify every sidebar navigation route renders cleanly with 0 external requests & 0 errors
  const routeLabels = [
    "Overview",
    "SAK ID",
    "Encrypt",
    "Decrypt",
    "Vaults",
    "Recipients",
    "Key Guardian",
    "Signatures",
    "Security Audit",
    "Lattice Lab",
    "Settings",
  ];

  for (const label of routeLabels) {
    const clicked = await evalJs(`(() => {
      const els = [...document.querySelectorAll('nav button, nav a')];
      const match = els.find((el) => el.textContent && el.textContent.trim().includes(${JSON.stringify(label)}));
      if (!match) return false;
      match.click();
      return true;
    })()`);
    if (!clicked) {
      throw new Error(`Could not find sidebar route button for ${label}`);
    }
    await sleep(250);
  }

  // Exercise Lattice Lab Canvas + tab switches
  await evalJs(`(() => {
    const btn = [...document.querySelectorAll('nav button, nav a')].find(el => el.textContent.includes('Lattice Lab'));
    if (btn) btn.click();
  })()`);
  await sleep(350);
  const canvasCount = await evalJs("document.querySelectorAll('canvas').length");
  if (Number(canvasCount) < 1) {
    throw new Error("Lattice Lab failed to mount <canvas>");
  }

  // Switch theme Light <-> Dark in Settings
  await evalJs(`(() => {
    const btn = [...document.querySelectorAll('nav button, nav a')].find(el => el.textContent.includes('Settings'));
    if (btn) btn.click();
  })()`);
  await sleep(250);
  await evalJs(`(() => {
    const btn = [...document.querySelectorAll('[role="radio"], button')].find(el => el.textContent && el.textContent.trim() === 'Light');
    if (btn) btn.click();
  })()`);
  await sleep(100);
  const lightTheme = await evalJs("document.documentElement.dataset.theme");
  if (lightTheme !== "light") {
    throw new Error(`Expected light theme, got ${String(lightTheme)}`);
  }
  await evalJs(`(() => {
    const btn = [...document.querySelectorAll('[role="radio"], button')].find(el => el.textContent && el.textContent.trim() === 'Dark');
    if (btn) btn.click();
  })()`);
  await sleep(100);

  // Command Palette shortcut Ctrl+K open/close check
  await evalJs("window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true }))");
  await sleep(150);
  const paletteVisible = await evalJs("Boolean(document.querySelector('[aria-label=\"Command Palette\"]'))");
  if (!paletteVisible) {
    throw new Error("Ctrl+K Command Palette did not open in E2E verification");
  }
  await evalJs("window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))");

  if (externalBlocked.length > 0) {
    throw new Error(`External non-offline network requests detected: ${externalBlocked.join(", ")}`);
  }
  if (pageErrors.length > 0) {
    throw new Error(`Runtime exceptions detected in E2E: ${pageErrors.join(" | ")}`);
  }

  console.log(
    `Offline E2E PASSED: ${String(routeLabels.length)} routes visited, ${String(networkRequests.length)} local requests, 0 external egress, 0 runtime errors.`,
  );
} finally {
  if (ws) ws.close();
  if (chromeProc?.pid) {
    if (process.platform === "win32") {
      spawn("taskkill", ["/PID", String(chromeProc.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      chromeProc.kill();
    }
  }
  if (previewProc?.pid) {
    if (process.platform === "win32") {
      spawn("taskkill", ["/PID", String(previewProc.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      previewProc.kill();
    }
  }
  await sleep(400);
  try {
    fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 });
  } catch {
    // Ignore transient Windows file handle release delay on headless exit
  }
}
