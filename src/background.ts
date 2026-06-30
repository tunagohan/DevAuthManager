// Service worker: supplies Basic-auth credentials on demand and fills login
// forms. The derived master key lives only in memory here and is cleared when
// the worker suspends or on explicit lock. Decryption happens here, never in a
// page or in storage.
//
// ponytail: login form filling uses scripting.executeScript with an inline
// function instead of a separate content-script file — fewer moving parts.

import { decrypt, verifyPassword } from "./crypto.js";
import { chromeBackend, loadState } from "./storage.js";
import { originOf } from "./url.js";

let sessionKey: CryptoKey | null = null;

type Msg =
  | { type: "lockState" }
  | { type: "unlock"; password: string }
  | { type: "lock" }
  | { type: "fillLogin"; envId: string; accountId: string };

chrome.runtime.onMessage.addListener((msg: Msg, _sender, sendResponse) => {
  handle(msg).then(sendResponse, () => sendResponse({ ok: false }));
  return true; // async response
});

async function handle(msg: Msg): Promise<unknown> {
  switch (msg?.type) {
    case "lockState": {
      const s = await loadState(chromeBackend);
      return { unlocked: !!sessionKey, hasMaster: !!s.encryption };
    }
    case "unlock": {
      const s = await loadState(chromeBackend);
      if (!s.encryption) return { ok: false };
      sessionKey = await verifyPassword(msg.password, s.encryption);
      return { ok: !!sessionKey };
    }
    case "lock":
      sessionKey = null;
      return { ok: true };
    case "fillLogin":
      return fillLogin(msg.envId, msg.accountId);
    default:
      return { ok: false };
  }
}

// --- Basic auth ------------------------------------------------------------

// webRequest needs host permission for the URLs it observes. We only hold
// optional (runtime-granted) host permissions, so registering with
// {urls: ["<all_urls>"]} while none are granted triggers Chrome's
// "request host permissions in the manifest" warning. Instead we scope the
// listener to the origins we currently hold, and re-register whenever
// permissions change.
//
// ponytail: known MV3 edge — a listener (re)registered inside an async callback
// can miss waking a suspended worker for the very next auth challenge. Re-running
// on startup/install/permission-change covers the practical cases for this
// dev-tool; a persistent declarativeNetRequest path is the upgrade if needed.

const authListener = (
  details: chrome.webRequest.WebAuthenticationChallengeDetails,
  callback?: (response: chrome.webRequest.BlockingResponse) => void,
): void => {
  provideAuth(details).then((result) => callback?.(result));
};

async function registerAuthListener(): Promise<void> {
  if (chrome.webRequest.onAuthRequired.hasListener(authListener)) {
    chrome.webRequest.onAuthRequired.removeListener(authListener);
  }
  const { origins } = await chrome.permissions.getAll();
  if (!origins || origins.length === 0) return; // nothing granted yet
  chrome.webRequest.onAuthRequired.addListener(authListener, { urls: origins }, ["asyncBlocking"]);
}

// Top-level synchronous registrations so the worker is woken on these events.
chrome.permissions.onAdded.addListener(() => void registerAuthListener());
chrome.permissions.onRemoved.addListener(() => void registerAuthListener());
chrome.runtime.onStartup.addListener(() => void registerAuthListener());
chrome.runtime.onInstalled.addListener(() => void registerAuthListener());
void registerAuthListener();

async function provideAuth(
  details: chrome.webRequest.WebAuthenticationChallengeDetails,
): Promise<chrome.webRequest.BlockingResponse> {
  if (!sessionKey || details.isProxy) return {};
  const origin = originOf(details.url);
  const state = await loadState(chromeBackend);
  const env = state.environments.find(
    (e) =>
      e.enabled &&
      e.basicAuth.enabled &&
      e.permissionGranted &&
      originOf(e.url) === origin &&
      e.basicAuth.username &&
      e.basicAuth.password,
  );
  if (!env) return {};
  try {
    const username = await decrypt(sessionKey, env.basicAuth.username!);
    const password = await decrypt(sessionKey, env.basicAuth.password!);
    return { authCredentials: { username, password } };
  } catch {
    return {};
  }
}

// --- login form fill -------------------------------------------------------

async function fillLogin(envId: string, accountId: string): Promise<{ ok: boolean; reason?: string }> {
  if (!sessionKey) return { ok: false, reason: "locked" };
  const state = await loadState(chromeBackend);
  const env = state.environments.find((e) => e.id === envId);
  if (!env || !env.permissionGranted) return { ok: false, reason: "no-permission" };
  const account = env.applicationLogin.accounts.find((a) => a.id === accountId);
  if (!account || !account.username || !account.password) return { ok: false, reason: "incomplete" };

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id) return { ok: false, reason: "no-tab" };

  const username = await decrypt(sessionKey, account.username);
  const password = await decrypt(sessionKey, account.password);
  const { usernameSelector, passwordSelector, submitSelector, autoSubmit } = env.applicationLogin;

  await chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: fillForm,
    args: [usernameSelector ?? "", passwordSelector ?? "", submitSelector ?? "", username, password, autoSubmit],
  });
  return { ok: true };
}

// Runs in the page. Plain function (serialized by executeScript), no imports.
function fillForm(
  userSel: string,
  passSel: string,
  submitSel: string,
  username: string,
  password: string,
  autoSubmit: boolean,
): void {
  const set = (sel: string, value: string): boolean => {
    if (!sel) return false;
    const el = document.querySelector<HTMLInputElement>(sel);
    if (!el) return false;
    el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  };
  set(userSel, username);
  set(passSel, password);
  if (autoSubmit && submitSel) {
    document.querySelector<HTMLElement>(submitSel)?.click();
  }
}
