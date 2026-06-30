// Popup: unlock, list enabled environments, and trigger login autofill.
// All decryption happens in the service worker — the popup only sends messages.

import { chromeBackend, loadState } from "../storage.js";
import type { EnvironmentConfig } from "../types.js";

const $ = <T extends HTMLElement = HTMLElement>(id: string): T =>
  document.getElementById(id) as T;

const send = (msg: unknown): Promise<Record<string, unknown>> => chrome.runtime.sendMessage(msg);

async function render(): Promise<void> {
  const lockState = await send({ type: "lockState" });
  renderLock(!!lockState["unlocked"], !!lockState["hasMaster"]);
  const state = await loadState(chromeBackend);
  renderList(state.environments, !!lockState["unlocked"]);
}

function renderLock(unlocked: boolean, hasMaster: boolean): void {
  const lock = $("lock");
  lock.textContent = "";
  if (!hasMaster) {
    const p = document.createElement("span");
    p.className = "muted";
    p.textContent = "設定からマスターパスワードを設定してください。";
    lock.appendChild(p);
    return;
  }
  if (unlocked) {
    const btn = document.createElement("button");
    btn.textContent = "ロック";
    btn.addEventListener("click", async () => {
      await send({ type: "lock" });
      void render();
    });
    lock.append("🔓 解除済み ", btn);
    return;
  }
  const input = document.createElement("input");
  input.type = "password";
  input.placeholder = "マスターパスワード";
  const btn = document.createElement("button");
  btn.textContent = "解除";
  btn.addEventListener("click", async () => {
    const res = await send({ type: "unlock", password: input.value });
    if (!res["ok"]) alert("マスターパスワードが正しくありません。");
    void render();
  });
  lock.append(input, btn);
}

function renderList(envs: EnvironmentConfig[], unlocked: boolean): void {
  const list = $("list");
  list.textContent = "";
  const enabled = envs.filter((e) => e.enabled).sort((a, b) => a.order - b.order);
  if (enabled.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "有効な環境がありません。";
    list.appendChild(p);
    return;
  }
  for (const env of enabled) list.appendChild(card(env, unlocked));
}

function card(env: EnvironmentConfig, unlocked: boolean): HTMLElement {
  const div = document.createElement("div");
  div.className = "env" + (!env.permissionGranted ? " no-permission" : "");

  const name = document.createElement("div");
  name.className = "name";
  name.textContent = env.name || env.url;
  div.appendChild(name);

  if (!env.permissionGranted) {
    const w = document.createElement("div");
    w.className = "warn";
    w.textContent = "サイトへのアクセス権がありません";
    div.appendChild(w);
    return div;
  }

  if (env.basicAuth.enabled && (!env.basicAuth.username || !env.basicAuth.password)) {
    const w = document.createElement("div");
    w.className = "warn";
    w.textContent = "Basic認証情報が未設定です";
    div.appendChild(w);
  }

  // Only accounts that actually have stored credentials appear here.
  const usable = env.applicationLogin.accounts.filter((a) => a.username && a.password);
  if (usable.length === 0) {
    const p = document.createElement("div");
    p.className = "muted";
    p.textContent = "ログイン可能なアカウントがありません";
    div.appendChild(p);
  }
  for (const acct of usable) {
    const row = document.createElement("div");
    row.className = "acct";
    const label = document.createElement("span");
    label.textContent = acct.label;
    const btn = document.createElement("button");
    btn.textContent = "自動入力";
    btn.disabled = !unlocked;
    btn.title = unlocked ? "" : "ロックを解除してください";
    btn.addEventListener("click", async () => {
      const res = await send({ type: "fillLogin", envId: env.id, accountId: acct.id });
      if (!res["ok"]) alert("自動入力できませんでした。");
      else window.close();
    });
    row.append(label, btn);
    div.appendChild(row);
  }
  return div;
}

$("open-options").addEventListener("click", (e) => {
  e.preventDefault();
  chrome.runtime.openOptionsPage();
});

void render();
