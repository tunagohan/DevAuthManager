// Options page controller. Wires the New / Import / Export / Save All buttons,
// the environment editor, and the import preview → mode → conflict → result flow.
//
// Security posture: existing credentials are never decrypted into the DOM. A
// credential field left blank keeps the stored encrypted value; typing a new
// value re-encrypts it. Nothing is logged.

import { createEncryptionMeta, encrypt, verifyPassword } from "../crypto.js";
import { MAX_IMPORT_BYTES } from "../constants.js";
import { buildFullBackup, buildSettingsExport, exportFileName } from "../exporter.js";
import { applyImport, buildPreview } from "../importer.js";
import { requestOrigins } from "../permissions.js";
import { ImportValidationError } from "../sanitize.js";
import { chromeBackend, loadState, saveState, type AppState } from "../storage.js";
import type {
  EnvironmentConfig,
  ImportConflictResolution,
  ImportPreview,
  ImportResult,
  StoredAccount,
} from "../types.js";
import { originPattern } from "../url.js";
import { assertSize, parseJson, validateImport, type ValidatedImport } from "../validation.js";
import { downloadJson } from "./download.js";

const $ = <T extends HTMLElement = HTMLElement>(id: string): T =>
  document.getElementById(id) as T;

let state: AppState = { schemaVersion: 1, encryption: null, environments: [] };
let working: EnvironmentConfig[] = [];
let sessionKey: CryptoKey | null = null;
let pending: { validated: ValidatedImport; preview: ImportPreview } | null = null;

const newUuid = () => globalThis.crypto.randomUUID();
const nowIso = () => new Date().toISOString();

// --- boot ------------------------------------------------------------------

async function boot(): Promise<void> {
  state = await loadState(chromeBackend);
  working = structuredClone(state.environments);
  renderLock();
  renderEnvs();
  wireButtons();
}

// --- lock bar --------------------------------------------------------------

function renderLock(): void {
  const bar = $("lock-bar");
  const status = $("lock-status");
  const btn = $<HTMLButtonElement>("btn-unlock");
  const pw = $<HTMLInputElement>("master-pw");
  if (sessionKey) {
    bar.classList.add("unlocked");
    status.textContent = "🔓 ロック解除済み";
    pw.disabled = true;
    btn.textContent = "ロック";
  } else if (state.encryption) {
    bar.classList.remove("unlocked");
    status.textContent = "🔒 ロック中";
    pw.disabled = false;
    btn.textContent = "ロック解除";
  } else {
    bar.classList.remove("unlocked");
    status.textContent = "マスターパスワード未設定";
    pw.disabled = false;
    btn.textContent = "設定";
  }
}

async function onUnlock(): Promise<void> {
  const pw = $<HTMLInputElement>("master-pw");
  if (sessionKey) {
    sessionKey = null;
    pw.value = "";
    renderLock();
    return;
  }
  if (!pw.value) return alert("マスターパスワードを入力してください。");
  if (!state.encryption) {
    const { meta, key } = await createEncryptionMeta(pw.value);
    state.encryption = meta;
    sessionKey = key;
    await saveState(chromeBackend, state);
  } else {
    const key = await verifyPassword(pw.value, state.encryption);
    if (!key) return alert("マスターパスワードが正しくありません。");
    sessionKey = key;
  }
  pw.value = "";
  renderLock();
}

// --- environment editor ----------------------------------------------------

function renderEnvs(): void {
  const list = $("env-list");
  list.textContent = "";
  $("empty-note").hidden = working.length > 0;
  for (const env of working) list.appendChild(envCard(env));
}

function field(label: string, input: HTMLElement): HTMLElement {
  const wrap = document.createElement("div");
  const l = document.createElement("label");
  l.textContent = label;
  wrap.append(l, input);
  return wrap;
}

function textInput(value: string, key: string): HTMLInputElement {
  const i = document.createElement("input");
  i.type = "text";
  i.value = value;
  i.dataset["k"] = key;
  return i;
}

function envCard(env: EnvironmentConfig): HTMLElement {
  const card = document.createElement("div");
  card.className = "env" + (env.basicAuth.enabled && !env.permissionGranted ? " no-permission" : "");
  card.dataset["id"] = env.id;

  const h = document.createElement("h3");
  h.textContent = env.name || "(無名の環境)";
  card.appendChild(h);

  card.appendChild(field("環境名", textInput(env.name, "name")));
  const url = textInput(env.url, "url");
  url.type = "url";
  card.appendChild(field("URL", url));
  card.appendChild(field("メモ", textInput(env.memo, "memo")));

  card.appendChild(checkbox("有効", env.enabled, "enabled"));
  card.appendChild(checkbox("Basic認証を使う", env.basicAuth.enabled, "basicEnabled"));

  // Basic auth credentials — blank means "keep existing".
  if (env.basicAuth.enabled && !env.basicAuth.username && !env.basicAuth.password) {
    const note = document.createElement("p");
    note.className = "perm-warning";
    note.textContent = "Basic認証情報が未設定です";
    card.appendChild(note);
  }
  card.appendChild(secretInput("Basic認証ID", "basicUser", !!env.basicAuth.username));
  card.appendChild(secretInput("Basic認証パスワード", "basicPass", !!env.basicAuth.password));

  card.appendChild(field("ログインパス", textInput(env.applicationLogin.loginPath, "loginPath")));
  card.appendChild(field("ユーザー名セレクター", textInput(env.applicationLogin.usernameSelector ?? "", "userSel")));
  card.appendChild(field("パスワードセレクター", textInput(env.applicationLogin.passwordSelector ?? "", "passSel")));
  card.appendChild(field("送信ボタンセレクター", textInput(env.applicationLogin.submitSelector ?? "", "submitSel")));
  card.appendChild(checkbox("自動送信", env.applicationLogin.autoSubmit, "autoSubmit"));

  card.appendChild(accountsSection(env));

  if (env.basicAuth.enabled && !env.permissionGranted) {
    const w = document.createElement("p");
    w.className = "perm-warning";
    w.textContent = "サイトへのアクセス権がありません";
    const req = document.createElement("button");
    req.textContent = "権限を再要求";
    req.addEventListener("click", () => requestEnvPermission(env.id));
    card.append(w, req);
  }

  const del = document.createElement("button");
  del.textContent = "この環境を削除";
  del.addEventListener("click", () => {
    syncFromDom();
    working = working.filter((e) => e.id !== env.id);
    renderEnvs();
  });
  card.appendChild(del);
  return card;
}

function checkbox(label: string, checked: boolean, key: string): HTMLElement {
  const wrap = document.createElement("label");
  const c = document.createElement("input");
  c.type = "checkbox";
  c.checked = checked;
  c.dataset["k"] = key;
  wrap.append(c, document.createTextNode(" " + label));
  return wrap;
}

function secretInput(label: string, key: string, hasValue: boolean): HTMLElement {
  const i = document.createElement("input");
  i.type = "password";
  i.autocomplete = "new-password";
  i.placeholder = hasValue ? "（設定済み・変更する場合のみ入力）" : "（未設定）";
  i.dataset["k"] = key;
  return field(label, i);
}

// --- login accounts (ログインユーザー) ------------------------------------

function accountsSection(env: EnvironmentConfig): HTMLElement {
  const box = document.createElement("fieldset");
  box.className = "accounts";
  const legend = document.createElement("legend");
  legend.textContent = "ログインユーザー";
  box.appendChild(legend);

  if (env.applicationLogin.accounts.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "アカウントがありません。";
    box.appendChild(p);
  }
  for (const acc of env.applicationLogin.accounts) box.appendChild(accountRow(env, acc));

  const add = document.createElement("button");
  add.textContent = "アカウントを追加";
  add.addEventListener("click", () => {
    syncFromDom();
    env.applicationLogin.accounts.push({ id: newUuid(), label: "" });
    renderEnvs();
  });
  box.appendChild(add);
  return box;
}

function accountRow(env: EnvironmentConfig, acc: StoredAccount): HTMLElement {
  const row = document.createElement("div");
  row.className = "account";
  row.dataset["acc"] = acc.id;

  const label = textInput(acc.label, "acc-label");
  row.appendChild(field("表示名", label));

  const hasCreds = !!acc.username && !!acc.password;
  if (!hasCreds) {
    const note = document.createElement("p");
    note.className = "perm-warning";
    note.textContent = "ID・パスワードが未設定です（ログイン候補に表示されません）";
    row.appendChild(note);
  }
  row.appendChild(secretInput("ログインユーザーID", "acc-user", !!acc.username));
  row.appendChild(secretInput("ログインパスワード", "acc-pass", !!acc.password));

  const del = document.createElement("button");
  del.textContent = "アカウントを削除";
  del.addEventListener("click", () => {
    syncFromDom();
    env.applicationLogin.accounts = env.applicationLogin.accounts.filter((a) => a.id !== acc.id);
    renderEnvs();
  });
  row.appendChild(del);
  return row;
}

/** Read editor inputs back into `working` (keeps unsaved edits across re-render). */
function syncFromDom(): void {
  for (const card of document.querySelectorAll<HTMLElement>(".env")) {
    const id = card.dataset["id"]!;
    const env = working.find((e) => e.id === id);
    if (!env) continue;
    const get = (k: string) => card.querySelector<HTMLInputElement>(`[data-k="${k}"]`);
    env.name = get("name")!.value;
    env.url = get("url")!.value;
    env.memo = get("memo")!.value;
    env.enabled = get("enabled")!.checked;
    env.basicAuth.enabled = get("basicEnabled")!.checked;
    env.applicationLogin.loginPath = get("loginPath")!.value;
    env.applicationLogin.usernameSelector = get("userSel")!.value || undefined;
    env.applicationLogin.passwordSelector = get("passSel")!.value || undefined;
    env.applicationLogin.submitSelector = get("submitSel")!.value || undefined;
    env.applicationLogin.autoSubmit = get("autoSubmit")!.checked;
    // Stash new secret plaintext on the element dataset for the save step only.
    (env as EnvWithPending).__newBasicUser = get("basicUser")!.value || undefined;
    (env as EnvWithPending).__newBasicPass = get("basicPass")!.value || undefined;

    const byId = new Map(env.applicationLogin.accounts.map((a) => [a.id, a as AccountWithPending]));
    for (const accRow of card.querySelectorAll<HTMLElement>("[data-acc]")) {
      const acc = byId.get(accRow.dataset["acc"]!);
      if (!acc) continue;
      const g = (k: string) => accRow.querySelector<HTMLInputElement>(`[data-k="${k}"]`)!;
      acc.label = g("acc-label").value;
      acc.__newUser = g("acc-user").value || undefined;
      acc.__newPass = g("acc-pass").value || undefined;
    }
  }
}

type EnvWithPending = EnvironmentConfig & {
  __newBasicUser?: string;
  __newBasicPass?: string;
};

type AccountWithPending = StoredAccount & {
  __newUser?: string;
  __newPass?: string;
};

function newEnv(): EnvironmentConfig {
  return {
    id: newUuid(),
    name: "",
    url: "https://",
    memo: "",
    enabled: true,
    order: working.length,
    basicAuth: { enabled: false },
    applicationLogin: { loginPath: "/", autoSubmit: false, accounts: [] },
    permissionGranted: false,
    createdAt: nowIso(),
    updatedAt: nowIso(),
  };
}

async function saveAll(): Promise<void> {
  syncFromDom();
  const accPending = (e: EnvironmentConfig) =>
    (e.applicationLogin.accounts as AccountWithPending[]).some((a) => a.__newUser || a.__newPass);
  const hasNewSecrets = working.some(
    (e) => (e as EnvWithPending).__newBasicUser || (e as EnvWithPending).__newBasicPass || accPending(e),
  );
  if (hasNewSecrets && !sessionKey) {
    return alert("認証情報を保存するにはロックを解除してください。");
  }
  for (const env of working as EnvWithPending[]) {
    if (sessionKey && env.__newBasicUser !== undefined) {
      env.basicAuth.username = await encrypt(sessionKey, env.__newBasicUser);
    }
    if (sessionKey && env.__newBasicPass !== undefined) {
      env.basicAuth.password = await encrypt(sessionKey, env.__newBasicPass);
    }
    delete env.__newBasicUser;
    delete env.__newBasicPass;
    for (const acc of env.applicationLogin.accounts as AccountWithPending[]) {
      if (sessionKey && acc.__newUser !== undefined) acc.username = await encrypt(sessionKey, acc.__newUser);
      if (sessionKey && acc.__newPass !== undefined) acc.password = await encrypt(sessionKey, acc.__newPass);
      delete acc.__newUser;
      delete acc.__newPass;
    }
    env.updatedAt = nowIso();
  }
  state.environments = structuredClone(working) as EnvironmentConfig[];
  await saveState(chromeBackend, state);
  alert("保存しました。");
}

// --- export ----------------------------------------------------------------

function openExport(): void {
  const dlg = $<HTMLDialogElement>("export-dialog");
  syncTypeNote();
  dlg.showModal();
}

function syncTypeNote(): void {
  const full = (document.querySelector('input[name="export-type"]:checked') as HTMLInputElement)?.value === "full";
  $("full-warning").hidden = !full;
  $("settings-note").hidden = full;
}

async function doExport(): Promise<void> {
  syncFromDom();
  state.environments = structuredClone(working) as EnvironmentConfig[];
  const type = (document.querySelector('input[name="export-type"]:checked') as HTMLInputElement).value;
  const now = new Date();
  if (type === "full") {
    if (!state.encryption) return alert("完全バックアップにはマスターパスワードの設定が必要です。");
    downloadJson(buildFullBackup(state, now), exportFileName("full", now));
  } else {
    downloadJson(buildSettingsExport(state, now), exportFileName("settings-only", now));
  }
  $<HTMLDialogElement>("export-dialog").close();
}

// --- import ----------------------------------------------------------------

async function onFileChosen(file: File): Promise<void> {
  try {
    assertSize(file.size);
    const text = await file.text();
    if (text.length > MAX_IMPORT_BYTES) assertSize(text.length);
    const validated = validateImport(parseJson(text));
    syncFromDom();
    const preview = buildPreview(validated, file.name, working);
    pending = { validated, preview };
    openImportDialog();
  } catch (e) {
    alert(e instanceof ImportValidationError ? e.message : "インポートできませんでした。");
  }
}

function openImportDialog(): void {
  if (!pending) return;
  const { preview } = pending;
  $("preview-body").innerHTML = "";
  const rows: Array<[string, string]> = [
    ["ファイル名", preview.fileName],
    ["エクスポート日時", preview.exportedAt],
    ["アプリバージョン", preview.appVersion],
    ["種別", preview.exportType === "full" ? "完全バックアップ" : "設定のみ"],
    ["環境数", String(preview.environmentCount)],
    ["ログインユーザー数", String(preview.accountCount)],
    ["認証情報を含む", preview.includesCredentials ? "はい" : "いいえ"],
    ["新規追加される環境数", String(preview.newEnvironmentCount)],
    ["競合する件数", String(preview.conflicts.length)],
  ];
  const dl = document.createElement("dl");
  for (const [k, v] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v;
    dl.append(dt, dd);
  }
  $("preview-body").appendChild(dl);

  if (preview.requiredOrigins.length) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "必要な権限: " + preview.requiredOrigins.join(", ");
    $("preview-body").appendChild(p);
  }
  for (const w of preview.warnings) {
    const p = document.createElement("p");
    p.className = "perm-warning";
    p.textContent = w;
    $("preview-body").appendChild(p);
  }

  renderImportMode();
  $<HTMLDialogElement>("import-dialog").showModal();
}

function currentMode(): "merge" | "replace" {
  return (document.querySelector('input[name="import-mode"]:checked') as HTMLInputElement).value as
    | "merge"
    | "replace";
}

function renderImportMode(): void {
  if (!pending) return;
  const mode = currentMode();
  const isFull = pending.validated.exportType === "full";
  $("replace-warning").hidden = mode !== "replace";
  $("backup-pw-row").hidden = !(isFull && mode === "merge");

  const list = $("conflict-list");
  list.innerHTML = "";
  if (mode === "merge" && pending.preview.conflicts.length) {
    const h = document.createElement("strong");
    h.textContent = "競合の解決";
    list.appendChild(h);
    for (const c of pending.preview.conflicts) {
      const row = document.createElement("div");
      row.className = "row";
      const span = document.createElement("span");
      span.textContent = `${c.importedEnvironmentId.slice(0, 8)}… (${c.reason}) → `;
      const sel = document.createElement("select");
      sel.dataset["cid"] = c.importedEnvironmentId;
      for (const [val, label] of [
        ["keep-existing", "既存を維持"],
        ["overwrite", "上書き"],
        ["duplicate", "複製（新UUID）"],
        ["skip", "インポートしない"],
      ] as const) {
        const o = document.createElement("option");
        o.value = val;
        o.textContent = label;
        sel.appendChild(o);
      }
      row.append(span, sel);
      list.appendChild(row);
    }
  }
}

function gatherResolutions(): Record<string, ImportConflictResolution> {
  const out: Record<string, ImportConflictResolution> = {};
  for (const sel of document.querySelectorAll<HTMLSelectElement>("#conflict-list select")) {
    out[sel.dataset["cid"]!] = sel.value as ImportConflictResolution;
  }
  return out;
}

async function doImport(): Promise<void> {
  if (!pending) return;
  const { validated, preview } = pending;
  const mode = currentMode();
  const isFull = validated.exportType === "full";

  try {
    if (mode === "replace" && !confirm("現在のすべての設定を削除して置き換えます。よろしいですか？")) return;

    const result = await applyImport({
      backend: chromeBackend,
      validated,
      mode,
      resolutions: gatherResolutions(),
      newUuid,
      now: new Date(),
      ...(isFull && mode === "merge"
        ? { currentKey: sessionKey ?? undefined, backupPassword: $<HTMLInputElement>("backup-pw").value }
        : {}),
    });

    // Full replace adopts the backup's encryption meta → current session key is stale.
    if (mode === "replace" && isFull) {
      sessionKey = null;
      alert("置き換えが完了しました。バックアップ作成時のマスターパスワードでロックを解除してください（現在のものと異なる場合があります）。");
    }

    await requestImportPermissions(preview.requiredOrigins, result);

    state = await loadState(chromeBackend);
    working = structuredClone(state.environments);
    renderLock();
    renderEnvs();
    showResult(result);
    $<HTMLDialogElement>("import-dialog").close();
  } catch (e) {
    alert(e instanceof ImportValidationError ? e.message : "インポートに失敗しました。");
  }
}

/** Request host permissions per-origin so denied envs can be marked accurately. */
async function requestImportPermissions(origins: string[], result: ImportResult): Promise<void> {
  const granted = new Set<string>();
  for (const origin of origins) {
    if (await requestOrigins([origin])) granted.add(origin);
  }
  result.grantedOriginCount = granted.size;
  result.deniedOriginCount = origins.length - granted.size;

  const fresh = await loadState(chromeBackend);
  for (const env of fresh.environments) {
    const p = originPattern(env.url);
    if (p && granted.has(p)) env.permissionGranted = true;
  }
  await saveState(chromeBackend, fresh);
}

function showResult(r: ImportResult): void {
  const rows: Array<[string, number]> = [
    ["追加した環境数", r.addedCount],
    ["更新した環境数", r.updatedCount],
    ["スキップした環境数", r.skippedCount],
    ["エラーになった環境数", r.failedCount],
    ["権限が付与された環境数", r.grantedOriginCount],
    ["権限が拒否された環境数", r.deniedOriginCount],
    ["認証情報を復元したユーザー数", r.restoredAccountCount],
    ["認証情報が未設定のユーザー数", r.incompleteAccountCount],
  ];
  const dl = document.createElement("dl");
  for (const [k, v] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = String(v);
    dl.append(dt, dd);
  }
  $("result-body").replaceChildren(dl);
  $<HTMLDialogElement>("result-dialog").showModal();
}

async function requestEnvPermission(id: string): Promise<void> {
  const env = working.find((e) => e.id === id);
  if (!env) return;
  const p = originPattern(env.url);
  if (p && (await requestOrigins([p]))) {
    env.permissionGranted = true;
    const stored = await loadState(chromeBackend);
    const s = stored.environments.find((e) => e.id === id);
    if (s) {
      s.permissionGranted = true;
      await saveState(chromeBackend, stored);
    }
    renderEnvs();
  }
}

// --- wiring ----------------------------------------------------------------

function wireButtons(): void {
  $("btn-unlock").addEventListener("click", () => void onUnlock());
  $("btn-new").addEventListener("click", () => {
    syncFromDom();
    working.push(newEnv());
    renderEnvs();
  });
  $("btn-save").addEventListener("click", () => void saveAll());
  $("btn-export").addEventListener("click", openExport);
  $("export-cancel").addEventListener("click", () => $<HTMLDialogElement>("export-dialog").close());
  $("export-confirm").addEventListener("click", () => void doExport());
  for (const r of document.querySelectorAll('input[name="export-type"]')) {
    r.addEventListener("change", syncTypeNote);
  }

  $("btn-import").addEventListener("click", () => $<HTMLInputElement>("file-input").click());
  $<HTMLInputElement>("file-input").addEventListener("change", (e) => {
    const input = e.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = ""; // allow re-selecting the same file
    if (file) void onFileChosen(file);
  });
  for (const r of document.querySelectorAll('input[name="import-mode"]')) {
    r.addEventListener("change", renderImportMode);
  }
  $("import-cancel").addEventListener("click", () => {
    pending = null;
    $<HTMLDialogElement>("import-dialog").close();
  });
  $("import-confirm").addEventListener("click", () => void doImport());
  $("result-close").addEventListener("click", () => $<HTMLDialogElement>("result-dialog").close());
}

void boot();
