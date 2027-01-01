import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ActivityEntry,
  AppState,
  AuthStep,
  CmdError,
  GeneratorOptions,
  PluginAction,
  PluginList,
  ServiceStatus,
  UpdateInfo,
  UpdateStatus,
  QuickContext,
  RecordData,
  Schema,
  Settings,
  TotpCode,
  VaultTree,
} from "./types";

export type RecordPath = { uid: string; folder?: string | null };

export function errorMessage(e: unknown): string {
  if (e && typeof e === "object" && "message" in e) return String((e as CmdError).message);
  return String(e);
}

export function errorCode(e: unknown): string | undefined {
  return e && typeof e === "object" && "code" in e ? String((e as CmdError).code) : undefined;
}

type ClipboardResult = { clear_after_secs: number };

export const api = {
  getState: () => invoke<AppState>("get_state"),
  setSettings: (settings: Settings) => invoke<Settings>("set_settings", { settings }),

  authStart: (username: string, server: string | null, persistentLogin: boolean) =>
    invoke<AuthStep>("auth_start", { username, server, persistentLogin }),
  authSubmit: (action: string, params?: Record<string, unknown>, secret?: string) =>
    invoke<AuthStep>("auth_submit", { action, params: params ?? {}, secret: secret ?? null }),
  authCancel: () => invoke<void>("auth_cancel"),

  unlock: () => invoke<AuthStep>("unlock"),
  lock: () => invoke<void>("lock"),
  logout: () => invoke<void>("logout"),

  sync: () => invoke<{ records: number; folders: number; shared_folders: number }>("vault_sync"),
  tree: () => invoke<VaultTree>("vault_tree"),

  autotypeMain: (uid: string) => invoke<void>("autotype_main", { uid }),
  quickAutotype: (uid: string) => invoke<void>("quick_autotype", { uid }),
  quickHide: () => invoke<void>("quick_hide"),
  quickShowMain: () => invoke<void>("quick_show_main"),
  quickContext: () => invoke<QuickContext>("quick_context"),

  recordTypes: () => invoke<Schema>("record_types"),
  recordGetFull: (uid: string) => invoke<RecordData>("record_get_full", { uid }),
  recordSave: (record: RecordData) => invoke<{ uid: string }>("record_save", { record }),
  recordDelete: (records: RecordPath[]) => invoke<void>("record_delete", { records }),
  recordMove: (records: RecordPath[], to: string | null, link = false) => invoke<void>("record_move", { records, to, link }),
  folderCreate: (name: string, parent: string | null, shared: boolean) =>
    invoke<{ uid: string }>("folder_create", { name, parent, shared }),
  folderRename: (uid: string, name: string) => invoke<void>("folder_rename", { uid, name }),
  folderDelete: (uid: string) => invoke<void>("folder_delete", { uid }),
  attachmentUpload: (uid: string) => invoke<{ count: number }>("attachment_upload", { uid }),
  attachmentDelete: (uid: string, attachmentId: string) => invoke<void>("attachment_delete", { uid, attachmentId }),
  generate: (options: Partial<GeneratorOptions>) => invoke<string>("generate_password", { options }),

  saveAttachment: (uid: string, attachmentId: string, name: string) =>
    invoke<{ path: string } | null>("save_attachment", { uid, attachmentId, name }),
  copySecret: (uid: string, field: string) => invoke<ClipboardResult>("copy_secret", { uid, field }),
  copyText: (text: string) => invoke<ClipboardResult>("copy_text", { text }),
  revealSecret: (uid: string, field: string) => invoke<string>("reveal_secret", { uid, field }),
  totpCode: (uid: string, field: string) => invoke<TotpCode>("totp_code", { uid, field }),
  copyTotp: (uid: string, field: string) => invoke<ClipboardResult>("copy_totp", { uid, field }),

  pluginsList: () => invoke<PluginList>("plugins_list"),
  pluginsReload: () => invoke<PluginList>("plugins_reload"),
  pluginsOpenFolder: () => invoke<void>("plugins_open_folder"),
  pluginApprove: (id: string) => invoke<PluginList>("plugin_approve", { id }),
  pluginRevoke: (id: string) => invoke<PluginList>("plugin_revoke", { id }),
  pluginSetEnabled: (id: string, enabled: boolean) => invoke<PluginList>("plugin_set_enabled", { id, enabled }),
  pluginSettingSet: (id: string, key: string, value: unknown) => invoke<PluginList>("plugin_setting_set", { id, key, value }),
  pluginActions: (uid: string) => invoke<PluginAction[]>("plugin_actions", { uid }),
  pluginRun: (uid: string, plugin: string, action: string, target?: string | null, params?: Record<string, unknown>) =>
    invoke<{ message?: string } | null>("plugin_run", { uid, plugin, action, target: target ?? null, params: params ?? null }),
  openEntryUrl: (uid: string) => invoke<{ message?: string } | null>("open_entry_url", { uid }),
  activityLog: (limit?: number) => invoke<ActivityEntry[]>("activity_log", { limit: limit ?? null }),
  pluginStatus: (id: string) => invoke<ServiceStatus>("plugin_status", { id }),
  pluginCommand: (id: string, command: string) => invoke<{ message?: string | null }>("plugin_command", { id, command }),
  pluginRestart: (id: string) => invoke<ServiceStatus>("plugin_restart", { id }),

  updateStatus: () => invoke<UpdateStatus>("update_status"),
  updateCheck: () => invoke<UpdateInfo | null>("update_check"),
  updateInstall: () => invoke<void>("update_install"),
};

export const events = {
  onAuthStep: (fn: (step: AuthStep) => void): Promise<UnlistenFn> =>
    listen<AuthStep>("auth-step", (e) => fn(e.payload)),
  onLocked: (fn: (reason: string) => void): Promise<UnlistenFn> => listen<string>("locked", (e) => fn(e.payload)),
  onVaultChanged: (fn: () => void): Promise<UnlistenFn> => listen("vault-changed", () => fn()),
  onQuickOpen: (fn: (ctx: QuickContext) => void): Promise<UnlistenFn> =>
    listen<QuickContext>("quick-open", (e) => fn(e.payload)),
  onAutotypeError: (fn: (message: string) => void): Promise<UnlistenFn> =>
    listen<string>("autotype-error", (e) => fn(e.payload)),
  onUpdateReady: (fn: (info: UpdateInfo) => void): Promise<UnlistenFn> =>
    listen<UpdateInfo>("update-ready", (e) => fn(e.payload)),
  onUpdateProgress: (fn: (p: { downloaded: number; total?: number | null }) => void): Promise<UnlistenFn> =>
    listen<{ downloaded: number; total?: number | null }>("update-progress", (e) => fn(e.payload)),
  onClipboardCleared: (fn: () => void): Promise<UnlistenFn> => listen("clipboard-cleared", () => fn()),
  onEngineError: (fn: (message: string) => void): Promise<UnlistenFn> =>
    listen<string>("engine-error", (e) => fn(e.payload)),
};
