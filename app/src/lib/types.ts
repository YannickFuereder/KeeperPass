export type Phase = "starting" | "login" | "locked" | "unlocked";

export interface AppState {
  phase: Phase;
  last_username: string | null;
  last_server: string | null;
  hello_available: boolean;
  settings: Settings;
  lock_shortcut: string;
}

export interface TwoFactorChannel {
  channel: string;
  is_code: boolean;
  phone?: string | null;
  push_actions: string[];
}

export type AuthStep =
  | { state: "connected"; username?: string; persistent_login?: string }
  | { state: "password" }
  | {
      state: "two_factor";
      channels: TwoFactorChannel[];
      default_channel: string;
      duration: string;
      durations: string[];
    }
  | { state: "device_approval"; channels: string[]; default_channel: string }
  | { state: "sso_token"; sso_login_url: string; login_as_user?: string | null; is_cloud_sso?: boolean }
  | { state: "sso_data_key"; channels: string[] }
  | { state: "error"; code?: string | null; message?: string | null }
  | { state: "restricted" | "account_recovery" | "ready" | "unknown" | "not_connected" };

export interface FieldMeta {
  ref: string;
  type: string;
  label?: string | null;
  custom: boolean;
  values: unknown[];
}

export interface SecretMeta {
  ref: string;
  type: string;
  label?: string | null;
  custom: boolean;
}

export interface RecordMeta {
  uid: string;
  title: string;
  type: string;
  version: number;
  owner: boolean;
  shared: boolean;
  modified: number;
  fields: FieldMeta[];
  secrets: SecretMeta[];
  file_name?: string;
  file_size?: number;
  attachments?: AttachmentMeta[];
}

export interface AttachmentMeta {
  id: string;
  name?: string | null;
  title?: string | null;
  size?: number | null;
  mime?: string | null;
}

export interface FolderMeta {
  uid: string;
  parent?: string | null;
  name: string;
  type: "UserFolder" | "SharedFolder" | "SharedFolderFolder" | string;
  shared_folder_uid?: string | null;
  records: string[];
}

export interface VaultTree {
  root_records: string[];
  folders: FolderMeta[];
  records: RecordMeta[];
}

export interface CmdError {
  code: string;
  message: string;
}

export interface TotpCode {
  code: string;
  elapsed: number;
  period: number;
}

export interface Settings {
  idle_lock_secs: number;
  clipboard_clear_secs: number;
  autotype_hotkey: string;
  quick_hotkey: string;
  autotype_sequence: string;
  quick_action: "autotype" | "copy-password" | "open-url";
  trusted_scripts: boolean;
  enabled_plugins: string[];
  ssh_remove_on_lock: boolean;
  auto_update: boolean;
}

export interface UpdateInfo {
  version: string;
  current_version: string;
  notes?: string | null;
  date?: string | null;
}

export interface UpdateStatus {
  configured: boolean;
  current_version: string;
  available?: UpdateInfo | null;
  ready: boolean;
}

export interface PluginParam {
  name: string;
  type: "int" | "bool" | "string" | string;
  label: string;
  default: unknown;
}

/** One action a plugin offers for one entry and target. */
export interface PluginAction {
  plugin: string;
  plugin_name: string;
  action: string;
  label: string;
  icon?: string | null;
  target?: string | null;
  params: PluginParam[];
  pinned: boolean;
  /** "plugin:<id>/<action>", the value of keeperpass:default-action. */
  reference: string;
}

export type PluginStatus = "builtin" | "off" | "enabled" | "disabled" | "changed" | "needs-approval" | "unsupported";

export interface PluginInfo {
  id: string;
  name: string;
  version: string;
  runtime: string;
  builtin: boolean;
  description?: string | null;
  dir?: string | null;
  hash?: string | null;
  status: PluginStatus;
  actions: string[];
  permissions: { fields: string[]; capabilities: string[] };
}

export interface PluginList {
  plugins: PluginInfo[];
  errors: string[];
  folder?: string | null;
}

export interface ActivityEntry {
  time: number;
  plugin: string;
  action: string;
  record: string;
  title: string;
  target?: string | null;
  fields: string[];
  outcome: string;
}

export interface QuickContext {
  mode?: "search" | "autotype";
  window_title?: string;
  candidates?: string[];
}

// ---- editing (M2)

export type FieldKind = "string" | "number" | "bool" | "complex";

export interface FieldTypeInfo {
  kind: FieldKind;
  elements?: string[];
}

export interface RecordTypeInfo {
  name: string;
  description?: string | null;
  scope: string;
  fields: { type: string; label?: string | null; required: boolean }[];
}

export interface Schema {
  record_types: RecordTypeInfo[];
  field_types: Record<string, FieldTypeInfo>;
}

export type FieldValue = string | number | boolean | Record<string, string> | null;

export interface EditField {
  type: string;
  label?: string | null;
  values: FieldValue[];
}

export interface TypedRecordData {
  kind: "typed";
  uid?: string;
  folder_uid?: string | null;
  type: string;
  title: string;
  notes?: string | null;
  fields: EditField[];
  custom: EditField[];
}

export interface LegacyRecordData {
  kind: "legacy";
  uid?: string;
  folder_uid?: string | null;
  title: string;
  login?: string | null;
  password?: string | null;
  url?: string | null;
  totp?: string | null;
  notes?: string | null;
  custom: { name: string; value: string }[];
}

export type RecordData = TypedRecordData | LegacyRecordData;

export interface GeneratorOptions {
  mode: "password" | "passphrase";
  length: number;
  lower: boolean;
  upper: boolean;
  digits: boolean;
  symbols_enabled: boolean;
  symbols?: string;
  exclude_lookalikes: boolean;
  words: number;
  separator: string;
  capitalize: boolean;
  number: boolean;
}
