import type { Component } from "solid-js";
import {
  BadgeCheck,
  CreditCard,
  Database,
  FileText,
  Globe,
  IdCard,
  KeyRound,
  Landmark,
  Lock,
  MapPin,
  Server,
  StickyNote,
  SquareTerminal,
  User,
  Wifi,
} from "lucide-solid";
import type { FieldMeta, FolderMeta, RecordMeta, SecretMeta } from "./types";

type Icon = Component<{ class?: string; size?: number; "stroke-width"?: number }>;

const TYPES: Record<string, { label: string; icon: Icon }> = {
  login: { label: "Login", icon: KeyRound },
  legacy: { label: "Login (legacy)", icon: KeyRound },
  serverCredentials: { label: "Server", icon: Server },
  databaseCredentials: { label: "Database", icon: Database },
  sshKeys: { label: "SSH key", icon: SquareTerminal },
  bankCard: { label: "Payment card", icon: CreditCard },
  bankAccount: { label: "Bank account", icon: Landmark },
  encryptedNotes: { label: "Secure note", icon: StickyNote },
  file: { label: "File", icon: FileText },
  address: { label: "Address", icon: MapPin },
  contact: { label: "Contact", icon: User },
  wifiCredentials: { label: "Wi-Fi", icon: Wifi },
  softwareLicense: { label: "Software license", icon: BadgeCheck },
  driverLicense: { label: "Driver's license", icon: IdCard },
  passport: { label: "Passport", icon: IdCard },
  membership: { label: "Membership", icon: IdCard },
  healthInsurance: { label: "Health insurance", icon: IdCard },
  birthCertificate: { label: "Birth certificate", icon: IdCard },
  photo: { label: "Photo", icon: FileText },
};

export function recordType(type: string): { label: string; icon: Icon } {
  return TYPES[type] ?? { label: humanize(type), icon: type.toLowerCase().includes("url") ? Globe : Lock };
}

const FIELD_LABELS: Record<string, string> = {
  login: "Username",
  password: "Password",
  url: "Website",
  host: "Host",
  email: "Email",
  name: "Name",
  phone: "Phone",
  oneTimeCode: "One-time code",
  otp: "One-time code",
  note: "Notes",
  secret: "Secret",
  pinCode: "PIN",
  keyPair: "Key pair",
  publicKey: "Public key",
  privateKey: "Private key",
  text: "Text",
  multiline: "Text",
  date: "Date",
  birthDate: "Birth date",
  expirationDate: "Expires",
  paymentCard: "Card",
  bankAccount: "Account",
  securityQuestion: "Security question",
  licenseNumber: "License number",
  accountNumber: "Account number",
  fileRef: "Files",
  addressRef: "Address",
  cardRef: "Card",
};

const META_LABELS: Record<string, string> = {
  "keeperpass:autotype": "Auto-Type sequence",
  "keeperpass:autotype-window": "Auto-Type windows",
  "keeperpass:url-override": "URL override",
  "keeperpass:default-action": "Default action",
  "keeperpass:vpn": "Needs VPN",
};

/** Per-entry KeeperPass settings, stored as custom fields so they are shared with the record. */
export const DEFAULT_ACTION_FIELD = "keeperpass:default-action";
export const VPN_FIELD = "keeperpass:vpn";

/** The value of a keeperpass:* custom field, if set. */
export function metaValue(r: RecordMeta, label: string): string | undefined {
  const f = r.fields.find((x) => x.label?.toLowerCase() === label);
  return f ? fieldText(f).trim() || undefined : undefined;
}

export function fieldLabel(f: { type: string; label?: string | null }): string {
  if (f.label && META_LABELS[f.label.toLowerCase()]) return META_LABELS[f.label.toLowerCase()];
  if (f.label && f.label.length > 0) return f.label;
  return FIELD_LABELS[f.type] ?? humanize(f.type);
}

export function isTotp(s: SecretMeta): boolean {
  return s.type === "oneTimeCode" || s.type === "otp";
}

function humanize(s: string): string {
  const spaced = s.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_-]+/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

/** Turns one field value (string, or an SDK object such as a host or name) into display text. */
export function formatValue(type: string, value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number") {
    if (type.toLowerCase().includes("date")) return new Date(value).toLocaleDateString();
    return String(value);
  }
  if (typeof value === "object") {
    const o = value as Record<string, unknown>;
    const get = (...keys: string[]) => {
      for (const k of keys) {
        const v = o[k] ?? o[k.charAt(0).toUpperCase() + k.slice(1)];
        if (v !== undefined && v !== null && v !== "") return String(v);
      }
      return "";
    };
    if (type === "host") {
      const host = get("hostName");
      const port = get("port");
      return port ? `${host}:${port}` : host;
    }
    if (type === "name") return [get("first"), get("middle"), get("last")].filter(Boolean).join(" ");
    if (type === "phone") return [get("number"), get("ext")].filter(Boolean).join(" ext. ");
    return Object.values(o)
      .filter((v) => v !== null && v !== undefined && v !== "" && typeof v !== "object")
      .join(" ");
  }
  return String(value);
}

export function fieldText(f: FieldMeta): string {
  return f.values.map((v) => formatValue(f.type, v)).filter(Boolean).join(", ");
}

export function primaryLogin(r: RecordMeta): string | undefined {
  const f = r.fields.find((x) => x.type === "login" && !x.custom);
  return f ? fieldText(f) || undefined : undefined;
}

export function primaryUrl(r: RecordMeta): string | undefined {
  const f = r.fields.find((x) => x.type === "url");
  return f ? fieldText(f) || undefined : undefined;
}

export function primaryHost(r: RecordMeta): string | undefined {
  const f = r.fields.find((x) => x.type === "host");
  return f ? fieldText(f) || undefined : undefined;
}

export function passwordSecret(r: RecordMeta): SecretMeta | undefined {
  return r.secrets.find((s) => s.type === "password");
}

export function totpSecret(r: RecordMeta): SecretMeta | undefined {
  return r.secrets.find(isTotp);
}

export function subtitle(r: RecordMeta): string {
  return primaryLogin(r) ?? primaryHost(r) ?? hostOf(primaryUrl(r)) ?? recordType(r.type).label;
}

export function formatSize(bytes: number | null | undefined): string {
  if (!bytes && bytes !== 0) return "";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let v = bytes / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

export function hostOf(url: string | undefined): string | undefined {
  if (!url) return undefined;
  try {
    return new URL(url.includes("://") ? url : `https://${url}`).host || url;
  } catch {
    return url;
  }
}

// ---------------------------------------------------------------------------------------------
// Folders

export interface FolderNode extends FolderMeta {
  children: FolderNode[];
  depth: number;
}

export function buildFolderTree(folders: FolderMeta[]): FolderNode[] {
  const nodes = new Map<string, FolderNode>();
  for (const f of folders) nodes.set(f.uid, { ...f, children: [], depth: 0 });
  const roots: FolderNode[] = [];
  for (const node of nodes.values()) {
    const parent = node.parent ? nodes.get(node.parent) : undefined;
    if (parent) parent.children.push(node);
    else roots.push(node);
  }
  const sort = (list: FolderNode[], depth: number) => {
    list.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
    for (const n of list) {
      n.depth = depth;
      sort(n.children, depth + 1);
    }
  };
  sort(roots, 0);
  return roots;
}

/** Record uids in a folder and all of its subfolders. */
export function recordsUnder(node: FolderNode): Set<string> {
  const out = new Set<string>();
  const walk = (n: FolderNode) => {
    n.records.forEach((r) => out.add(r));
    n.children.forEach(walk);
  };
  walk(node);
  return out;
}

export function folderPaths(folders: FolderMeta[]): Map<string, string> {
  const byUid = new Map(folders.map((f) => [f.uid, f]));
  const pathOf = (f: FolderMeta, guard = 0): string => {
    const parent = f.parent ? byUid.get(f.parent) : undefined;
    return parent && guard < 32 ? `${pathOf(parent, guard + 1)} / ${f.name}` : f.name;
  };
  const recordPath = new Map<string, string>();
  for (const f of folders) {
    const p = pathOf(f);
    for (const r of f.records) if (!recordPath.has(r)) recordPath.set(r, p);
  }
  return recordPath;
}

/** The first folder each record lives in, by folder uid. */
export function recordFolders(folders: FolderMeta[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const f of folders) for (const r of f.records) if (!out.has(r)) out.set(r, f.uid);
  return out;
}

// ---------------------------------------------------------------------------------------------
// Search

export function searchText(r: RecordMeta, folderPath: string | undefined): string {
  return [r.title, recordType(r.type).label, folderPath ?? "", ...r.fields.map(fieldText)].join("\n").toLowerCase();
}

/** All tokens must match; titles that start with the query rank first. */
export function search(records: RecordMeta[], index: Map<string, string>, query: string): RecordMeta[] {
  const q = query.trim().toLowerCase();
  if (!q) return records;
  const tokens = q.split(/\s+/);
  const scored: { r: RecordMeta; score: number }[] = [];
  for (const r of records) {
    const hay = index.get(r.uid) ?? "";
    if (!tokens.every((t) => hay.includes(t))) continue;
    const title = r.title.toLowerCase();
    const score = title.startsWith(q) ? 0 : title.includes(q) ? 1 : tokens.every((t) => title.includes(t)) ? 2 : 3;
    scored.push({ r, score });
  }
  scored.sort((a, b) => a.score - b.score || a.r.title.localeCompare(b.r.title));
  return scored.map((s) => s.r);
}
