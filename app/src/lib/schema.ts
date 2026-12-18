import { api } from "./api";
import type { EditField, FieldTypeInfo, Schema } from "./types";

let cached: Promise<Schema> | undefined;

/** Record-type schemas from the vault; loaded once per unlock. */
export function loadSchema(): Promise<Schema> {
  cached ??= api.recordTypes().catch((e) => {
    cached = undefined;
    throw e;
  });
  return cached;
}

export function resetSchema() {
  cached = undefined;
}

export function fieldInfo(schema: Schema, type: string): FieldTypeInfo {
  return schema.field_types[type] ?? { kind: "string" };
}

/** Field types whose values are secrets and are masked in the editor. */
export const SECRET_TYPES = new Set(["password", "secret", "pinCode", "oneTimeCode", "otp", "note", "keyPair", "securityQuestion"]);
export const SECRET_ELEMENTS = new Set(["privateKey", "cardSecurityCode", "pinCode", "answer", "accountNumber", "cardNumber"]);
export const MULTILINE_TYPES = new Set(["multiline", "note", "secret"]);

/** Builds an empty field list for a record type. */
export function emptyFields(schema: Schema, typeName: string): EditField[] {
  const rt = schema.record_types.find((t) => t.name === typeName);
  return (rt?.fields ?? []).map((f) => ({ type: f.type, label: f.label ?? null, values: [] }));
}

/**
 * Switches a record to another type: values move to the matching field of the new layout;
 * anything that does not fit is kept as a custom field so nothing is lost.
 */
export function convertFields(schema: Schema, typeName: string, fields: EditField[], custom: EditField[]) {
  const next = emptyFields(schema, typeName);
  const leftovers: EditField[] = [];
  const pool = fields.filter((f) => f.values.some(hasValue));
  for (const f of pool) {
    const target = next.find((n) => n.type === f.type && (n.label ?? "") === (f.label ?? "") && n.values.length === 0);
    if (target) target.values = f.values;
    else leftovers.push(f);
  }
  return { fields: next, custom: [...custom, ...leftovers] };
}

export function hasValue(v: unknown): boolean {
  if (v === null || v === undefined || v === "") return false;
  if (typeof v === "object") return Object.values(v as object).some((x) => x !== "" && x !== null && x !== undefined);
  return true;
}

/** Accepts an otpauth:// link or a bare base32 secret and returns an otpauth:// link. */
export function normalizeTotp(input: string): string {
  const v = input.trim();
  if (!v || v.toLowerCase().startsWith("otpauth://")) return v;
  const secret = v.replace(/[\s-]/g, "").toUpperCase();
  if (/^[A-Z2-7]+=*$/.test(secret)) return `otpauth://totp/?secret=${secret}`;
  return v;
}
