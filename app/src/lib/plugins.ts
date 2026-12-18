import { api, errorMessage } from "./api";
import { toast } from "./toast";
import type { PluginAction } from "./types";

/** Menu label: "Connect with Remote Desktop (10.0.0.5)". */
export function actionLabel(a: PluginAction): string {
  return a.target ? `${a.label} (${a.target})` : a.label;
}

export function paramDefaults(a: PluginAction): Record<string, unknown> {
  return Object.fromEntries(a.params.map((p) => [p.name, p.default ?? (p.type === "bool" ? false : p.type === "int" ? 0 : "")]));
}

/** Runs a plugin action and reports its message. Returns false when it failed. */
export async function runPluginAction(uid: string, a: PluginAction, params?: Record<string, unknown>): Promise<boolean> {
  try {
    const res = await api.pluginRun(uid, a.plugin, a.action, a.target, params);
    if (res?.message) toast(res.message, "success");
    return true;
  } catch (e) {
    toast(errorMessage(e), "error", 6000);
    return false;
  }
}

/** One menu entry per reference, for the "default action" picker. */
export function uniqueActions(actions: PluginAction[]): PluginAction[] {
  const seen = new Set<string>();
  return actions.filter((a) => !seen.has(a.reference) && seen.add(a.reference));
}
