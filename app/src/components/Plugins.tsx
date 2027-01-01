import { FolderOpen, KeyRound, Monitor, Play, RefreshCw, SquareTerminal, Terminal, Timer } from "lucide-solid";
import { createEffect, createResource, createSignal, For, Match, onCleanup, onMount, Show, Switch, type Component } from "solid-js";
import { api, errorMessage } from "../lib/api";
import { actionLabel, paramDefaults } from "../lib/plugins";
import { toast } from "../lib/toast";
import type { PluginAction, PluginInfo, PluginList, PluginSetting, PluginStatus, Settings } from "../lib/types";
import { Modal } from "./Modal";
import { Option, Section } from "./SettingsDialog";

/** Asks for an action's parameters (e.g. minutes for a timed action). */
export function PluginParamsDialog(props: {
  action: PluginAction;
  onRun: (params: Record<string, unknown>) => void;
  onClose: () => void;
}) {
  const [values, setValues] = createSignal(paramDefaults(props.action));
  const set = (k: string, v: unknown) => setValues({ ...values(), [k]: v });
  const run = () => {
    props.onClose();
    props.onRun(values());
  };
  return (
    <Modal
      title={actionLabel(props.action)}
      width="420px"
      onClose={props.onClose}
      footer={
        <>
          <div class="flex-1" />
          <button class="btn-secondary h-8 px-3 text-[12.5px]" onClick={props.onClose}>
            Cancel
          </button>
          <button class="btn-primary h-8 px-3 text-[12.5px]" onClick={run}>
            Run
          </button>
        </>
      }
    >
      <form
        class="space-y-3 px-5 py-4 text-[13px]"
        onSubmit={(e) => {
          e.preventDefault();
          run();
        }}
      >
        <For each={props.action.params}>
          {(p, i) => (
            <Switch>
              <Match when={p.type === "bool"}>
                <label class="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={!!values()[p.name]}
                    onChange={(e) => set(p.name, e.currentTarget.checked)}
                  />
                  {p.label}
                </label>
              </Match>
              <Match when={true}>
                <label class="block">
                  <span class="label">{p.label}</span>
                  <input
                    ref={(el) => i() === 0 && setTimeout(() => el.select())}
                    class="input mt-1 h-9"
                    type={p.type === "int" ? "number" : "text"}
                    value={String(values()[p.name] ?? "")}
                    onInput={(e) =>
                      set(p.name, p.type === "int" ? Number(e.currentTarget.value) : e.currentTarget.value)
                    }
                  />
                </label>
              </Match>
            </Switch>
          )}
        </For>
        <button type="submit" class="hidden" />
      </form>
    </Modal>
  );
}

const ICONS: Record<string, Component<{ size?: number }>> = {
  monitor: Monitor,
  terminal: Terminal,
  "square-terminal": SquareTerminal,
  "key-round": KeyRound,
  timer: Timer,
};

/** Up to three plugin actions as buttons, the default action first. */
export function PluginActionButtons(props: { uid: string; refresh?: number; onRun: (a: PluginAction) => void }) {
  const [actions] = createResource(
    () => [props.uid, props.refresh ?? 0] as const,
    ([uid]) => api.pluginActions(uid).catch(() => [] as PluginAction[]),
  );
  return (
    <For each={(actions.latest ?? []).slice(0, 3)}>
      {(a) => {
        const Icon = ICONS[a.icon ?? ""] ?? Play;
        return (
          <button
            class="flex h-6 shrink-0 items-center gap-1 rounded border border-zinc-200 px-2 text-[11.5px] text-zinc-700 hover:bg-zinc-100 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
            classList={{ "border-accent-500/60": a.pinned }}
            title={actionLabel(a) + (a.pinned ? " (default)" : "")}
            onClick={() => props.onRun(a)}
          >
            <Icon size={12} />
            <span class="max-w-48 truncate">{a.target ? `${a.label} · ${a.target}` : a.label}</span>
          </button>
        );
      }}
    </For>
  );
}

const STATUS: Record<PluginStatus, { label: string; tone: string }> = {
  builtin: { label: "On", tone: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300" },
  off: { label: "Off", tone: "bg-zinc-200 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400" },
  enabled: { label: "Enabled", tone: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300" },
  disabled: { label: "Scripts off", tone: "bg-zinc-200 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400" },
  changed: { label: "Changed", tone: "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300" },
  "needs-approval": { label: "Not approved", tone: "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300" },
  unsupported: { label: "Unsupported", tone: "bg-red-100 text-red-700 dark:bg-red-950 dark:text-red-300" },
};

/** Plugins, their approval, the plugins' own tabs and the activity log (SPEC §7). */
export function PluginsDialog(props: { settings: Settings; onSettingsChanged: (s: Settings) => void; onClose: () => void }) {
  /** "plugins", "activity" or "plugin:<id>". */
  const [tab, setTab] = createSignal("plugins");
  const [list, setList] = createSignal<PluginList>();
  const [busy, setBusy] = createSignal(false);

  const apply = async (p: Promise<PluginList>) => {
    setBusy(true);
    try {
      setList(await p);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  onMount(() => void apply(api.pluginsList()));

  // Each plugin that declares a tab gets one while it is on.
  const tabPlugins = () => (list()?.plugins ?? []).filter((p) => p.tab && (p.status === "builtin" || p.status === "enabled"));
  const tabs = (): [string, string][] => [
    ["plugins", "Plugins"],
    ...tabPlugins().map((p): [string, string] => [`plugin:${p.id}`, p.tab!.label]),
    ["activity", "Activity"],
  ];
  const tabPlugin = () => tabPlugins().find((p) => `plugin:${p.id}` === tab());
  createEffect(() => {
    if (tab().startsWith("plugin:") && list() && !tabPlugin()) setTab("plugins");
  });

  const saveSetting = async <K extends keyof Settings>(k: K, v: Settings[K]) => {
    try {
      props.onSettingsChanged(await api.setSettings({ ...props.settings, [k]: v }));
      if (k === "trusted_scripts") await apply(api.pluginsList());
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  return (
    <Modal
      title="Plugins"
      width="680px"
      onClose={props.onClose}
      footer={
        <>
          <div class="flex-1" />
          <button class="btn-primary h-8 px-3 text-[12.5px]" onClick={props.onClose}>
            Done
          </button>
        </>
      }
    >
      <div class="flex gap-1 border-b border-zinc-200 px-5 pt-2 text-[12.5px] dark:border-zinc-800">
        <For each={tabs()}>
          {([id, label]) => (
            <button
              class="-mb-px border-b-2 px-3 py-2"
              classList={{
                "border-accent-500 font-medium": tab() === id,
                "border-transparent text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200": tab() !== id,
              }}
              onClick={() => setTab(id)}
            >
              {label}
            </button>
          )}
        </For>
      </div>

      <div class="min-h-80 px-5 py-4 text-[13px]">
        <Switch>
          <Match when={tab() === "plugins"}>
            <div class="space-y-5">
              <Section title="Your scripts">
                <Option
                  label="Allow trusted scripts"
                  hint="Runs plugins from your plugin folder that you approved. Each change to a script needs a new approval."
                >
                  <input
                    type="checkbox"
                    class="h-4 w-4"
                    checked={props.settings.trusted_scripts}
                    onChange={(e) => void saveSetting("trusted_scripts", e.currentTarget.checked)}
                  />
                </Option>
                <div class="flex items-center gap-2 text-[12px] text-zinc-500">
                  <span class="selectable min-w-0 flex-1 truncate font-mono" title={list()?.folder ?? ""}>
                    {list()?.folder}
                  </span>
                  <button class="btn-ghost h-7 px-2 text-[12px]" onClick={() => api.pluginsOpenFolder().catch((e) => toast(errorMessage(e), "error"))}>
                    <FolderOpen size={13} /> Open folder
                  </button>
                  <button class="btn-ghost h-7 px-2 text-[12px]" disabled={busy()} onClick={() => void apply(api.pluginsReload())}>
                    <RefreshCw size={13} class={busy() ? "animate-spin" : ""} /> Reload
                  </button>
                </div>
              </Section>

              <Section title="Installed">
                <p class="-mt-1 text-[12px] text-zinc-500">Built-in plugins are off until you turn them on.</p>
                <div class="divide-y divide-zinc-200 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
                  <For each={list()?.plugins ?? []}>
                    {(p) => (
                      <PluginRow
                        plugin={p}
                        onToggle={(on) => void apply(api.pluginSetEnabled(p.id, on))}
                        onApprove={() => void apply(api.pluginApprove(p.id))}
                        onRevoke={() => void apply(api.pluginRevoke(p.id))}
                      />
                    )}
                  </For>
                </div>
                <For each={list()?.errors ?? []}>
                  {(e) => <p class="text-[12px] text-red-600 dark:text-red-400">{e}</p>}
                </For>
              </Section>
            </div>
          </Match>

          <Match when={tabPlugin()}>
            {(p) => <PluginTab plugin={p()} onSet={(key, value) => void apply(api.pluginSettingSet(p().id, key, value))} />}
          </Match>

          <Match when={tab() === "activity"}>
            <ActivityTab />
          </Match>
        </Switch>
      </div>
    </Modal>
  );
}

function PluginRow(props: {
  plugin: PluginInfo;
  onToggle: (on: boolean) => void;
  onApprove: () => void;
  onRevoke: () => void;
}) {
  const p = () => props.plugin;
  const status = () => STATUS[p().status] ?? STATUS.unsupported;
  const scripted = () => !p().builtin;
  return (
    <div class="space-y-1.5 px-3 py-2.5">
      <div class="flex items-center gap-2">
        <span class="font-medium">{p().name}</span>
        <span class="text-[11.5px] text-zinc-500">
          {p().version} · {p().builtin ? "built in" : p().runtime}
        </span>
        <span class={`rounded px-1.5 py-0.5 text-[10.5px] font-medium ${status().tone}`}>{status().label}</span>
        <div class="flex-1" />
        <Show when={p().builtin}>
          <button
            class={`h-7 px-2.5 text-[12px] ${p().status === "builtin" ? "btn-ghost" : "btn-secondary"}`}
            onClick={() => props.onToggle(p().status !== "builtin")}
          >
            {p().status === "builtin" ? "Turn off" : "Turn on"}
          </button>
        </Show>
        <Show when={scripted() && p().runtime === "process"}>
          <Show
            when={p().status === "enabled" || p().status === "disabled"}
            fallback={
              <button class="btn-secondary h-7 px-2.5 text-[12px]" onClick={props.onApprove}>
                Approve
              </button>
            }
          >
            <button class="btn-ghost h-7 px-2.5 text-[12px]" onClick={props.onRevoke}>
              Revoke
            </button>
          </Show>
        </Show>
      </div>
      <Show when={p().description}>
        <p class="text-[12px] text-zinc-500">{p().description}</p>
      </Show>
      <p class="text-[11.5px] text-zinc-500">Actions: {p().actions.join(", ") || "none"}</p>
      <Show when={scripted()}>
        <p class="text-[11.5px] text-zinc-500">
          Receives:{" "}
          <span class={p().permissions.fields.length ? "text-amber-700 dark:text-amber-400" : ""}>
            public entry fields{p().permissions.fields.length ? `, ${p().permissions.fields.join(", ")}` : ""}
          </span>
        </p>
        <Show when={p().service}>
          <p class="text-[11.5px] text-zinc-500">
            Runs in the background while the vault is unlocked.
            <Show when={p().feed}>
              {(f) => (
                <span class="text-amber-700 dark:text-amber-400">
                  {" "}
                  Gets these fields of every entry
                  {f().has_fields.length ? ` with ${f().has_fields.join(", ")}` : ""}
                  {f().record_types.length ? ` of type ${f().record_types.join(", ")}` : ""}
                  {f().when_setting ? " (while its option is on)" : ""} when it starts.
                </span>
              )}
            </Show>
          </p>
        </Show>
        <p class="truncate font-mono text-[10.5px] text-zinc-400" title={p().hash ?? ""}>
          {p().dir} · sha256 {p().hash?.slice(0, 16)}…
        </p>
      </Show>
    </div>
  );
}

/** A plugin's own tab: the options its manifest declares, then (services) its live status. */
function PluginTab(props: { plugin: PluginInfo; onSet: (key: string, value: unknown) => void }) {
  return (
    <div class="space-y-5">
      <Show when={props.plugin.settings.length}>
        <Section title="Options">
          <For each={props.plugin.settings}>{(s) => <PluginOption setting={s} onSet={(v) => props.onSet(s.id, v)} />}</For>
        </Section>
      </Show>
      <Show when={props.plugin.service}>
        <ServicePanel plugin={props.plugin} />
      </Show>
    </div>
  );
}

function PluginOption(props: { setting: PluginSetting; onSet: (value: unknown) => void }) {
  const s = () => props.setting;
  return (
    <Option label={s().label} hint={s().hint ?? ""}>
      <Switch>
        <Match when={s().type === "bool"}>
          <input type="checkbox" class="h-4 w-4" checked={s().value === true} onChange={(e) => props.onSet(e.currentTarget.checked)} />
        </Match>
        <Match when={s().type === "number"}>
          <input
            type="number"
            class="input h-8 w-24 text-[12.5px]"
            value={String(s().value ?? 0)}
            onChange={(e) => {
              const n = Number(e.currentTarget.value);
              if (Number.isFinite(n)) props.onSet(n);
            }}
          />
        </Match>
        <Match when={s().type === "string"}>
          <input
            type="text"
            class="input h-8 w-56 text-[12.5px]"
            value={String(s().value ?? "")}
            onChange={(e) => props.onSet(e.currentTarget.value)}
          />
        </Match>
      </Switch>
    </Option>
  );
}

const TONE = { ok: "bg-emerald-500", warning: "bg-amber-500", error: "bg-red-500" } as const;

/** Live status a service plugin reports, and the buttons its manifest declares. */
function ServicePanel(props: { plugin: PluginInfo }) {
  const id = () => props.plugin.id;
  const [status, { refetch, mutate }] = createResource(id, (pid) => api.pluginStatus(pid));
  const [busy, setBusy] = createSignal(false);
  const timer = setInterval(() => void refetch(), 2000);
  onCleanup(() => clearInterval(timer));

  const restart = async () => {
    setBusy(true);
    try {
      mutate(await api.pluginRestart(id()));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  const command = async (c: string) => {
    try {
      const res = await api.pluginCommand(id(), c);
      if (res.message) toast(res.message, "success");
      void refetch();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const st = () => status()?.status;
  const tone = () => (status()?.running ? TONE[st()?.state ?? "ok"] : "bg-zinc-400");

  return (
    <div class="space-y-5">
      <Section title="Status">
        <div class="flex items-center gap-2 text-[12.5px]">
          <span class={`h-2 w-2 shrink-0 rounded-full ${tone()}`} />
          <span class="font-medium">{status()?.running ? (st()?.label ?? "Running") : "Not running"}</span>
          <span class="selectable min-w-0 truncate font-mono text-[11.5px] text-zinc-500">{st()?.detail}</span>
        </div>
        <Show when={st()?.message ?? status()?.reason}>
          {(m) => (
            <p class="selectable rounded-md bg-amber-50 px-3 py-2 text-[12px] leading-relaxed text-amber-800 dark:bg-amber-950/60 dark:text-amber-300">
              {m()}
            </p>
          )}
        </Show>
        <Show when={st()?.note}>
          <p class="text-[12px] leading-relaxed text-zinc-500">{st()?.note}</p>
        </Show>
      </Section>

      <Show when={st()?.items}>
        <Section title={st()?.items_title ?? "Items"}>
          <div class="divide-y divide-zinc-200 rounded-md border border-zinc-200 dark:divide-zinc-800 dark:border-zinc-800">
            <For each={st()?.items ?? []} fallback={<p class="px-3 py-3 text-[12px] text-zinc-500">{st()?.empty ?? "None"}</p>}>
              {(it) => (
                <div class="flex items-center gap-3 px-3 py-2 text-[12.5px]">
                  <div class="min-w-0 flex-1">
                    <div class="truncate">{it.title}</div>
                    <Show when={it.detail}>
                      <div class="selectable truncate font-mono text-[10.5px] text-zinc-500" title={it.detail}>
                        {it.detail}
                      </div>
                    </Show>
                  </div>
                  <span class="shrink-0 text-[11.5px] text-zinc-500">{it.note}</span>
                </div>
              )}
            </For>
          </div>
        </Section>
      </Show>
      <For each={st()?.errors ?? []}>{(e) => <p class="text-[12px] text-red-600 dark:text-red-400">{e}</p>}</For>

      <div class="flex flex-wrap gap-2">
        <button class="btn-secondary h-8 px-3 text-[12.5px]" disabled={busy()} onClick={restart}>
          <RefreshCw size={13} class={busy() ? "animate-spin" : ""} /> Restart
        </button>
        <For each={props.plugin.tab?.buttons ?? []}>
          {(b) => (
            <button class="btn-ghost h-8 px-3 text-[12.5px]" disabled={!status()?.running} onClick={() => void command(b.command)}>
              {b.label}
            </button>
          )}
        </For>
      </div>
    </div>
  );
}

function ActivityTab() {
  const [log] = createResource(() => api.activityLog(300));
  return (
    <div class="space-y-2">
      <p class="text-[12px] text-zinc-500">Which plugin received which fields. Values are never logged.</p>
      <div class="max-h-96 overflow-y-auto rounded-md border border-zinc-200 text-[12px] dark:border-zinc-800">
        <For each={log() ?? []} fallback={<p class="px-3 py-3 text-zinc-500">No plugin has run yet.</p>}>
          {(a) => (
            <div class="grid grid-cols-[9.5rem_1fr_auto] gap-3 border-b border-zinc-100 px-3 py-1.5 last:border-0 dark:border-zinc-800/70">
              <span class="tabular-nums text-zinc-500">{new Date(a.time * 1000).toLocaleString()}</span>
              <span class="min-w-0 truncate">
                <span class="font-medium">{a.plugin}</span>/{a.action} · {a.title || a.record}
                {a.target ? ` → ${a.target}` : ""}
                {a.fields.length ? <span class="text-zinc-500"> · {a.fields.join(", ")}</span> : null}
              </span>
              <span class={a.outcome === "ok" ? "text-emerald-600" : "text-red-500"} title={a.outcome}>
                {a.outcome === "ok" ? "ok" : "failed"}
              </span>
            </div>
          )}
        </For>
      </div>
    </div>
  );
}
