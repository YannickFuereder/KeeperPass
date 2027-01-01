import { Keyboard, KeyRound, Lock, Search, ShieldAlert } from "lucide-solid";
import { createEffect, createMemo, createSignal, For, on, onCleanup, onMount, Show } from "solid-js";
import { api, errorMessage, events } from "../lib/api";
import {
  DEFAULT_ACTION_FIELD,
  folderPaths,
  metaValue,
  passwordSecret,
  primaryLogin,
  primaryUrl,
  recordType,
  search,
  searchText,
  subtitle,
  totpSecret,
  VPN_FIELD,
} from "../lib/records";
import { actionLabel as pluginLabel, paramDefaults } from "../lib/plugins";
import type { PluginAction, QuickContext, RecordMeta, Settings, TotpCode, VaultTree } from "../lib/types";

const MAX_ROWS = 50;
const STALE_MS = 60_000;

type Action = { id: string; label: string; key?: string; run: (r: RecordMeta) => Promise<unknown> };

/** Spotlight-style popup (SPEC §6.5). Runs in its own window, opened by a global hotkey. */
export function QuickSearch() {
  const [ctx, setCtx] = createSignal<QuickContext>({ mode: "search" });
  const [tree, setTree] = createSignal<VaultTree>();
  const [locked, setLocked] = createSignal(false);
  const [settings, setSettings] = createSignal<Settings>();
  const [query, setQuery] = createSignal("");
  const [index, setIndex] = createSignal(0);
  const [actionsOpen, setActionsOpen] = createSignal(false);
  const [actionIndex, setActionIndex] = createSignal(0);
  const [message, setMessage] = createSignal<string>();
  const [pluginActions, setPluginActions] = createSignal<PluginAction[]>([]);
  let loadedAt = 0;
  let input!: HTMLInputElement;

  const load = async (force = false) => {
    try {
      const state = await api.getState();
      setSettings(state.settings);
      if (state.phase !== "unlocked") {
        setLocked(true);
        setTree();
        return;
      }
      setLocked(false);
      if (force || !tree() || Date.now() - loadedAt > STALE_MS) {
        setTree(await api.tree());
        loadedAt = Date.now();
      }
    } catch (e) {
      setMessage(errorMessage(e));
    }
  };

  const open = (c: QuickContext) => {
    setCtx(c);
    setQuery("");
    setIndex(0);
    setActionsOpen(false);
    setMessage();
    void load();
    setTimeout(() => input?.focus());
  };

  onMount(() => {
    void api.quickContext().then((c) => open(c ?? { mode: "search" }));
    const listeners = [
      events.onQuickOpen(open),
      events.onVaultChanged(() => void load(true)),
      events.onLocked(() => {
        setLocked(true);
        setTree();
      }),
    ];
    const key = (e: KeyboardEvent) => onKey(e);
    window.addEventListener("keydown", key);
    onCleanup(() => {
      listeners.forEach((p) => void p.then((off) => off()));
      window.removeEventListener("keydown", key);
    });
  });

  const records = createMemo(() => tree()?.records ?? []);
  const paths = createMemo(() => folderPaths(tree()?.folders ?? []));
  const searchIndex = createMemo(() => new Map(records().map((r) => [r.uid, searchText(r, paths().get(r.uid))])));

  const results = createMemo(() => {
    const c = ctx();
    if (!query().trim() && c.mode === "autotype") {
      const set = new Set(c.candidates ?? []);
      return records().filter((r) => set.has(r.uid));
    }
    if (!query().trim()) return [];
    return search(records(), searchIndex(), query()).slice(0, MAX_ROWS);
  });
  createEffect(on(results, () => setIndex(0), { defer: true }));

  const current = () => results()[index()];
  const autotypeMode = () => ctx().mode === "autotype";

  const finish = async (p: Promise<unknown>) => {
    try {
      await p;
      void api.quickHide();
    } catch (e) {
      setMessage(errorMessage(e));
    }
  };

  const actions = (r: RecordMeta): Action[] => [
    { id: "autotype", label: "Auto-Type", key: "Enter", run: (x) => api.quickAutotype(x.uid) },
    {
      id: "copy-password",
      label: "Copy password",
      key: "Ctrl+C",
      run: (x) => (passwordSecret(x) ? api.copySecret(x.uid, passwordSecret(x)!.ref) : Promise.reject(new Error("No password."))),
    },
    {
      id: "copy-username",
      label: "Copy user name",
      key: "Ctrl+B",
      run: (x) => (primaryLogin(x) ? api.copyText(primaryLogin(x)!) : Promise.reject(new Error("No user name."))),
    },
    ...(totpSecret(r)
      ? [{ id: "copy-code", label: "Copy one-time code", key: "Ctrl+T", run: (x: RecordMeta) => api.copyTotp(x.uid, totpSecret(x)!.ref) }]
      : []),
    ...(primaryUrl(r)
      ? [
          {
            id: "open-url",
            label: "Open URL",
            key: "Ctrl+U",
            run: (x: RecordMeta) => api.openEntryUrl(x.uid),
          },
        ]
      : []),
    ...pluginActions().map((a) => ({
      id: `plugin:${a.reference}:${a.target ?? ""}`,
      label: pluginLabel(a),
      key: a.pinned ? "Default" : undefined,
      run: (x: RecordMeta) => api.pluginRun(x.uid, a.plugin, a.action, a.target, paramDefaults(a)),
    })),
  ];

  // Plugin actions of the selected entry, for the Tab list.
  createEffect(
    on(current, (r) => {
      setPluginActions([]);
      if (!r) return;
      api.pluginActions(r.uid).then(
        (list) => current()?.uid === r.uid && setPluginActions(list),
        () => {},
      );
    }),
  );

  // An entry's default action (keeperpass:default-action, e.g. "plugin:rdp/connect") wins over the Enter setting.
  const pinnedOf = (r: RecordMeta) => {
    const v = metaValue(r, DEFAULT_ACTION_FIELD);
    return v?.startsWith("plugin:") ? v : undefined;
  };

  const runPinned = async (r: RecordMeta, reference: string) => {
    const known = current()?.uid === r.uid ? pluginActions() : [];
    const list = known.some((a) => a.reference === reference) ? known : await api.pluginActions(r.uid);
    const a = list.find((x) => x.reference === reference);
    if (!a) throw new Error("This entry's default action is not available. Is its plugin turned on?");
    return api.pluginRun(r.uid, a.plugin, a.action, a.target, paramDefaults(a));
  };

  const enterLabel = () => {
    if (autotypeMode()) return "Auto-Type";
    const r = current();
    const pin = r && pinnedOf(r);
    if (!pin) return actionLabel(settings()?.quick_action);
    return pluginActions().find((a) => a.reference === pin)?.label ?? "Default action";
  };

  const runDefault = (r: RecordMeta) => {
    const pin = !autotypeMode() && pinnedOf(r);
    if (pin) return void finish(runPinned(r, pin));
    const id = autotypeMode() ? "autotype" : (settings()?.quick_action ?? "autotype");
    const a = actions(r).find((x) => x.id === id) ?? actions(r)[0];
    void finish(a.run(r));
  };

  const unlock = async () => {
    setMessage();
    try {
      const step = await api.unlock();
      if (step.state === "connected") await load(true);
      else void api.quickShowMain();
    } catch (e) {
      setMessage(errorMessage(e));
    }
  };

  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape") {
      e.preventDefault();
      if (actionsOpen()) setActionsOpen(false);
      else void api.quickHide();
      return;
    }
    if (locked()) {
      if (e.key === "Enter") void unlock();
      return;
    }
    const r = current();
    const list = results();
    if (actionsOpen() && r) {
      const acts = actions(r);
      if (e.key === "ArrowDown") setActionIndex((i) => Math.min(acts.length - 1, i + 1));
      else if (e.key === "ArrowUp") setActionIndex((i) => Math.max(0, i - 1));
      else if (e.key === "Enter") void finish(acts[actionIndex()].run(r));
      else if (e.key === "Tab") setActionsOpen(false);
      else return;
      e.preventDefault();
      return;
    }
    if (e.key === "ArrowDown") setIndex((i) => Math.min(list.length - 1, i + 1));
    else if (e.key === "ArrowUp") setIndex((i) => Math.max(0, i - 1));
    else if (e.key === "PageDown") setIndex((i) => Math.min(list.length - 1, i + 8));
    else if (e.key === "PageUp") setIndex((i) => Math.max(0, i - 8));
    else if (e.key === "Enter" && r) runDefault(r);
    else if (e.key === "Tab" && r) {
      setActionIndex(0);
      setActionsOpen(true);
    } else if (e.ctrlKey && r && !(e.key.toLowerCase() === "c" && input.selectionStart !== input.selectionEnd)) {
      const id = { c: "copy-password", b: "copy-username", t: "copy-code", u: "open-url", v: "autotype" }[e.key.toLowerCase()];
      const a = id && actions(r).find((x) => x.id === id);
      if (!a) return;
      void finish(a.run(r));
    } else return;
    e.preventDefault();
  };

  return (
    <div class="relative flex h-full flex-col overflow-hidden border border-zinc-300 bg-white text-[13px] dark:border-zinc-700 dark:bg-zinc-950">
      <div class="flex h-14 shrink-0 items-center gap-3 border-b border-zinc-200 px-4 dark:border-zinc-800">
        <Show when={autotypeMode()} fallback={<Search size={18} class="text-zinc-400" />}>
          <Keyboard size={18} class="text-accent-500" />
        </Show>
        <input
          ref={input}
          class="h-full min-w-0 flex-1 bg-transparent text-[16px] outline-none placeholder:text-zinc-400"
          placeholder={autotypeMode() ? "Search for the entry to type…" : "Search KeeperPass"}
          spellcheck={false}
          value={query()}
          disabled={locked()}
          onInput={(e) => setQuery(e.currentTarget.value)}
        />
        <span class="kbd">Esc</span>
      </div>

      <Show when={autotypeMode()}>
        <div class="truncate border-b border-zinc-200 bg-zinc-50 px-4 py-1.5 text-[12px] text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900">
          Auto-Type into: <span class="text-zinc-700 dark:text-zinc-300">{ctx().window_title || "(untitled window)"}</span>
          {(ctx().candidates?.length ?? 0) === 0 ? " · no matching entry, search for one" : ""}
        </div>
      </Show>

      <div class="min-h-0 flex-1 overflow-y-auto p-1.5">
        <Show
          when={!locked()}
          fallback={
            <div class="flex h-full flex-col items-center justify-center gap-3 text-zinc-500">
              <Lock size={26} />
              <span>KeeperPass is locked</span>
              <button class="btn-primary h-8 px-3 text-[12.5px]" onClick={unlock}>
                Unlock with Windows Hello
              </button>
            </div>
          }
        >
          <For
            each={results()}
            fallback={
              <p class="px-3 py-8 text-center text-[12.5px] text-zinc-500">
                {query().trim() ? "No entries found" : "Type to search your vault"}
              </p>
            }
          >
            {(r, i) => (
              <Row
                record={r}
                path={paths().get(r.uid)}
                active={i() === index()}
                onHover={() => !actionsOpen() && setIndex(i())}
                onClick={() => runDefault(r)}
              />
            )}
          </For>
        </Show>
      </div>

      <Show when={actionsOpen() && current()}>
        {(r) => (
          <div class="absolute bottom-10 right-3 z-10 max-h-72 w-80 overflow-y-auto rounded-lg border border-zinc-200 bg-white p-1 shadow-xl dark:border-zinc-700 dark:bg-zinc-900">
            <For each={actions(r())}>
              {(a, i) => (
                <button
                  class="flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-left"
                  classList={{ "bg-accent-600 text-white": i() === actionIndex() }}
                  onMouseEnter={() => setActionIndex(i())}
                  onClick={() => void finish(a.run(r()))}
                >
                  <span>{a.label}</span>
                  <span class="text-[11px] opacity-60">{a.key}</span>
                </button>
              )}
            </For>
          </div>
        )}
      </Show>

      <div class="flex h-8 shrink-0 items-center gap-4 border-t border-zinc-200 px-4 text-[11.5px] text-zinc-500 dark:border-zinc-800">
        <Show when={message()} fallback={
          <>
            <span><span class="kbd">Enter</span> {enterLabel()}</span>
            <Show when={current() && metaValue(current()!, VPN_FIELD)}>
              {(vpn) => (
                <span class="flex items-center gap-1 text-amber-600 dark:text-amber-400">
                  <ShieldAlert size={13} /> Needs VPN: {vpn()}
                </span>
              )}
            </Show>
            <span><span class="kbd">Tab</span> Actions</span>
            <span><span class="kbd">Ctrl C</span> Password</span>
            <span><span class="kbd">Ctrl B</span> User</span>
          </>
        }>
          <span class="text-red-500">{message()}</span>
        </Show>
        <button class="ml-auto hover:text-zinc-800 dark:hover:text-zinc-200" onClick={() => void api.quickShowMain()}>
          Open KeeperPass
        </button>
      </div>
    </div>
  );
}

function actionLabel(id?: string) {
  return id === "copy-password" ? "Copy password" : id === "open-url" ? "Open URL" : "Auto-Type";
}

function Row(props: { record: RecordMeta; path?: string; active: boolean; onHover: () => void; onClick: () => void }) {
  let el!: HTMLDivElement;
  createEffect(() => props.active && el?.scrollIntoView({ block: "nearest" }));
  const type = () => recordType(props.record.type);
  return (
    <div
      ref={el}
      class="flex h-12 cursor-default items-center gap-3 rounded-md px-3"
      classList={{ "bg-accent-600 text-white": props.active }}
      onMouseMove={props.onHover}
      onClick={props.onClick}
    >
      {(() => {
        const Icon = type().icon;
        return <Icon size={18} class={`shrink-0 ${props.active ? "" : "text-zinc-400"}`} />;
      })()}
      <div class="min-w-0 flex-1">
        <div class="truncate font-medium">{props.record.title || "(untitled)"}</div>
        <div class={`truncate text-[11.5px] ${props.active ? "text-white/75" : "text-zinc-500"}`}>
          {subtitle(props.record)}
          {props.path ? ` · ${props.path}` : ""}
        </div>
      </div>
      <Show when={metaValue(props.record, VPN_FIELD)}>
        {(vpn) => (
          <span
            class={`flex max-w-40 shrink-0 items-center gap-1 truncate rounded px-1.5 py-0.5 text-[11px] ${props.active ? "bg-white/20" : "bg-amber-100 text-amber-700 dark:bg-amber-500/15 dark:text-amber-400"}`}
            title={`Needs VPN: ${vpn()}`}
          >
            <ShieldAlert size={12} class="shrink-0" />
            <span class="truncate">{vpn()}</span>
          </span>
        )}
      </Show>
      <Show when={props.active && totpSecret(props.record)}>
        {(s) => <Totp uid={props.record.uid} reference={s().ref} />}
      </Show>
      <Show when={!totpSecret(props.record) && passwordSecret(props.record)}>
        <KeyRound size={14} class={props.active ? "opacity-70" : "text-zinc-400"} />
      </Show>
    </div>
  );
}

function Totp(props: { uid: string; reference: string }) {
  const [code, setCode] = createSignal<TotpCode & { at: number }>();
  const [now, setNow] = createSignal(Date.now());
  const load = () => api.totpCode(props.uid, props.reference).then((c) => setCode({ ...c, at: Date.now() }), () => {});
  createEffect(on(() => props.uid, load));
  onMount(() => {
    const t = setInterval(() => {
      setNow(Date.now());
      const c = code();
      if (c && c.period - c.elapsed - (Date.now() - c.at) / 1000 <= 0) void load();
    }, 500);
    onCleanup(() => clearInterval(t));
  });
  const left = () => {
    const c = code();
    return c ? Math.max(0, c.period - c.elapsed - (now() - c.at) / 1000) : 0;
  };
  return (
    <Show when={code()}>
      {(c) => (
        <span class="flex items-center gap-2 font-mono text-[14px] tracking-wider">
          {c().code}
          <span
            class="h-3.5 w-3.5 rounded-full"
            style={{ background: `conic-gradient(#fff ${(left() / c().period) * 100}%, rgba(255,255,255,.25) 0)` }}
          />
        </span>
      )}
    </Show>
  );
}
