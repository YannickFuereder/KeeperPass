import { openUrl } from "@tauri-apps/plugin-opener";
import { Dices, LoaderCircle, Plus, Puzzle, RefreshCw, Search, Settings as SettingsIcon, X } from "lucide-solid";
import { createMemo, createSignal, onCleanup, onMount, Show } from "solid-js";
import { listen } from "@tauri-apps/api/event";
import { api, errorMessage, events } from "../lib/api";
import {
  buildFolderTree,
  folderPaths,
  passwordSecret,
  primaryLogin,
  primaryUrl,
  recordFolders,
  recordsUnder,
  search,
  searchText,
  totpSecret,
  type FolderNode,
} from "../lib/records";
import { toast } from "../lib/toast";
import type { PluginAction, RecordMeta, Settings, VaultTree } from "../lib/types";
import { runPluginAction } from "../lib/plugins";
import { PluginActionButtons, PluginParamsDialog, PluginsDialog } from "../components/Plugins";
import { SettingsDialog } from "../components/SettingsDialog";
import { TitleBar } from "../components/TitleBar";
import { FolderTree } from "../components/FolderTree";
import { EntryTable, type EntryAction } from "../components/EntryTable";
import { RecordDetail } from "../components/RecordDetail";
import { EntryEditor } from "../components/EntryEditor";
import { GeneratorDialog } from "../components/Generator";
import { ContextMenu, type MenuItem } from "../components/ContextMenu";
import { ConfirmDialog, FolderPickerDialog, InputDialog, type FolderChoice } from "../components/Modal";
import { editable } from "../components/EntryTable";
import { resetSchema } from "../lib/schema";

const listenAvailable = (fn: (version: string) => void) =>
  listen<{ version: string }>("update-available", (e) => fn(e.payload.version));

const AUTO_SYNC_MS = 5 * 60_000;
const FOCUS_SYNC_MS = 60_000;
const PREVIEW_KEY = "kp.preview.height";

type Dialog =
  | { kind: "edit"; uid?: string; folder?: string | null }
  | { kind: "generator" }
  | { kind: "plugins" }
  | { kind: "plugin-params"; record: RecordMeta; action: PluginAction }
  | { kind: "delete"; record: RecordMeta }
  | { kind: "move"; record: RecordMeta }
  | { kind: "new-folder"; parent: string | null; shared: boolean }
  | { kind: "rename-folder"; uid: string; name: string }
  | { kind: "delete-folder"; uid: string; name: string; count: number };

export function Vault(props: { settings: Settings; onSettingsChanged: (s: Settings) => void }) {
  const [showSettings, setShowSettings] = createSignal(false);
  const [dialog, setDialog] = createSignal<Dialog>();
  const [folderMenu, setFolderMenu] = createSignal<{ key: string; x: number; y: number }>();
  onCleanup(resetSchema);
  const [tree, setTree] = createSignal<VaultTree>();
  const [loading, setLoading] = createSignal(true);
  const [syncing, setSyncing] = createSignal(false);
  const [folder, setFolder] = createSignal<string>("all");
  const [query, setQuery] = createSignal("");
  const [selected, setSelected] = createSignal<string>();
  let lastSync = 0;
  let searchInput!: HTMLInputElement;

  const [syncError, setSyncError] = createSignal<string>();

  const sync = async (quiet = false) => {
    if (syncing()) return;
    setSyncing(true);
    try {
      await api.sync();
      lastSync = Date.now();
      setTree(await api.tree());
      setSyncError();
    } catch (e) {
      setSyncError(errorMessage(e));
      if (!quiet) toast(errorMessage(e), "error");
    } finally {
      setSyncing(false);
      setLoading(false);
    }
  };

  const reload = async () => setTree(await api.tree());

  onMount(() => {
    // Show what the engine already has, then sync in the background.
    void api
      .tree()
      .then((t) => {
        setTree(t);
        setLoading(false);
      })
      .catch(() => {})
      .finally(() => void sync(true));
    const changed = events.onVaultChanged(() => void reload());
    const timer = setInterval(() => void sync(true), AUTO_SYNC_MS);
    const onFocus = () => {
      if (Date.now() - lastSync > FOCUS_SYNC_MS) void sync(true);
    };
    window.addEventListener("focus", onFocus);
    onCleanup(() => {
      void changed.then((off) => off());
      clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    });
  });

  const records = createMemo(() => tree()?.records ?? []);
  const folders = createMemo(() => buildFolderTree(tree()?.folders ?? []));
  const paths = createMemo(() => folderPaths(tree()?.folders ?? []));
  const homes = createMemo(() => recordFolders(tree()?.folders ?? []));
  const index = createMemo(() => new Map(records().map((r) => [r.uid, searchText(r, paths().get(r.uid))])));

  const folderFilter = createMemo<Set<string> | undefined>(() => {
    const f = folder();
    if (f === "all") return undefined;
    if (f === "root") return new Set(tree()?.root_records ?? []);
    const find = (nodes: FolderNode[]): FolderNode | undefined => {
      for (const n of nodes) {
        if (n.uid === f) return n;
        const hit = find(n.children);
        if (hit) return hit;
      }
    };
    const node = find(folders());
    return node ? recordsUnder(node) : new Set();
  });

  const visible = createMemo(() => {
    const filter = folderFilter();
    // A search always covers the whole vault, like KeePass.
    const base = query().trim() || !filter ? records() : records().filter((r) => filter.has(r.uid));
    return search(base, index(), query());
  });

  const current = createMemo(() => records().find((r) => r.uid === selected()));

  // ---- actions shared by keyboard shortcuts and the detail pane

  // Clipboard countdown in the status bar, like KeePass.
  const [clip, setClip] = createSignal<{ what: string; secs: number; until: number }>();
  const [now, setNow] = createSignal(Date.now());
  const copied = (what: string, secs = props.settings.clipboard_clear_secs) => {
    setNow(Date.now());
    setClip({ what, secs, until: Date.now() + secs * 1000 });
  };
  onMount(() => {
    const t = setInterval(() => {
      const c = clip();
      if (!c) return;
      setNow(Date.now());
      if (Date.now() >= c.until) setClip();
    }, 100);
    const cleared = events.onClipboardCleared(() => setClip());
    onCleanup(() => {
      clearInterval(t);
      void cleared.then((off) => off());
    });
  });
  // Updates: downloaded in the background, installed on request.
  const [update, setUpdate] = createSignal<{ version: string; ready: boolean; percent?: number }>();
  onMount(() => {
    void api.updateStatus().then(
      (s) => s.available && setUpdate({ version: s.available.version, ready: s.ready }),
      () => {},
    );
    const offs = [
      events.onUpdateProgress((p) =>
        setUpdate((u) => u && { ...u, percent: p.total ? Math.round((p.downloaded / p.total) * 100) : undefined }),
      ),
      events.onUpdateReady((info) => setUpdate({ version: info.version, ready: true })),
      listenAvailable((v) => setUpdate((u) => u ?? { version: v, ready: false })),
    ];
    onCleanup(() => offs.forEach((p) => void p.then((off) => off())));
  });
  const installUpdate = async () => {
    try {
      await api.updateInstall();
    } catch (e) {
      toast(errorMessage(e), "error", 6000);
    }
  };

  const clipLeft = () => {
    const c = clip();
    return c ? Math.max(0, c.until - now()) / 1000 : 0;
  };

  const copyPassword = async (r: RecordMeta) => {
    const s = passwordSecret(r);
    if (!s) return toast("This entry has no password.");
    try {
      copied("Password", (await api.copySecret(r.uid, s.ref)).clear_after_secs);
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const copyUsername = async (r: RecordMeta) => {
    const login = primaryLogin(r);
    if (!login) return toast("This entry has no username.");
    try {
      copied("Username", (await api.copyText(login)).clear_after_secs);
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const copyTotp = async (r: RecordMeta) => {
    const s = totpSecret(r);
    if (!s) return toast("This entry has no one-time code.");
    try {
      copied("Code", (await api.copyTotp(r.uid, s.ref)).clear_after_secs);
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  // URL override, then a plugin claiming the scheme (rdp://, ssh://), then the browser.
  const openWebsite = async (r: RecordMeta) => {
    try {
      const res = await api.openEntryUrl(r.uid);
      if (res?.message) toast(res.message, "success");
      setPluginTick((n) => n + 1);
    } catch (e) {
      toast(errorMessage(e), "error", 6000);
    }
  };

  const [pluginTick, setPluginTick] = createSignal(0);
  const runPlugin = async (a: PluginAction, r: RecordMeta, params?: Record<string, unknown>) => {
    if (a.params.length && !params) return void setDialog({ kind: "plugin-params", record: r, action: a });
    await runPluginAction(r.uid, a, params);
    setPluginTick((n) => n + 1);
  };

  const onKey = (e: KeyboardEvent) => {
    if (dialog() || showSettings()) return;
    const typing = (e.target as HTMLElement)?.closest("input, textarea, select");
    if (e.ctrlKey && !e.altKey && e.key.toLowerCase() === "n") {
      e.preventDefault();
      newEntry();
      return;
    }
    if (e.ctrlKey && !e.altKey && e.key.toLowerCase() === "e" && current()) {
      e.preventDefault();
      runAction("edit", current()!);
      return;
    }
    if (e.ctrlKey && !e.altKey && e.key.toLowerCase() === "f") {
      e.preventDefault();
      searchInput.focus();
      searchInput.select();
      return;
    }
    if (e.ctrlKey && e.key.toLowerCase() === "l" && !e.altKey) {
      e.preventDefault();
      void api.lock();
      return;
    }
    if (e.key === "Escape" && query()) {
      setQuery("");
      return;
    }
    const r = current();
    if (!r || !e.ctrlKey || e.altKey) return;
    // Ctrl+C in a text field keeps its normal meaning.
    if (typing && e.target !== searchInput) return;
    if (typing === searchInput && searchInput.selectionStart !== searchInput.selectionEnd) return;
    const key = e.key.toLowerCase();
    const autotype = async (x: RecordMeta) => api.autotypeMain(x.uid).catch(fail);
    if (key === "v" && typing) return;
    const action = { c: copyPassword, b: copyUsername, t: copyTotp, u: openWebsite, v: autotype }[key];
    if (action) {
      e.preventDefault();
      void action(r);
    }
  };

  onMount(() => {
    window.addEventListener("keydown", onKey);
    onCleanup(() => window.removeEventListener("keydown", onKey));
  });

  // ---- editing (M2)

  const folderInfo = (uid: string) => tree()?.folders.find((f) => f.uid === uid);
  const homeOf = (r: RecordMeta) => homes().get(r.uid) ?? null;
  const targetFolder = () => (folder() === "all" || folder() === "root" ? null : folder());
  const folderLabel = (uid: string | null) => (uid ? (folderPathOf(uid) ?? "folder") : "My vault");
  const folderPathOf = (uid: string) => {
    const names: string[] = [];
    for (let f = folderInfo(uid), guard = 0; f && guard < 32; f = f.parent ? folderInfo(f.parent) : undefined, guard++)
      names.unshift(f.name);
    return names.length ? names.join(" / ") : undefined;
  };

  const folderChoices = createMemo<FolderChoice[]>(() => {
    const out: FolderChoice[] = [{ uid: null, path: "My vault", depth: 0, shared: false }];
    const walk = (n: FolderNode, prefix: string) => {
      const path = prefix ? `${prefix} / ${n.name}` : n.name;
      out.push({ uid: n.uid, path, depth: n.depth + 1, shared: n.type !== "UserFolder" });
      n.children.forEach((c) => walk(c, path));
    };
    folders().forEach((n) => walk(n, ""));
    return out;
  });

  const afterWrite = async (select?: string) => {
    await reload();
    if (select) setSelected(select);
  };

  const fail = (e: unknown) => toast(errorMessage(e), "error");

  const newEntry = () => setDialog({ kind: "edit", folder: targetFolder() });

  const duplicate = async (r: RecordMeta) => {
    try {
      const full = await api.recordGetFull(r.uid);
      delete full.uid;
      full.title = `${full.title} (copy)`;
      full.folder_uid = homeOf(r);
      if (full.kind === "typed") full.fields = full.fields.filter((f) => f.type !== "fileRef");
      const res = await api.recordSave(full);
      await afterWrite(res.uid);
      toast("Entry duplicated", "success");
    } catch (e) {
      fail(e);
    }
  };

  const attach = async (r: RecordMeta) => {
    try {
      const res = await api.attachmentUpload(r.uid);
      if (res.count > 0) {
        await afterWrite(r.uid);
        toast(res.count === 1 ? "File attached" : `${res.count} files attached`, "success");
      }
    } catch (e) {
      fail(e);
    }
  };

  const moveRecord = async (uid: string, to: string | null, link = false) => {
    const r = records().find((x) => x.uid === uid);
    if (!r) return;
    const from = homeOf(r);
    if (from === to && !link) return;
    try {
      await api.recordMove([{ uid, folder: from }], to, link);
      await afterWrite(uid);
      toast(`${link ? "Linked" : "Moved"} to ${folderLabel(to)}`, "success");
    } catch (e) {
      fail(e);
    }
  };

  const folderMenuItems = (key: string): MenuItem[] => {
    const real = key !== "all" && key !== "root";
    const info = real ? folderInfo(key) : undefined;
    const parent = real ? key : null;
    const canShare = !info || info.type === "UserFolder";
    return [
      { label: "New entry here", shortcut: "Ctrl+N", run: () => setDialog({ kind: "edit", folder: parent }) },
      "separator",
      { label: "New folder…", run: () => setDialog({ kind: "new-folder", parent, shared: false }) },
      { label: "New shared folder…", disabled: !canShare, run: () => setDialog({ kind: "new-folder", parent, shared: true }) },
      "separator",
      { label: "Rename…", disabled: !real, run: () => info && setDialog({ kind: "rename-folder", uid: key, name: info.name }) },
      {
        label: "Delete folder…",
        disabled: !real,
        run: () =>
          info &&
          setDialog({ kind: "delete-folder", uid: key, name: info.name, count: folderFilter()?.size ?? 0 }),
      },
    ];
  };

  const runAction = (action: EntryAction, r: RecordMeta) => {
    if (action === "edit") return editable(r) ? void setDialog({ kind: "edit", uid: r.uid }) : undefined;
    if (action === "duplicate") return void duplicate(r);
    if (action === "delete") return void setDialog({ kind: "delete", record: r });
    if (action === "move") return void setDialog({ kind: "move", record: r });
    if (action === "attach") return void attach(r);
    if (action === "autotype") return void api.autotypeMain(r.uid).catch(fail);
    if (action === "copy-username") return void copyUsername(r);
    if (action === "copy-password") return void copyPassword(r);
    if (action === "copy-code") return void copyTotp(r);
    if (action === "open-url") return void openWebsite(r);
    if (action === "show-group") {
      const home = homes().get(r.uid) ?? ((tree()?.root_records ?? []).includes(r.uid) ? "root" : "all");
      setFolder(home);
      setQuery("");
      setSelected(r.uid);
      return void queueMicrotask(focusTable);
    }
    const url = primaryUrl(r);
    if (url) void api.copyText(url).then((res) => copied("URL", res.clear_after_secs), (e) => toast(errorMessage(e), "error"));
  };

  // ---- preview splitter

  const [previewHeight, setPreviewHeight] = createSignal(Number(localStorage.getItem(PREVIEW_KEY)) || 240);
  let body!: HTMLDivElement;
  const startSplit = (e: MouseEvent) => {
    e.preventDefault();
    const startY = e.clientY;
    const startH = previewHeight();
    const max = body.clientHeight - 120;
    const move = (ev: MouseEvent) => setPreviewHeight(Math.min(max, Math.max(90, startH - (ev.clientY - startY))));
    const up = () => {
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
      document.body.style.cursor = "";
      localStorage.setItem(PREVIEW_KEY, String(previewHeight()));
    };
    document.body.style.cursor = "row-resize";
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  };

  const focusTable = () => document.querySelector<HTMLElement>("[data-entry-table]")?.focus();

  return (
    <div class="flex h-full flex-col">
      <TitleBar>
      <div class="relative mr-2 w-80">
        <Search size={14} class="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-400" />
        <input
          ref={searchInput}
          class="input h-7 rounded-md pl-8 pr-7 text-[12.5px]"
          placeholder="Search (Ctrl+F)"
          spellcheck={false}
          value={query()}
          onInput={(e) => setQuery(e.currentTarget.value)}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown" || e.key === "Enter") {
              e.preventDefault();
              if (visible()[0] && (e.key === "Enter" || !current())) setSelected(visible()[0].uid);
              focusTable();
            }
          }}
        />
        <Show when={query()}>
          <button
            class="absolute right-1 top-1/2 -translate-y-1/2 rounded p-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
            onClick={() => setQuery("")}
            title="Clear"
          >
            <X size={13} />
          </button>
        </Show>
      </div>
        <button class="icon-btn" title="New entry (Ctrl+N)" onClick={newEntry}>
          <Plus size={16} />
        </button>
        <button class="icon-btn" title="Password generator" onClick={() => setDialog({ kind: "generator" })}>
          <Dices size={15} />
        </button>
        <button class="icon-btn" title="Plugins" onClick={() => setDialog({ kind: "plugins" })}>
          <Puzzle size={15} />
        </button>
        <button class="icon-btn mr-1" title="Settings" onClick={() => setShowSettings(true)}>
          <SettingsIcon size={15} />
        </button>
      </TitleBar>
      <Show when={showSettings()}>
        <SettingsDialog settings={props.settings} onSaved={props.onSettingsChanged} onClose={() => setShowSettings(false)} />
      </Show>

      <Show
        when={!loading() || tree()}
        fallback={
          <div class="flex flex-1 flex-col items-center justify-center gap-3 text-zinc-500">
            <LoaderCircle class="animate-spin" size={22} />
            <span class="text-[12.5px]">Syncing your vault…</span>
          </div>
        }
      >
        <div class="flex min-h-0 flex-1">
          <aside class="flex w-60 shrink-0 flex-col border-r border-zinc-200 bg-zinc-50 dark:border-zinc-800 dark:bg-zinc-900/40">
            <FolderTree
              folders={folders()}
              selected={folder()}
              onSelect={(f) => {
                setFolder(f);
                setQuery("");
              }}
              total={records().length}
              rootCount={tree()?.root_records.length ?? 0}
              onContextMenu={(key, x, y) => setFolderMenu({ key, x, y })}
              onDropRecord={(key, uid, link) => void moveRecord(uid, key === "root" ? null : key, link)}
            />
          </aside>

          <div ref={body} class="flex min-w-0 flex-1 flex-col">
            <EntryTable
              records={visible()}
              paths={paths()}
              selected={selected()}
              searching={!!query().trim()}
              onSelect={setSelected}
              onAction={runAction}
              onPluginAction={(a, r) => void runPlugin(a, r)}
              onEscapeUp={() => searchInput.focus()}
            />

            <div
              class="h-1.5 shrink-0 cursor-row-resize border-y border-zinc-200 bg-zinc-100 hover:bg-accent-500/30 dark:border-zinc-800 dark:bg-zinc-900"
              onMouseDown={startSplit}
            />

            <section class="shrink-0 overflow-y-auto" style={{ height: `${previewHeight()}px` }}>
              <Show
                when={current()}
                fallback={
                  <div class="flex h-full items-center justify-center gap-x-6 gap-y-1.5 text-[11.5px] text-zinc-500">
                    <div class="grid grid-cols-3 gap-x-8 gap-y-1.5">
                      <Shortcut keys="Ctrl F" label="Search" />
                      <Shortcut keys="Ctrl C" label="Copy password" />
                      <Shortcut keys="Ctrl B" label="Copy user name" />
                      <Shortcut keys="Ctrl T" label="Copy code" />
                      <Shortcut keys="Ctrl U" label="Open URL" />
                      <Shortcut keys="Ctrl V" label="Auto-Type" />
                      <Shortcut keys="Ctrl N" label="New entry" />
                      <Shortcut keys="Ctrl E" label="Edit entry" />
                      <Shortcut keys="Ctrl Alt L" label="Lock" />
                    </div>
                  </div>
                }
              >
                {(r) => (
                  <RecordDetail
                    compact
                    record={r()}
                    path={paths().get(r().uid)}
                    onCopied={copied}
                    onOpenUrl={(url) =>
                      url === primaryUrl(r())
                        ? void openWebsite(r())
                        : openUrl(url).catch((e) => toast(errorMessage(e), "error"))
                    }
                    onChanged={() => void afterWrite(r().uid)}
                    toolbar={<PluginActionButtons uid={r().uid} refresh={pluginTick()} onRun={(a) => void runPlugin(a, r())} />}
                  />
                )}
              </Show>
            </section>
          </div>
        </div>

        <footer class="flex h-6 shrink-0 items-center gap-4 border-t border-zinc-200 bg-zinc-50 px-3 text-[11.5px] text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900/60">
          <div class="ml-auto flex items-center gap-4">
            <Show when={update()}>
              {(u) => (
                <Show
                  when={u().ready}
                  fallback={<span>Downloading {u().version}{u().percent !== undefined ? ` · ${u().percent}%` : "…"}</span>}
                >
                  <button
                    class="rounded bg-accent-600 px-2 py-0.5 font-medium text-white hover:bg-accent-500"
                    title="KeeperPass locks, installs the update and starts again"
                    onClick={installUpdate}
                  >
                    Restart to update to {u().version}
                  </button>
                </Show>
              )}
            </Show>
            <Show when={clip()}>
              {(c) => (
                <span class="flex items-center gap-2" title="The clipboard is cleared when the bar runs out">
                  <span>{c().what} copied</span>
                  <span class="h-1.5 w-28 overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800">
                    <span
                      class="block h-full rounded-full bg-accent-500"
                      style={{ width: `${(clipLeft() / c().secs) * 100}%` }}
                    />
                  </span>
                  <span class="w-6 tabular-nums">{Math.ceil(clipLeft())} s</span>
                </span>
              )}
            </Show>
            <button
              class="flex items-center gap-1.5 rounded px-1.5 py-0.5 hover:bg-zinc-200 hover:text-zinc-800 disabled:pointer-events-none dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
              classList={{ "text-red-500": !!syncError() && !syncing() }}
              title={syncError() ?? "Sync now"}
              disabled={syncing()}
              onClick={() => sync()}
            >
              <RefreshCw size={11} class={syncing() ? "animate-spin" : ""} />
              {syncing() ? "Syncing…" : syncError() ? "Sync failed" : "Synced"}
            </button>
          </div>
        </footer>
      </Show>

      <Show when={folderMenu()}>
        {(m) => <ContextMenu x={m().x} y={m().y} items={folderMenuItems(m().key)} onClose={() => setFolderMenu()} />}
      </Show>

      <Show when={dialog()} keyed>
        {(d) => {
          const close = () => setDialog();
          switch (d.kind) {
            case "edit":
              return (
                <EntryEditor
                  uid={d.uid}
                  folderUid={d.folder}
                  folderLabel={folderLabel(d.folder ?? null)}
                  onSaved={(uid) => {
                    void afterWrite(uid);
                    toast(d.uid ? "Entry saved" : "Entry created", "success");
                  }}
                  onClose={close}
                />
              );
            case "generator":
              return <GeneratorDialog onClose={close} copiedSecs={(secs) => copied("Password", secs)} />;
            case "plugins":
              return <PluginsDialog settings={props.settings} onSettingsChanged={props.onSettingsChanged} onClose={close} />;
            case "plugin-params":
              return (
                <PluginParamsDialog
                  action={d.action}
                  onRun={(params) => void runPlugin(d.action, d.record, params)}
                  onClose={close}
                />
              );
            case "delete":
              return (
                <ConfirmDialog
                  title="Delete entry?"
                  message={
                    <>
                      “{d.record.title || "(untitled)"}” will be moved to Keeper's trash
                      {homeOf(d.record) ? <> and removed from {folderLabel(homeOf(d.record))}</> : null}.
                    </>
                  }
                  confirm="Delete"
                  danger
                  onConfirm={async () => {
                    try {
                      await api.recordDelete([{ uid: d.record.uid, folder: homeOf(d.record) }]);
                      if (selected() === d.record.uid) setSelected();
                      await afterWrite();
                    } catch (e) {
                      fail(e);
                    }
                  }}
                  onClose={close}
                />
              );
            case "move":
              return (
                <FolderPickerDialog
                  title={`Move “${d.record.title || "(untitled)"}”`}
                  folders={folderChoices()}
                  confirm="Move"
                  onConfirm={(to) => moveRecord(d.record.uid, to)}
                  onClose={close}
                />
              );
            case "new-folder":
              return (
                <InputDialog
                  title={d.shared ? "New shared folder" : "New folder"}
                  label={`Name (in ${folderLabel(d.parent)})`}
                  confirm="Create"
                  onConfirm={async (name) => {
                    try {
                      const res = await api.folderCreate(name, d.parent, d.shared);
                      await afterWrite();
                      setFolder(res.uid);
                    } catch (e) {
                      fail(e);
                    }
                  }}
                  onClose={close}
                />
              );
            case "rename-folder":
              return (
                <InputDialog
                  title="Rename folder"
                  label="Name"
                  value={d.name}
                  confirm="Rename"
                  onConfirm={async (name) => {
                    try {
                      await api.folderRename(d.uid, name);
                      await afterWrite();
                    } catch (e) {
                      fail(e);
                    }
                  }}
                  onClose={close}
                />
              );
            case "delete-folder":
              return (
                <ConfirmDialog
                  title="Delete folder?"
                  message={
                    <>
                      “{d.name}” and everything in it
                      {d.count ? ` (${d.count} entries)` : ""} will be deleted. Entries that also live in other folders stay
                      there.
                    </>
                  }
                  confirm="Delete folder"
                  danger
                  onConfirm={async () => {
                    try {
                      await api.folderDelete(d.uid);
                      setFolder("all");
                      await afterWrite();
                    } catch (e) {
                      fail(e);
                    }
                  }}
                  onClose={close}
                />
              );
          }
        }}
      </Show>
    </div>
  );
}

function Shortcut(props: { keys: string; label: string }) {
  return (
    <div class="flex items-center justify-between gap-4">
      <span>{props.label}</span>
      <span class="kbd">{props.keys}</span>
    </div>
  );
}
