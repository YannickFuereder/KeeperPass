import { ArrowDown, ArrowUp, ChevronRight, Folder } from "lucide-solid";
import { createEffect, createMemo, createSignal, For, on, onCleanup, onMount, Show, type JSX } from "solid-js";
import { hostOf, passwordSecret, primaryHost, primaryLogin, primaryUrl, recordType, totpSecret } from "../lib/records";
import { api } from "../lib/api";
import { actionLabel } from "../lib/plugins";
import type { PluginAction, RecordMeta } from "../lib/types";
import { ContextMenu, type MenuItem } from "./ContextMenu";

const ROW_HEIGHT = 30;
const OVERSCAN = 12;
const WIDTHS_KEY = "kp.table.widths";
const SORT_KEY = "kp.table.sort";

type ColumnId = "title" | "username" | "password" | "otp" | "url" | "modified";

interface Column {
  id: ColumnId;
  label: string;
  width: number;
  min: number;
  sortValue: (r: RecordMeta, folder: string) => string | number;
}

const COLUMNS: Column[] = [
  { id: "title", label: "Title", width: 260, min: 120, sortValue: (r) => r.title.toLowerCase() },
  { id: "username", label: "User name", width: 200, min: 80, sortValue: (r) => (primaryLogin(r) ?? "").toLowerCase() },
  { id: "password", label: "Password", width: 110, min: 70, sortValue: (r) => (passwordSecret(r) ? 0 : 1) },
  { id: "otp", label: "OTP", width: 120, min: 90, sortValue: (r) => (totpSecret(r) ? 0 : 1) },
  { id: "url", label: "URL", width: 230, min: 80, sortValue: (r) => (primaryUrl(r) ?? primaryHost(r) ?? "").toLowerCase() },
  { id: "modified", label: "Modified", width: 140, min: 90, sortValue: (r) => r.modified },
];

export type EntryAction =
  | "copy-username"
  | "copy-password"
  | "copy-code"
  | "open-url"
  | "copy-url"
  | "show-group"
  | "edit"
  | "duplicate"
  | "delete"
  | "move"
  | "attach"
  | "autotype";

export const RECORD_DRAG_TYPE = "application/x-keeperpass-record";

export function EntryTable(props: {
  records: RecordMeta[];
  paths: Map<string, string>;
  selected?: string;
  searching: boolean;
  onSelect: (uid: string) => void;
  onAction: (action: EntryAction, record: RecordMeta) => void;
  onPluginAction: (action: PluginAction, record: RecordMeta) => void;
  onEscapeUp: () => void;
}) {
  const [widths, setWidths] = createSignal<Record<string, number>>(loadJson(WIDTHS_KEY, {}));
  const [sort, setSort] = createSignal<{ id: ColumnId; dir: 1 | -1 }>(loadJson(SORT_KEY, { id: "title", dir: 1 }));
  const [scrollTop, setScrollTop] = createSignal(0);
  const [viewport, setViewport] = createSignal(600);
  const [menu, setMenu] = createSignal<{ x: number; y: number; record: RecordMeta }>();
  const [pluginActions, setPluginActions] = createSignal<PluginAction[]>([]);
  createEffect(
    on(menu, (m) => {
      setPluginActions([]);
      if (!m) return;
      const uid = m.record.uid;
      api.pluginActions(uid).then(
        (list) => menu()?.record.uid === uid && setPluginActions(list),
        () => {},
      );
    }),
  );
  let scroller!: HTMLDivElement;

  const width = (c: Column) => widths()[c.id] ?? c.width;
  const columns = () => COLUMNS;
  const [collapsed, setCollapsed] = createSignal(new Set<string>());
  const totalWidth = () => columns().reduce((sum, c) => sum + width(c), 0);

  // Search results keep their relevance order until the user picks a column.
  const [userSorted, setUserSorted] = createSignal(false);
  createEffect(on(() => props.searching, () => setUserSorted(false), { defer: true }));
  createEffect(on(() => props.records, () => setCollapsed(new Set<string>()), { defer: true }));

  const rows = createMemo(() => {
    if (props.searching && !userSorted()) return props.records;
    const { id, dir } = sort();
    const col = COLUMNS.find((c) => c.id === id) ?? COLUMNS[0];
    const keyed = props.records.map((r) => ({ r, k: col.sortValue(r, props.paths.get(r.uid) ?? "") }));
    keyed.sort((a, b) => (a.k < b.k ? -dir : a.k > b.k ? dir : a.r.title.localeCompare(b.r.title)));
    return keyed.map((x) => x.r);
  });

  // Rows as drawn: while searching, a header per group followed by its entries.
  // Groups appear in the order of their best match.
  const items = createMemo<Item[]>(() => {
    if (!props.searching) return rows();
    const groups = new Map<string, RecordMeta[]>();
    for (const r of rows()) {
      const g = props.paths.get(r.uid) ?? "";
      let list = groups.get(g);
      if (!list) groups.set(g, (list = []));
      list.push(r);
    }
    const out: Item[] = [];
    const closed = collapsed();
    for (const [path, list] of groups) {
      out.push({ group: path, count: list.length });
      if (!closed.has(path)) out.push(...list);
    }
    return out;
  });
  const entries = createMemo(() => items().filter((it): it is RecordMeta => !("group" in it)));

  const toggleGroup = (path: string) =>
    setCollapsed((s) => {
      const next = new Set(s);
      if (!next.delete(path)) next.add(path);
      return next;
    });

  const range = createMemo(() => {
    const start = Math.max(0, Math.floor(scrollTop() / ROW_HEIGHT) - OVERSCAN);
    const end = Math.min(items().length, Math.ceil((scrollTop() + viewport()) / ROW_HEIGHT) + OVERSCAN);
    return { start, end };
  });
  const visible = createMemo(() => items().slice(range().start, range().end));
  const index = createMemo(() => new Map(items().map((it, i) => ["group" in it ? `g:${it.group}` : it.uid, i])));
  const position = createMemo(() => new Map(entries().map((r, i) => [r.uid, i])));

  onMount(() => {
    const ro = new ResizeObserver(() => setViewport(scroller.clientHeight));
    ro.observe(scroller);
    onCleanup(() => {
      ro.disconnect();
      otpCache.clear();
    });
  });

  // Keep the selected row in view when it changes from the keyboard or a search.
  createEffect(
    on(
      () => props.selected,
      (uid) => {
        const i = uid ? index().get(uid) : undefined;
        if (i === undefined || !scroller) return;
        const top = i * ROW_HEIGHT;
        const header = ROW_HEIGHT;
        if (top < scroller.scrollTop) scroller.scrollTop = top;
        else if (top + ROW_HEIGHT > scroller.scrollTop + scroller.clientHeight - header)
          scroller.scrollTop = top + ROW_HEIGHT - scroller.clientHeight + header;
      },
    ),
  );

  const clickHeader = (c: Column) => {
    const s = sort();
    const next = { id: c.id, dir: (s.id === c.id && userSorted() ? -s.dir : s.id === c.id ? s.dir : 1) as 1 | -1 };
    if (!props.searching || userSorted()) next.dir = s.id === c.id ? ((-s.dir) as 1 | -1) : 1;
    setSort(next);
    setUserSorted(true);
    localStorage.setItem(SORT_KEY, JSON.stringify(next));
  };

  const startResize = (e: MouseEvent, c: Column) => {
    e.preventDefault();
    e.stopPropagation();
    const startX = e.clientX;
    const startW = width(c);
    const move = (ev: MouseEvent) => {
      const w = Math.max(c.min, startW + ev.clientX - startX);
      setWidths((ws) => ({ ...ws, [c.id]: w }));
    };
    const up = () => {
      window.removeEventListener("mousemove", move);
      window.removeEventListener("mouseup", up);
      document.body.style.cursor = "";
      localStorage.setItem(WIDTHS_KEY, JSON.stringify(widths()));
    };
    document.body.style.cursor = "col-resize";
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  };

  const onKeyDown = (e: KeyboardEvent) => {
    const list = entries();
    if (!list.length) return;
    const cur = props.selected ? (position().get(props.selected) ?? -1) : -1;
    const page = Math.max(1, Math.floor(scroller.clientHeight / ROW_HEIGHT) - 1);
    let next = cur;
    switch (e.key) {
      case "ArrowDown":
        next = Math.min(list.length - 1, cur + 1);
        break;
      case "ArrowUp":
        if (cur <= 0) {
          e.preventDefault();
          props.onEscapeUp();
          return;
        }
        next = cur - 1;
        break;
      case "PageDown":
        next = Math.min(list.length - 1, cur + page);
        break;
      case "PageUp":
        next = Math.max(0, cur - page);
        break;
      case "Home":
        next = 0;
        break;
      case "End":
        next = list.length - 1;
        break;
      case "Enter":
        if (list[cur]) props.onAction("edit", list[cur]);
        e.preventDefault();
        return;
      case "Delete":
        if (list[cur]) props.onAction("delete", list[cur]);
        e.preventDefault();
        return;
      case "ContextMenu": {
        const r = list[cur];
        if (r) {
          const row = scroller.querySelector<HTMLElement>(`[data-uid="${r.uid}"]`)?.getBoundingClientRect();
          if (row) setMenu({ x: row.left + 40, y: row.bottom, record: r });
        }
        e.preventDefault();
        return;
      }
      default:
        return;
    }
    e.preventDefault();
    if (list[next]) props.onSelect(list[next].uid);
  };

  const onDoubleClick = (c: ColumnId, r: RecordMeta) => {
    if (c === "title") props.onAction("edit", r);
    else if (c === "username") props.onAction("copy-username", r);
    else if (c === "password") props.onAction("copy-password", r);
    else if (c === "otp") props.onAction("copy-code", r);
    else if (c === "url") props.onAction("open-url", r);
  };

  const menuItems = (r: RecordMeta): MenuItem[] => [
    { label: "Copy user name", shortcut: "Ctrl+B", disabled: !primaryLogin(r), run: () => props.onAction("copy-username", r) },
    { label: "Copy password", shortcut: "Ctrl+C", disabled: !passwordSecret(r), run: () => props.onAction("copy-password", r) },
    {
      label: "Copy one-time code",
      shortcut: "Ctrl+T",
      disabled: !totpSecret(r),
      run: () => props.onAction("copy-code", r),
    },
    "separator",
    { label: "Auto-Type", shortcut: "Ctrl+V", disabled: !editable(r), run: () => props.onAction("autotype", r) },
    { label: "Open URL", shortcut: "Ctrl+U", disabled: !primaryUrl(r), run: () => props.onAction("open-url", r) },
    { label: "Copy URL", disabled: !primaryUrl(r), run: () => props.onAction("copy-url", r) },
    ...(pluginActions().length
      ? [
          "separator" as const,
          ...pluginActions().map((a) => ({
            label: actionLabel(a) + (a.params.length ? "…" : ""),
            shortcut: a.pinned ? "Default" : undefined,
            run: () => props.onPluginAction(a, r),
          })),
        ]
      : []),
    "separator",
    { label: "Show in group", disabled: !props.paths.get(r.uid), run: () => props.onAction("show-group", r) },
    "separator",
    { label: "Edit entry", shortcut: "Ctrl+E", disabled: !editable(r), run: () => props.onAction("edit", r) },
    { label: "Duplicate entry", disabled: !editable(r), run: () => props.onAction("duplicate", r) },
    { label: "Attach files…", disabled: !editable(r), run: () => props.onAction("attach", r) },
    { label: "Move to folder…", run: () => props.onAction("move", r) },
    { label: "Delete entry", shortcut: "Del", run: () => props.onAction("delete", r) },
  ];

  return (
    <div
      ref={scroller}
      data-entry-table
      tabindex="0"
      class="relative min-h-0 flex-1 overflow-auto outline-none"
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
      onKeyDown={onKeyDown}
    >
      <div style={{ width: `${totalWidth()}px`, "min-width": "100%" }}>
        <div
          class="sticky top-0 z-10 flex border-b border-zinc-200 bg-zinc-100/95 text-[12px] font-medium text-zinc-600 backdrop-blur dark:border-zinc-800 dark:bg-zinc-900/95 dark:text-zinc-400"
          style={{ height: `${ROW_HEIGHT}px` }}
        >
          <For each={columns()}>
            {(c) => (
              <div
                class="relative flex shrink-0 cursor-default items-center gap-1 px-3 hover:bg-zinc-200/70 dark:hover:bg-zinc-800/70"
                style={{ width: `${width(c)}px` }}
                onClick={() => clickHeader(c)}
              >
                <span class="truncate">{c.label}</span>
                <Show when={sort().id === c.id && (userSorted() || !props.searching)}>
                  {sort().dir === 1 ? <ArrowUp size={12} /> : <ArrowDown size={12} />}
                </Show>
                <span
                  class="absolute right-0 top-1.5 bottom-1.5 w-2 cursor-col-resize border-r border-zinc-300 dark:border-zinc-700"
                  onMouseDown={(e) => startResize(e, c)}
                  onClick={(e) => e.stopPropagation()}
                />
              </div>
            )}
          </For>
          <div class="flex-1" />
        </div>

        <Show
          when={items().length > 0}
          fallback={<p class="px-4 py-10 text-center text-[12.5px] text-zinc-500">No entries</p>}
        >
          <div style={{ height: `${items().length * ROW_HEIGHT}px`, position: "relative" }}>
            <div style={{ transform: `translateY(${range().start * ROW_HEIGHT}px)` }}>
              <For each={visible()}>
                {(it) => {
                  if ("group" in it)
                    return (
                      <GroupRow
                        group={it}
                        open={!collapsed().has(it.group)}
                        onToggle={() => toggleGroup(it.group)}
                      />
                    );
                  const r = it;
                  const active = () => props.selected === r.uid;
                  const zebra = () => ((index().get(r.uid) ?? 0) % 2 === 1);
                  return (
                    <div
                      data-uid={r.uid}
                      class="flex cursor-default text-[13px]"
                      classList={{
                        "bg-accent-600 text-white": active(),
                        "bg-zinc-100/50 dark:bg-zinc-900/40": !active() && zebra(),
                        "hover:bg-zinc-200/60 dark:hover:bg-zinc-800/60": !active(),
                      }}
                      style={{ height: `${ROW_HEIGHT}px` }}
                      onMouseDown={() => props.onSelect(r.uid)}
                      draggable={true}
                      onDragStart={(e) => {
                        props.onSelect(r.uid);
                        e.dataTransfer!.setData(RECORD_DRAG_TYPE, r.uid);
                        e.dataTransfer!.effectAllowed = "copyMove";
                      }}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        props.onSelect(r.uid);
                        setMenu({ x: e.clientX, y: e.clientY, record: r });
                      }}
                    >
                      <For each={columns()}>
                        {(c) => (
                          <div
                            class="flex shrink-0 items-center overflow-hidden px-3"
                            style={{ width: `${width(c)}px` }}
                            onDblClick={() => onDoubleClick(c.id, r)}
                          >
                            <Cell column={c.id} record={r} folder={props.paths.get(r.uid)} active={active()} />
                          </div>
                        )}
                      </For>
                    </div>
                  );
                }}
              </For>
            </div>
          </div>
        </Show>
      </div>

      <Show when={menu()}>
        {(m) => <ContextMenu x={m().x} y={m().y} items={menuItems(m().record)} onClose={() => setMenu()} />}
      </Show>
    </div>
  );
}

type GroupItem = { group: string; count: number };
type Item = RecordMeta | GroupItem;

function GroupRow(props: { group: GroupItem; open: boolean; onToggle: () => void }) {
  return (
    <div
      class="sticky left-0 flex cursor-default items-center gap-1.5 border-b border-accent-500/25 px-2 text-[12.5px] font-semibold text-accent-700 select-none dark:text-accent-300"
      style={{ height: `${ROW_HEIGHT}px`, width: "min(100%, 100vw)" }}
      onClick={props.onToggle}
    >
      <ChevronRight size={14} class={`shrink-0 transition-transform ${props.open ? "rotate-90" : ""}`} />
      <Folder size={15} class="shrink-0 text-amber-500" />
      <span class="truncate">{props.group.group || "Unfiled"}</span>
      <span class="shrink-0 font-normal text-zinc-500">({props.group.count})</span>
    </div>
  );
}

function Cell(props: { column: ColumnId; record: RecordMeta; folder?: string; active: boolean }): JSX.Element {
  const muted = () => (props.active ? "text-white/80" : "text-zinc-500 dark:text-zinc-400");
  switch (props.column) {
    case "title": {
      const type = recordType(props.record.type);
      const Icon = type.icon;
      return (
        <span class="flex min-w-0 items-center gap-2">
          <Icon size={15} class={`shrink-0 ${props.active ? "" : "text-zinc-500 dark:text-zinc-400"}`} />
          <span class="truncate font-medium">{props.record.title || "(untitled)"}</span>
        </span>
      );
    }
    case "username":
      return <span class="truncate">{primaryLogin(props.record) ?? ""}</span>;
    case "password":
      return (
        <Show when={passwordSecret(props.record)}>
          <span class={`tracking-[0.15em] ${muted()}`}>••••••••</span>
        </Show>
      );
    case "otp":
      return (
        <Show when={totpSecret(props.record)}>
          {(s) => <OtpCell uid={props.record.uid} reference={s().ref} active={props.active} />}
        </Show>
      );
    case "url": {
      const url = primaryUrl(props.record);
      return <span class={`truncate ${muted()}`}>{url ? (hostOf(url) ?? url) : (primaryHost(props.record) ?? "")}</span>;
    }
    case "modified":
      return (
        <span class={`truncate tabular-nums ${muted()}`}>
          {props.record.modified ? new Date(props.record.modified * 1000).toLocaleDateString() : ""}
        </span>
      );
  }
}

// Codes for rows in view, shared across rows that scroll in and out.
const otpCache = new Map<string, { code: string; expires: number; period: number }>();
const [otpTick, setOtpTick] = createSignal(Date.now());
let otpTimer: number | undefined;
let otpUsers = 0;

function OtpCell(props: { uid: string; reference: string; active: boolean }) {
  const [code, setCode] = createSignal<{ code: string; expires: number; period: number }>();
  const [failed, setFailed] = createSignal(false);
  let loading = false;

  const load = async () => {
    if (loading) return;
    loading = true;
    try {
      const c = await api.totpCode(props.uid, props.reference);
      const entry = { code: c.code, period: c.period, expires: Date.now() + (c.period - c.elapsed) * 1000 };
      otpCache.set(props.uid, entry);
      setCode(entry);
      setFailed(false);
    } catch {
      setFailed(true);
    } finally {
      loading = false;
    }
  };

  createEffect(() => {
    const now = otpTick();
    const cached = otpCache.get(props.uid);
    if (cached && cached.expires > now) {
      if (code() !== cached) setCode(cached);
    } else if (!failed()) void load();
  });

  onMount(() => {
    if (otpUsers++ === 0) otpTimer = window.setInterval(() => setOtpTick(Date.now()), 1000);
    onCleanup(() => {
      if (--otpUsers === 0) clearInterval(otpTimer);
    });
  });

  const left = () => {
    const c = code();
    return c ? Math.max(0, Math.ceil((c.expires - otpTick()) / 1000)) : 0;
  };

  return (
    <Show when={code()} fallback={<span class="text-zinc-500">{failed() ? "—" : "…"}</span>}>
      {(c) => (
        <span class="flex items-center gap-2" title={`${left()} s left · double-click to copy`}>
          <span class="font-mono tabular-nums tracking-wider">
            {c().code.slice(0, Math.ceil(c().code.length / 2))} {c().code.slice(Math.ceil(c().code.length / 2))}
          </span>
          <span
            class="h-3 w-3 shrink-0 rounded-full"
            style={{
              background: `conic-gradient(${props.active ? "#fff" : left() <= 5 ? "#ef4444" : "var(--color-accent-500)"} ${(left() / c().period) * 100}%, transparent 0)`,
            }}
          />
        </span>
      )}
    </Show>
  );
}

export function editable(r: RecordMeta): boolean {
  return r.type !== "file" && r.type !== "application";
}

function loadJson<T>(key: string, fallback: T): T {
  try {
    const v = localStorage.getItem(key);
    return v ? { ...fallback, ...JSON.parse(v) } : fallback;
  } catch {
    return fallback;
  }
}
