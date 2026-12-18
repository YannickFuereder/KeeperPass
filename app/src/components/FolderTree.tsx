import { ChevronRight, Folder, FolderOpen, FolderSymlink, Inbox, Library } from "lucide-solid";
import { createEffect, createMemo, createSignal, For, on, onCleanup, onMount, type JSX } from "solid-js";
import { recordsUnder, type FolderNode } from "../lib/records";
import { RECORD_DRAG_TYPE } from "./EntryTable";

const ROW_HEIGHT = 26;
const OVERSCAN = 10;

type Item =
  | { kind: "all" | "root"; key: string; count: number }
  | { kind: "heading"; key: string }
  | { kind: "folder"; key: string; node: FolderNode; count: number };

export function FolderTree(props: {
  folders: FolderNode[];
  selected: string;
  onSelect: (uid: string) => void;
  total: number;
  rootCount: number;
  onContextMenu?: (key: string, x: number, y: number) => void;
  onDropRecord?: (key: string, uid: string, link: boolean) => void;
}) {
  const [dropTarget, setDropTarget] = createSignal<string>();
  const dropProps = (key: string) => ({
    onDragOver: (e: DragEvent) => {
      if (key === "all" || !e.dataTransfer?.types.includes(RECORD_DRAG_TYPE)) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = e.ctrlKey ? "copy" : "move";
      setDropTarget(key);
    },
    onDragLeave: () => setDropTarget((k) => (k === key ? undefined : k)),
    onDrop: (e: DragEvent) => {
      setDropTarget();
      const uid = e.dataTransfer?.getData(RECORD_DRAG_TYPE);
      if (!uid || key === "all") return;
      e.preventDefault();
      props.onDropRecord?.(key, uid, e.ctrlKey);
    },
    onContextMenu: (e: MouseEvent) => {
      e.preventDefault();
      props.onSelect(key);
      props.onContextMenu?.(key, e.clientX, e.clientY);
    },
    dropping: dropTarget() === key,
  });
  const [expanded, setExpanded] = createSignal(new Set<string>());
  const [scrollTop, setScrollTop] = createSignal(0);
  const [viewport, setViewport] = createSignal(600);
  let scroller!: HTMLDivElement;

  // Counts are computed once per vault load, not per render.
  const counts = createMemo(() => {
    const m = new Map<string, number>();
    const walk = (n: FolderNode) => {
      m.set(n.uid, recordsUnder(n).size);
      n.children.forEach(walk);
    };
    props.folders.forEach(walk);
    return m;
  });

  const parents = createMemo(() => {
    const m = new Map<string, string>();
    const walk = (n: FolderNode) =>
      n.children.forEach((c) => {
        m.set(c.uid, n.uid);
        walk(c);
      });
    props.folders.forEach(walk);
    return m;
  });

  const items = createMemo<Item[]>(() => {
    const out: Item[] = [{ kind: "all", key: "all", count: props.total }];
    if (props.rootCount > 0) out.push({ kind: "root", key: "root", count: props.rootCount });
    if (props.folders.length) out.push({ kind: "heading", key: "heading" });
    const open = expanded();
    const walk = (n: FolderNode) => {
      out.push({ kind: "folder", key: n.uid, node: n, count: counts().get(n.uid) ?? 0 });
      if (open.has(n.uid)) n.children.forEach(walk);
    };
    props.folders.forEach(walk);
    return out;
  });

  const range = createMemo(() => {
    const start = Math.max(0, Math.floor(scrollTop() / ROW_HEIGHT) - OVERSCAN);
    const end = Math.min(items().length, Math.ceil((scrollTop() + viewport()) / ROW_HEIGHT) + OVERSCAN);
    return { start, end };
  });

  onMount(() => {
    const ro = new ResizeObserver(() => setViewport(scroller.clientHeight));
    ro.observe(scroller);
    onCleanup(() => ro.disconnect());
  });

  const toggle = (uid: string, open?: boolean) =>
    setExpanded((s) => {
      const next = new Set(s);
      if (open ?? !next.has(uid)) next.add(uid);
      else next.delete(uid);
      return next;
    });

  // Reveal and scroll to the selected folder.
  createEffect(
    on(
      () => props.selected,
      (uid) => {
        const chain: string[] = [];
        for (let p = parents().get(uid); p; p = parents().get(p)) chain.push(p);
        if (chain.some((p) => !expanded().has(p))) setExpanded((s) => new Set([...s, ...chain]));
        const i = items().findIndex((it) => it.key === uid);
        if (i < 0 || !scroller) return;
        const top = i * ROW_HEIGHT;
        if (top < scroller.scrollTop) scroller.scrollTop = top;
        else if (top + ROW_HEIGHT > scroller.scrollTop + scroller.clientHeight)
          scroller.scrollTop = top + ROW_HEIGHT - scroller.clientHeight;
      },
    ),
  );

  const selectable = () => items().filter((it) => it.kind !== "heading");

  const onKeyDown = (e: KeyboardEvent) => {
    const list = selectable();
    const i = list.findIndex((it) => it.key === props.selected);
    const cur = list[i];
    const page = Math.max(1, Math.floor(scroller.clientHeight / ROW_HEIGHT) - 1);
    let next: Item | undefined;
    switch (e.key) {
      case "ArrowDown":
        next = list[Math.min(list.length - 1, i + 1)];
        break;
      case "ArrowUp":
        next = list[Math.max(0, i - 1)];
        break;
      case "PageDown":
        next = list[Math.min(list.length - 1, i + page)];
        break;
      case "PageUp":
        next = list[Math.max(0, i - page)];
        break;
      case "Home":
        next = list[0];
        break;
      case "End":
        next = list[list.length - 1];
        break;
      case "ArrowRight":
        if (cur?.kind === "folder" && cur.node.children.length) {
          if (!expanded().has(cur.key)) toggle(cur.key, true);
          else next = list[i + 1];
        }
        break;
      case "ArrowLeft":
        if (cur?.kind === "folder") {
          if (expanded().has(cur.key)) toggle(cur.key, false);
          else {
            const p = parents().get(cur.key);
            if (p) props.onSelect(p);
          }
        }
        break;
      case "Enter":
      case "Tab":
        if (e.key === "Enter") document.querySelector<HTMLElement>("[data-entry-table]")?.focus();
        if (e.key === "Tab") return;
        break;
      default:
        return;
    }
    e.preventDefault();
    if (next) props.onSelect(next.key);
  };

  return (
    <nav
      ref={scroller}
      tabindex="0"
      class="min-h-0 flex-1 overflow-y-auto px-1.5 py-1.5 text-[13px] outline-none"
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
      onKeyDown={onKeyDown}
    >
      <div style={{ height: `${items().length * ROW_HEIGHT}px`, position: "relative" }}>
        <div style={{ transform: `translateY(${range().start * ROW_HEIGHT}px)` }}>
          <For each={items().slice(range().start, range().end)}>
            {(it) => {
              if (it.kind === "heading")
                return (
                  <div
                    class="flex items-end px-2 pb-1 text-[10.5px] font-semibold uppercase tracking-wider text-zinc-500"
                    style={{ height: `${ROW_HEIGHT}px` }}
                  >
                    Folders
                  </div>
                );
              if (it.kind !== "folder")
                return (
                  <Row
                    icon={it.kind === "all" ? <Library size={15} /> : <Inbox size={15} />}
                    label={it.kind === "all" ? "All entries" : "Unfiled"}
                    count={it.count}
                    active={props.selected === it.key}
                    onClick={() => props.onSelect(it.key)}
                    {...dropProps(it.key)}
                  />
                );
              const n = it.node;
              const open = () => expanded().has(n.uid);
              const hasChildren = n.children.length > 0;
              return (
                <Row
                  depth={n.depth}
                  icon={
                    n.type !== "UserFolder" ? (
                      <FolderSymlink size={15} class="text-sky-500" />
                    ) : open() && hasChildren ? (
                      <FolderOpen size={15} class="text-amber-500" />
                    ) : (
                      <Folder size={15} class="text-amber-500" />
                    )
                  }
                  label={n.name}
                  count={it.count}
                  active={props.selected === n.uid}
                  onClick={() => props.onSelect(n.uid)}
                  onDblClick={() => hasChildren && toggle(n.uid)}
                  {...dropProps(n.uid)}
                  toggle={
                    hasChildren ? (
                      <button
                        tabindex="-1"
                        class="flex h-5 w-5 shrink-0 items-center justify-center rounded text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200"
                        onMouseDown={(e) => e.stopPropagation()}
                        onClick={(e) => {
                          e.stopPropagation();
                          toggle(n.uid);
                        }}
                        aria-label={open() ? "Collapse" : "Expand"}
                      >
                        <ChevronRight size={13} class={`transition-transform ${open() ? "rotate-90" : ""}`} />
                      </button>
                    ) : (
                      <span class="w-5 shrink-0" />
                    )
                  }
                />
              );
            }}
          </For>
        </div>
      </div>
    </nav>
  );
}

function Row(props: {
  icon: JSX.Element;
  label: string;
  count: number;
  active: boolean;
  onClick: () => void;
  onDblClick?: () => void;
  depth?: number;
  toggle?: JSX.Element;
  dropping?: boolean;
  onDragOver?: (e: DragEvent) => void;
  onDragLeave?: () => void;
  onDrop?: (e: DragEvent) => void;
  onContextMenu?: (e: MouseEvent) => void;
}) {
  return (
    <div
      class="flex cursor-default items-center gap-1.5 rounded pr-2"
      onDragOver={(e) => props.onDragOver?.(e)}
      onDragLeave={() => props.onDragLeave?.()}
      onDrop={(e) => props.onDrop?.(e)}
      onContextMenu={(e) => props.onContextMenu?.(e)}
      classList={{
        "ring-2 ring-inset ring-accent-500": !!props.dropping,
        "bg-accent-600 text-white": props.active,
        "text-zinc-700 hover:bg-zinc-200/70 dark:text-zinc-300 dark:hover:bg-zinc-800/70": !props.active,
      }}
      style={{ height: `${ROW_HEIGHT}px`, "padding-left": `${(props.depth ?? 0) * 14 + (props.toggle ? 2 : 8)}px` }}
      onMouseDown={props.onClick}
      onDblClick={props.onDblClick}
    >
      {props.toggle}
      <span class="shrink-0 opacity-90">{props.icon}</span>
      <span class="min-w-0 flex-1 truncate">{props.label}</span>
      <span class={`text-[11px] tabular-nums ${props.active ? "text-white/75" : "text-zinc-400"}`}>{props.count}</span>
    </div>
  );
}
