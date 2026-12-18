import { Copy, Download, ExternalLink, Eye, EyeOff, Folder, LoaderCircle, Paperclip, Plus, Trash2, Users } from "lucide-solid";
import { ConfirmDialog } from "./Modal";
import { createContext, createEffect, createSignal, For, on, onCleanup, onMount, Show, useContext, type JSX } from "solid-js";
import { api, errorMessage } from "../lib/api";
import { fieldLabel, fieldText, formatSize, isTotp, recordType } from "../lib/records";
import { toast } from "../lib/toast";
import type { AttachmentMeta, FieldMeta, RecordMeta, SecretMeta, TotpCode } from "../lib/types";

const REVEAL_MS = 10_000;

const Compact = createContext(false);

export function RecordDetail(props: {
  record: RecordMeta;
  path?: string;
  onCopied: (what: string, secs?: number) => void;
  onOpenUrl: (url: string) => void;
  onChanged?: () => void;
  compact?: boolean;
  /** Extra buttons in the compact header (plugin actions). */
  toolbar?: JSX.Element;
}) {
  const type = () => recordType(props.record.type);

  // Order: username-like fields, secrets, then everything else.
  const leading = () => props.record.fields.filter((f) => f.type === "login" || f.type === "email");
  // File references are listed under attachments instead.
  const trailing = () =>
    props.record.fields.filter((f) => f.type !== "login" && f.type !== "email" && f.type !== "fileRef");
  const passwords = () => props.record.secrets.filter((s) => s.type !== "note" && s.type !== "publicKey" && !isTotp(s));
  const publicKeys = () => props.record.secrets.filter((s) => s.type === "publicKey");
  const attachments = () => props.record.attachments ?? [];
  const editableRecord = () => !!props.onChanged && props.record.type !== "file" && props.record.type !== "application";
  const totps = () => props.record.secrets.filter(isTotp);
  const notes = () => props.record.secrets.filter((s) => s.type === "note");

  const rows = () => (
    <>
      <For each={leading()}>{(f) => <PublicRow field={f} onCopied={props.onCopied} onOpenUrl={props.onOpenUrl} />}</For>
      <For each={publicKeys()}>{(s) => <PublicKeyRow uid={props.record.uid} secret={s} onCopied={props.onCopied} />}</For>
      <For each={passwords()}>{(s) => <SecretRow uid={props.record.uid} secret={s} onCopied={props.onCopied} />}</For>
      <For each={totps()}>{(s) => <TotpRow uid={props.record.uid} secret={s} onCopied={props.onCopied} />}</For>
      <For each={trailing()}>{(f) => <PublicRow field={f} onCopied={props.onCopied} onOpenUrl={props.onOpenUrl} />}</For>
    </>
  );

  if (props.compact)
    return (
      <Compact.Provider value={true}>
        <div class="px-4 py-3">
          <div class="flex items-center gap-2 text-[12px] text-zinc-500">
            {(() => {
              const Icon = type().icon;
              return <Icon size={15} class="text-accent-600 dark:text-accent-300" />;
            })()}
            <span class="selectable truncate text-[13.5px] font-semibold text-zinc-900 dark:text-zinc-100">
              {props.record.title || "(untitled)"}
            </span>
            <span>· {type().label}</span>
            <Show when={props.path}>
              <span class="flex min-w-0 items-center gap-1 truncate">
                · <Folder size={12} class="shrink-0" /> {props.path}
              </span>
            </Show>
            <span class="ml-auto" />
            {props.toolbar}
            <span class="shrink-0">Modified {new Date(props.record.modified * 1000).toLocaleString()}</span>
          </div>
          <div class="mt-2 grid grid-cols-[repeat(auto-fill,minmax(300px,1fr))] gap-x-6">{rows()}</div>
          <Show when={props.record.fields.length + props.record.secrets.length + attachments().length === 0}>
            <p class="py-2 text-[12.5px] text-zinc-500">This entry has no fields.</p>
          </Show>
          <Attachments uid={props.record.uid} items={attachments()} canAdd={editableRecord()} onChanged={props.onChanged} />
          <For each={notes()}>{(s) => <NotesBlock uid={props.record.uid} secret={s} />}</For>
        </div>
      </Compact.Provider>
    );

  return (
    <div class="animate-fade-in mx-auto max-w-2xl px-8 py-7">
      <div class="flex items-start gap-4">
        <span class="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-accent-500/12 text-accent-600 dark:text-accent-300">
          {(() => {
            const Icon = type().icon;
            return <Icon size={22} />;
          })()}
        </span>
        <div class="min-w-0 flex-1">
          <h2 class="selectable truncate text-[19px] font-semibold tracking-tight">{props.record.title || "(untitled)"}</h2>
          <div class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-zinc-500">
            <span>{type().label}</span>
            <Show when={props.path}>
              <span class="flex items-center gap-1">
                <Folder size={12} /> {props.path}
              </span>
            </Show>
            <Show when={props.record.shared}>
              <span class="flex items-center gap-1 text-sky-600 dark:text-sky-400">
                <Users size={12} /> Shared
              </span>
            </Show>
          </div>
        </div>
      </div>

      <div class="card mt-6 divide-y divide-zinc-100 dark:divide-zinc-800">
        {rows()}
        <Show when={props.record.fields.length + props.record.secrets.length === 0}>
          <p class="px-5 py-4 text-[12.5px] text-zinc-500">This entry has no fields.</p>
        </Show>
      </div>

      <Attachments uid={props.record.uid} items={attachments()} canAdd={editableRecord()} onChanged={props.onChanged} />
      <For each={notes()}>{(s) => <NotesBlock uid={props.record.uid} secret={s} />}</For>

      <p class="mt-6 text-[11.5px] text-zinc-400">
        Modified {new Date(props.record.modified * 1000).toLocaleString()} · Read-only in this version
      </p>
    </div>
  );
}

function Row(props: { label: string; children: any; actions?: any }) {
  const compact = useContext(Compact);
  if (compact)
    return (
      <div class="group flex h-8 items-center gap-3 border-b border-zinc-100 dark:border-zinc-800/70">
        <div class="w-28 shrink-0 truncate text-[12px] text-zinc-500">{props.label}</div>
        <div class="min-w-0 flex-1 text-[13px]">{props.children}</div>
        <div class="flex shrink-0 items-center opacity-0 transition-opacity group-hover:opacity-100 [&_.icon-btn]:h-6 [&_.icon-btn]:w-6">
          {props.actions}
        </div>
      </div>
    );
  return (
    <div class="group flex min-h-14 items-center gap-4 px-5 py-2.5">
      <div class="min-w-0 flex-1">
        <div class="text-[11.5px] font-medium text-zinc-500">{props.label}</div>
        <div class="mt-0.5 min-w-0 text-[13.5px]">{props.children}</div>
      </div>
      <div class="flex shrink-0 items-center gap-0.5 opacity-70 transition-opacity group-hover:opacity-100">
        {props.actions}
      </div>
    </div>
  );
}

function PublicRow(props: { field: FieldMeta; onCopied: (what: string, secs?: number) => void; onOpenUrl: (url: string) => void }) {
  const text = () => fieldText(props.field);
  const isUrl = () => props.field.type === "url";
  const href = () => (text().includes("://") ? text() : `https://${text()}`);
  const copy = async () => {
    try {
      props.onCopied(fieldLabel(props.field), (await api.copyText(text())).clear_after_secs);
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <Show when={text()}>
      <Row
        label={fieldLabel(props.field)}
        actions={
          <>
            <Show when={isUrl()}>
              <button class="icon-btn" title="Open" onClick={() => props.onOpenUrl(href())}>
                <ExternalLink size={15} />
              </button>
            </Show>
            <button class="icon-btn" title="Copy" onClick={copy}>
              <Copy size={15} />
            </button>
          </>
        }
      >
        <span class="selectable block truncate" classList={{ "text-accent-600 dark:text-accent-300": isUrl() }}>
          {text()}
        </span>
      </Row>
    </Show>
  );
}

function SecretRow(props: { uid: string; secret: SecretMeta; onCopied: (what: string, secs?: number) => void }) {
  const [value, setValue] = createSignal<string>();
  const [loading, setLoading] = createSignal(false);
  let timer: number | undefined;

  const hide = () => {
    setValue(undefined);
    clearTimeout(timer);
  };

  const reveal = async () => {
    if (value() !== undefined) return hide();
    setLoading(true);
    try {
      setValue(await api.revealSecret(props.uid, props.secret.ref));
      timer = window.setTimeout(hide, REVEAL_MS);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setLoading(false);
    }
  };

  const copy = async () => {
    try {
      props.onCopied(fieldLabel(props.secret), (await api.copySecret(props.uid, props.secret.ref)).clear_after_secs);
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  onMount(() => {
    window.addEventListener("blur", hide);
    onCleanup(() => {
      window.removeEventListener("blur", hide);
      hide();
    });
  });
  createEffect(on(() => props.uid, hide, { defer: true }));

  return (
    <Row
      label={fieldLabel(props.secret)}
      actions={
        <>
          <button class="icon-btn" title={value() !== undefined ? "Hide" : "Show for 10 seconds"} onClick={reveal}>
            <Show when={!loading()} fallback={<LoaderCircle size={15} class="animate-spin" />}>
              {value() !== undefined ? <EyeOff size={15} /> : <Eye size={15} />}
            </Show>
          </button>
          <button class="icon-btn" title="Copy" onClick={copy}>
            <Copy size={15} />
          </button>
        </>
      }
    >
      <Show when={value() !== undefined} fallback={<span class="tracking-[0.2em] text-zinc-400">••••••••••••</span>}>
        <span class="selectable block break-all font-mono text-[13px]">{value()}</span>
      </Show>
    </Row>
  );
}

function TotpRow(props: { uid: string; secret: SecretMeta; onCopied: (what: string, secs?: number) => void }) {
  const [code, setCode] = createSignal<TotpCode>();
  const [remaining, setRemaining] = createSignal(0);
  const [error, setError] = createSignal<string>();
  const compact = useContext(Compact);
  let fetchedAt = 0;

  const load = async () => {
    try {
      const c = await api.totpCode(props.uid, props.secret.ref);
      fetchedAt = Date.now();
      setCode(c);
      setError();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const tick = () => {
    const c = code();
    if (!c) return;
    const left = c.period - c.elapsed - Math.floor((Date.now() - fetchedAt) / 1000);
    if (left <= 0) void load();
    else setRemaining(left);
  };

  createEffect(on(() => props.uid, () => void load()));
  onMount(() => {
    const t = setInterval(tick, 1000);
    onCleanup(() => clearInterval(t));
  });

  const copy = async () => {
    try {
      props.onCopied("Code", (await api.copyTotp(props.uid, props.secret.ref)).clear_after_secs);
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const pct = () => {
    const c = code();
    return c ? (remaining() / c.period) * 100 : 0;
  };

  return (
    <Row
      label={fieldLabel(props.secret)}
      actions={
        <button class="icon-btn" title="Copy code (Ctrl+T)" onClick={copy}>
          <Copy size={15} />
        </button>
      }
    >
      <Show when={code()} fallback={<span class="text-[12.5px] text-zinc-500">{error() ?? "…"}</span>}>
        {(c) => (
          <span class="flex items-center gap-3">
            <span class={`font-mono tracking-[0.18em] ${compact ? "text-[14px]" : "text-[17px]"}`}>
              {c().code.slice(0, Math.ceil(c().code.length / 2))} {c().code.slice(Math.ceil(c().code.length / 2))}
            </span>
            <span
              class="h-4 w-4 rounded-full"
              style={{
                background: `conic-gradient(${remaining() <= 5 ? "#ef4444" : "var(--color-accent-500)"} ${pct()}%, transparent 0)`,
              }}
              title={`${remaining()} s`}
            />
          </span>
        )}
      </Show>
    </Row>
  );
}

function NotesBlock(props: { uid: string; secret: SecretMeta }) {
  const [value, setValue] = createSignal<string>();
  const [error, setError] = createSignal<string>();
  const compact = useContext(Compact);

  createEffect(
    on(
      () => props.uid,
      async (uid) => {
        setValue(undefined);
        setError();
        try {
          const v = await api.revealSecret(uid, props.secret.ref);
          if (uid === props.uid) setValue(v);
        } catch (e) {
          setError(errorMessage(e));
        }
      },
    ),
  );
  onCleanup(() => setValue(undefined));

  return (
    <div class={compact ? "mt-2" : "card mt-4 px-5 py-4"}>
      <span class="text-[11.5px] font-medium text-zinc-500">Notes</span>
      <Show
        when={value() !== undefined}
        fallback={<p class="mt-1 text-[12.5px] text-zinc-500">{error() ?? "…"}</p>}
      >
        <pre class="selectable mt-1 whitespace-pre-wrap break-words font-sans text-[13px] leading-relaxed">{value()}</pre>
      </Show>
    </div>
  );
}

/** A public key is not secret, so it is shown right away. */
function PublicKeyRow(props: { uid: string; secret: SecretMeta; onCopied: (what: string, secs?: number) => void }) {
  const [value, setValue] = createSignal<string>();
  createEffect(
    on(
      () => props.uid,
      async (uid) => {
        setValue(undefined);
        try {
          const v = await api.revealSecret(uid, props.secret.ref);
          if (uid === props.uid) setValue(v);
        } catch (e) {
          setValue("");
          toast(errorMessage(e), "error");
        }
      },
    ),
  );
  const copy = async () => {
    try {
      props.onCopied(fieldLabel(props.secret), (await api.copySecret(props.uid, props.secret.ref)).clear_after_secs);
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <Row
      label={fieldLabel(props.secret)}
      actions={
        <button class="icon-btn" title="Copy" onClick={copy}>
          <Copy size={15} />
        </button>
      }
    >
      <span class="selectable block truncate font-mono text-[12px]" title={value()}>
        {value() ?? "…"}
      </span>
    </Row>
  );
}

function Attachments(props: { uid: string; items: AttachmentMeta[]; canAdd: boolean; onChanged?: () => void }) {
  const compact = useContext(Compact);
  const [busy, setBusy] = createSignal<string>();
  const [removing, setRemoving] = createSignal<AttachmentMeta>();

  const add = async () => {
    setBusy("add");
    try {
      const res = await api.attachmentUpload(props.uid);
      if (res.count > 0) {
        toast(res.count === 1 ? "File attached" : `${res.count} files attached`, "success");
        props.onChanged?.();
      }
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy();
    }
  };

  const save = async (a: AttachmentMeta) => {
    setBusy(a.id);
    try {
      const res = await api.saveAttachment(props.uid, a.id, a.name || a.title || "attachment");
      if (res) toast(`Saved to ${res.path}`, "success");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy();
    }
  };

  return (
    <Show when={props.items.length > 0 || props.canAdd}>
      <div class={compact ? "mt-2" : "card mt-4 px-5 py-4"}>
        <div class="flex items-center justify-between">
          <span class="text-[11.5px] font-medium text-zinc-500">Attachments</span>
          <Show when={props.canAdd}>
            <button class="btn-ghost h-7 px-2 text-[12px]" disabled={!!busy()} onClick={add}>
              <Show when={busy() === "add"} fallback={<Plus size={14} />}>
                <LoaderCircle size={14} class="animate-spin" />
              </Show>
              Add files…
            </button>
          </Show>
        </div>
        <div class="mt-1">
          <For each={props.items}>
            {(a) => (
              <div class="group flex h-8 items-center gap-2 text-[13px]">
                <Paperclip size={14} class="shrink-0 text-zinc-400" />
                <span class="min-w-0 truncate" title={a.title && a.title !== a.name ? a.title : undefined}>
                  {a.name || a.title || a.id}
                </span>
                <span class="shrink-0 text-[11.5px] text-zinc-500">{formatSize(a.size)}</span>
                <button
                  class="btn-ghost ml-auto h-7 shrink-0 px-2 text-[12px]"
                  disabled={!!busy()}
                  onClick={() => save(a)}
                >
                  <Show when={busy() === a.id} fallback={<Download size={14} />}>
                    <LoaderCircle size={14} class="animate-spin" />
                  </Show>
                  Save…
                </button>
                <Show when={props.canAdd}>
                  <button class="icon-btn shrink-0" title="Delete attachment" disabled={!!busy()} onClick={() => setRemoving(a)}>
                    <Trash2 size={14} />
                  </button>
                </Show>
              </div>
            )}
          </For>
        </div>
        <Show when={removing()}>
          {(a) => (
            <ConfirmDialog
              title="Delete attachment?"
              message={<>“{a().name || a().title}” will be removed from this entry.</>}
              confirm="Delete"
              danger
              onConfirm={async () => {
                try {
                  await api.attachmentDelete(props.uid, a().id);
                  props.onChanged?.();
                } catch (e) {
                  toast(errorMessage(e), "error");
                }
              }}
              onClose={() => setRemoving()}
            />
          )}
        </Show>
      </div>
    </Show>
  );
}
