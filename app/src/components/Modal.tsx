import { X } from "lucide-solid";
import { createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Portal } from "solid-js/web";

export function Modal(props: {
  title: string;
  width?: string;
  onClose: () => void;
  children: JSX.Element;
  footer?: JSX.Element;
}) {
  onMount(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !document.activeElement?.closest("[data-capture-keys]")) {
        e.stopPropagation();
        props.onClose();
      }
    };
    window.addEventListener("keydown", key, true);
    onCleanup(() => window.removeEventListener("keydown", key, true));
  });

  return (
    <Portal>
      <div
        class="animate-fade-in fixed inset-0 z-40 flex items-center justify-center bg-black/45 p-6"
        onMouseDown={(e) => e.target === e.currentTarget && props.onClose()}
      >
        <div
          class="card flex max-h-full flex-col p-0 shadow-2xl"
          style={{ width: props.width ?? "440px" }}
          role="dialog"
          aria-label={props.title}
        >
          <div class="flex shrink-0 items-center justify-between border-b border-zinc-200 px-5 py-3 dark:border-zinc-800">
            <h2 class="text-[14px] font-semibold">{props.title}</h2>
            <button class="icon-btn" title="Close" onClick={props.onClose}>
              <X size={15} />
            </button>
          </div>
          <div class="min-h-0 flex-1 overflow-y-auto">{props.children}</div>
          <Show when={props.footer}>
            <div class="flex shrink-0 items-center gap-2 border-t border-zinc-200 px-5 py-3 dark:border-zinc-800">
              {props.footer}
            </div>
          </Show>
        </div>
      </div>
    </Portal>
  );
}

export function ConfirmDialog(props: {
  title: string;
  message: JSX.Element;
  confirm: string;
  danger?: boolean;
  onConfirm: () => Promise<void> | void;
  onClose: () => void;
}) {
  const [busy, setBusy] = createSignal(false);
  const run = async () => {
    setBusy(true);
    try {
      await props.onConfirm();
      props.onClose();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      title={props.title}
      onClose={props.onClose}
      footer={
        <>
          <div class="flex-1" />
          <button class="btn-secondary h-8 px-3 text-[12.5px]" onClick={props.onClose}>
            Cancel
          </button>
          <button
            ref={(el) => setTimeout(() => el.focus())}
            class="btn-primary h-8 px-3 text-[12.5px]"
            classList={{ "!bg-red-600 hover:!bg-red-700": !!props.danger }}
            disabled={busy()}
            onClick={run}
          >
            {props.confirm}
          </button>
        </>
      }
    >
      <div class="px-5 py-4 text-[13px] text-zinc-600 dark:text-zinc-300">{props.message}</div>
    </Modal>
  );
}

export function InputDialog(props: {
  title: string;
  label: string;
  value?: string;
  confirm: string;
  extra?: JSX.Element;
  onConfirm: (value: string) => Promise<void> | void;
  onClose: () => void;
}) {
  const [value, setValue] = createSignal(props.value ?? "");
  const [busy, setBusy] = createSignal(false);
  const run = async () => {
    if (!value().trim()) return;
    setBusy(true);
    try {
      await props.onConfirm(value().trim());
      props.onClose();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      title={props.title}
      onClose={props.onClose}
      footer={
        <>
          <div class="flex-1" />
          <button class="btn-secondary h-8 px-3 text-[12.5px]" onClick={props.onClose}>
            Cancel
          </button>
          <button class="btn-primary h-8 px-3 text-[12.5px]" disabled={busy() || !value().trim()} onClick={run}>
            {props.confirm}
          </button>
        </>
      }
    >
      <div class="space-y-3 px-5 py-4">
        <label class="block">
          <span class="label">{props.label}</span>
          <input
            ref={(el) => setTimeout(() => el.select())}
            class="input mt-1 h-9"
            value={value()}
            onInput={(e) => setValue(e.currentTarget.value)}
            onKeyDown={(e) => e.key === "Enter" && run()}
          />
        </label>
        {props.extra}
      </div>
    </Modal>
  );
}

export type FolderChoice = { uid: string | null; path: string; depth: number; shared: boolean };

export function FolderPickerDialog(props: {
  title: string;
  folders: FolderChoice[];
  confirm: string;
  onConfirm: (uid: string | null) => Promise<void> | void;
  onClose: () => void;
}) {
  const [filter, setFilter] = createSignal("");
  const [picked, setPicked] = createSignal<string | null | undefined>(undefined);
  const [busy, setBusy] = createSignal(false);
  const list = () => {
    const q = filter().trim().toLowerCase();
    return q ? props.folders.filter((f) => f.path.toLowerCase().includes(q)) : props.folders;
  };
  const run = async () => {
    if (picked() === undefined) return;
    setBusy(true);
    try {
      await props.onConfirm(picked()!);
      props.onClose();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      title={props.title}
      width="480px"
      onClose={props.onClose}
      footer={
        <>
          <div class="flex-1" />
          <button class="btn-secondary h-8 px-3 text-[12.5px]" onClick={props.onClose}>
            Cancel
          </button>
          <button class="btn-primary h-8 px-3 text-[12.5px]" disabled={busy() || picked() === undefined} onClick={run}>
            {props.confirm}
          </button>
        </>
      }
    >
      <div class="px-5 pt-4">
        <input
          ref={(el) => setTimeout(() => el.focus())}
          class="input h-8 text-[12.5px]"
          placeholder="Filter folders"
          value={filter()}
          onInput={(e) => setFilter(e.currentTarget.value)}
        />
      </div>
      <div class="h-80 overflow-y-auto px-3 py-2 text-[13px]">
        <For each={list()}>
          {(f) => (
            <div
              class="flex h-7 cursor-default items-center truncate rounded px-2"
              classList={{
                "bg-accent-600 text-white": picked() === f.uid,
                "hover:bg-zinc-200/70 dark:hover:bg-zinc-800/70": picked() !== f.uid,
              }}
              style={{ "padding-left": `${8 + (filter() ? 0 : f.depth * 14)}px` }}
              onClick={() => setPicked(f.uid)}
              onDblClick={() => {
                setPicked(f.uid);
                void run();
              }}
            >
              {filter() ? f.path : f.path.split(" / ").pop()}
              <Show when={f.shared}>
                <span class="ml-2 text-[11px] opacity-60">shared</span>
              </Show>
            </div>
          )}
        </For>
      </div>
    </Modal>
  );
}
