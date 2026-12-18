import { getCurrentWindow } from "@tauri-apps/api/window";
import { Copy, Minus, Square, X } from "lucide-solid";
import { createSignal, onCleanup, onMount, type JSX } from "solid-js";

export function TitleBar(props: { children?: JSX.Element }) {
  const win = getCurrentWindow();
  const [maximized, setMaximized] = createSignal(false);

  onMount(() => {
    void win.isMaximized().then(setMaximized);
    const listener = win.onResized(async () => setMaximized(await win.isMaximized()));
    onCleanup(() => void listener.then((off) => off()));
  });

  return (
    <header
      data-tauri-drag-region
      class="flex h-10 shrink-0 items-center gap-3 border-b border-zinc-200 bg-white/70 pl-3 backdrop-blur dark:border-zinc-800/80 dark:bg-zinc-950/70"
    >
      <div data-tauri-drag-region class="flex items-center gap-2 text-[12.5px] font-semibold tracking-tight">
        <Logo />
        <span data-tauri-drag-region>KeeperPass</span>
      </div>
      <div data-tauri-drag-region class="flex min-w-0 flex-1 items-center justify-end gap-1">
        {props.children}
      </div>
      <div class="flex h-full">
        <WindowButton label="Minimize" onClick={() => win.minimize()}>
          <Minus size={15} stroke-width={1.6} />
        </WindowButton>
        <WindowButton label={maximized() ? "Restore" : "Maximize"} onClick={() => win.toggleMaximize()}>
          {maximized() ? <Copy size={13} stroke-width={1.6} /> : <Square size={12} stroke-width={1.6} />}
        </WindowButton>
        <WindowButton label="Close to tray" danger onClick={() => win.hide()}>
          <X size={16} stroke-width={1.6} />
        </WindowButton>
      </div>
    </header>
  );
}

function WindowButton(props: { label: string; danger?: boolean; onClick: () => void; children: JSX.Element }) {
  return (
    <button
      type="button"
      title={props.label}
      aria-label={props.label}
      onClick={props.onClick}
      class="flex h-full w-11 items-center justify-center text-zinc-500 transition-colors hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
      classList={{
        "hover:bg-zinc-200 dark:hover:bg-zinc-800": !props.danger,
        "hover:bg-red-600 hover:!text-white": !!props.danger,
      }}
    >
      {props.children}
    </button>
  );
}

export function Logo(props: { size?: number }) {
  const s = () => props.size ?? 18;
  return (
    <svg width={s()} height={s()} viewBox="0 0 512 512" aria-hidden="true">
      <defs>
        <linearGradient id="kp-logo" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stop-color="#6366f1" />
          <stop offset="1" stop-color="#312e81" />
        </linearGradient>
      </defs>
      <rect x="16" y="16" width="480" height="480" rx="112" fill="url(#kp-logo)" />
      <circle cx="200" cy="232" r="88" fill="none" stroke="#fff" stroke-width="44" />
      <path
        d="M262 294 L384 416 M330 362 L372 320 M358 390 L392 356"
        stroke="#fff"
        stroke-width="44"
        stroke-linecap="round"
      />
    </svg>
  );
}
