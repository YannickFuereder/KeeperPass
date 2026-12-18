import { For, onCleanup, onMount, Show } from "solid-js";
import { Portal } from "solid-js/web";

export type MenuItem =
  | { label: string; shortcut?: string; disabled?: boolean; run: () => void }
  | "separator";

export function ContextMenu(props: { x: number; y: number; items: MenuItem[]; onClose: () => void }) {
  let el!: HTMLDivElement;

  onMount(() => {
    // Keep the menu inside the window, also when items arrive later (plugin actions).
    const fit = () => {
      const r = el.getBoundingClientRect();
      el.style.left = `${r.width + props.x > window.innerWidth - 4 ? Math.max(4, window.innerWidth - r.width - 4) : props.x}px`;
      el.style.top = `${props.y + r.height > window.innerHeight - 4 ? Math.max(4, props.y - r.height) : props.y}px`;
    };
    fit();
    const observer = new ResizeObserver(fit);
    observer.observe(el);
    onCleanup(() => observer.disconnect());
    el.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus();

    const close = (e: Event) => {
      if (!el.contains(e.target as Node)) props.onClose();
    };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") props.onClose();
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        const buttons = [...el.querySelectorAll<HTMLButtonElement>("button:not(:disabled)")];
        const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
        const next = e.key === "ArrowDown" ? (i + 1) % buttons.length : (i - 1 + buttons.length) % buttons.length;
        buttons[next]?.focus();
      }
    };
    window.addEventListener("mousedown", close, true);
    window.addEventListener("keydown", key, true);
    window.addEventListener("blur", props.onClose);
    onCleanup(() => {
      window.removeEventListener("mousedown", close, true);
      window.removeEventListener("keydown", key, true);
      window.removeEventListener("blur", props.onClose);
    });
  });

  return (
    <Portal>
      <div
        ref={el}
        role="menu"
        class="animate-fade-in fixed z-50 min-w-52 rounded-lg border border-zinc-200 bg-white p-1 text-[12.5px] shadow-xl dark:border-zinc-700 dark:bg-zinc-850 dark:bg-zinc-900"
        style={{ left: `${props.x}px`, top: `${props.y}px` }}
      >
        <For each={props.items}>
          {(item) =>
            item === "separator" ? (
              <div class="my-1 h-px bg-zinc-200 dark:bg-zinc-700" />
            ) : (
              <button
                role="menuitem"
                class="flex w-full items-center justify-between gap-6 rounded-md px-2.5 py-1.5 text-left outline-none enabled:hover:bg-accent-600 enabled:hover:text-white enabled:focus:bg-accent-600 enabled:focus:text-white disabled:text-zinc-400 dark:disabled:text-zinc-600"
                disabled={item.disabled}
                onClick={() => {
                  props.onClose();
                  item.run();
                }}
              >
                <span>{item.label}</span>
                <Show when={item.shortcut}>
                  <span class="text-[11px] opacity-60">{item.shortcut}</span>
                </Show>
              </button>
            )
          }
        </For>
      </div>
    </Portal>
  );
}
