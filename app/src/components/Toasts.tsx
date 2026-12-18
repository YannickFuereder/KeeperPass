import { CircleAlert, CircleCheck, Info } from "lucide-solid";
import { For } from "solid-js";
import { toasts } from "../lib/toast";

export function Toasts() {
  return (
    <div class="pointer-events-none fixed bottom-4 left-1/2 z-50 flex -translate-x-1/2 flex-col items-center gap-2">
      <For each={toasts()}>
        {(t) => (
          <div
            role="status"
            class="animate-slide-up flex items-center gap-2 rounded-full border px-4 py-2 text-[12.5px] font-medium shadow-lg backdrop-blur"
            classList={{
              "border-zinc-200 bg-white/90 text-zinc-800 dark:border-zinc-700 dark:bg-zinc-800/90 dark:text-zinc-100":
                t.kind !== "error",
              "border-red-200 bg-red-50/95 text-red-700 dark:border-red-900 dark:bg-red-950/90 dark:text-red-200":
                t.kind === "error",
            }}
          >
            {t.kind === "success" ? (
              <CircleCheck size={15} class="text-emerald-500" />
            ) : t.kind === "error" ? (
              <CircleAlert size={15} />
            ) : (
              <Info size={15} class="text-accent-500" />
            )}
            {t.text}
          </div>
        )}
      </For>
    </div>
  );
}
