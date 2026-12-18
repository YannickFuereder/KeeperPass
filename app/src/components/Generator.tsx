import { Copy, RefreshCw } from "lucide-solid";
import { createEffect, createSignal, on, Show } from "solid-js";
import { api, errorMessage } from "../lib/api";
import { toast } from "../lib/toast";
import type { GeneratorOptions } from "../lib/types";
import { Modal } from "./Modal";

const KEY = "kp.generator";

export const DEFAULT_OPTIONS: GeneratorOptions = {
  mode: "password",
  length: 20,
  lower: true,
  upper: true,
  digits: true,
  symbols_enabled: true,
  symbols: "",
  exclude_lookalikes: false,
  words: 5,
  separator: "-",
  capitalize: true,
  number: true,
};

export function loadGeneratorOptions(): GeneratorOptions {
  try {
    return { ...DEFAULT_OPTIONS, ...JSON.parse(localStorage.getItem(KEY) ?? "{}") };
  } catch {
    return DEFAULT_OPTIONS;
  }
}

/** Generates with the saved default options (used by the inline button on password fields). */
export function quickGenerate(): Promise<string> {
  return api.generate(loadGeneratorOptions());
}

/** Rough entropy in bits, from the character pool or the word list size (EFF large list: 7776). */
function entropy(o: GeneratorOptions): number {
  if (o.mode === "passphrase") return Math.round(o.words * Math.log2(7776) + (o.number ? Math.log2(10) : 0));
  let pool = 0;
  if (o.lower) pool += o.exclude_lookalikes ? 24 : 26;
  if (o.upper) pool += o.exclude_lookalikes ? 24 : 26;
  if (o.digits) pool += o.exclude_lookalikes ? 8 : 10;
  if (o.symbols_enabled) pool += o.symbols ? new Set(o.symbols).size : 25;
  return pool ? Math.round(o.length * Math.log2(pool)) : 0;
}

function strength(bits: number): { label: string; color: string; pct: number } {
  const pct = Math.min(100, (bits / 128) * 100);
  if (bits < 50) return { label: "Weak", color: "bg-red-500", pct };
  if (bits < 80) return { label: "Fair", color: "bg-amber-500", pct };
  if (bits < 110) return { label: "Strong", color: "bg-emerald-500", pct };
  return { label: "Very strong", color: "bg-emerald-600", pct };
}

/** The generator. With `onUse` it fills a field; without, it copies. */
export function GeneratorDialog(props: { onUse?: (value: string) => void; onClose: () => void; copiedSecs?: (s: number) => void }) {
  const [o, setO] = createSignal<GeneratorOptions>(loadGeneratorOptions());
  const [value, setValue] = createSignal("");
  const [error, setError] = createSignal<string>();
  const set = <K extends keyof GeneratorOptions>(k: K, v: GeneratorOptions[K]) => setO({ ...o(), [k]: v });

  const generate = async () => {
    try {
      setValue(await api.generate(o()));
      setError();
    } catch (e) {
      setError(errorMessage(e));
    }
  };
  createEffect(on(o, () => void generate()));

  const saveDefaults = () => {
    localStorage.setItem(KEY, JSON.stringify(o()));
    toast("Saved as default", "success");
  };

  const copy = async () => {
    try {
      const r = await api.copyText(value());
      props.copiedSecs?.(r.clear_after_secs);
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const bits = () => entropy(o());
  const s = () => strength(bits());

  return (
    <Modal
      title="Password generator"
      width="480px"
      onClose={() => {
        setValue("");
        props.onClose();
      }}
      footer={
        <>
          <button class="btn-ghost h-8 px-2.5 text-[12.5px]" onClick={saveDefaults}>
            Save as default
          </button>
          <div class="flex-1" />
          <Show
            when={props.onUse}
            fallback={
              <button class="btn-primary h-8 px-3 text-[12.5px]" disabled={!value()} onClick={copy}>
                <Copy size={14} /> Copy
              </button>
            }
          >
            <button class="btn-secondary h-8 px-3 text-[12.5px]" onClick={props.onClose}>
              Cancel
            </button>
            <button
              class="btn-primary h-8 px-3 text-[12.5px]"
              disabled={!value()}
              onClick={() => {
                props.onUse!(value());
                props.onClose();
              }}
            >
              Use password
            </button>
          </Show>
        </>
      }
    >
      <div class="space-y-4 px-5 py-4 text-[13px]">
        <div class="flex items-center gap-2">
          <div class="selectable min-h-10 min-w-0 flex-1 break-all rounded-md border border-zinc-200 bg-zinc-50 px-3 py-2 font-mono text-[14px] dark:border-zinc-700 dark:bg-zinc-900">
            {error() ?? value()}
          </div>
          <button class="icon-btn" title="Generate again" onClick={generate}>
            <RefreshCw size={15} />
          </button>
        </div>
        <div>
          <div class="h-1.5 overflow-hidden rounded-full bg-zinc-200 dark:bg-zinc-800">
            <div class={`h-full ${s().color}`} style={{ width: `${s().pct}%` }} />
          </div>
          <div class="mt-1 flex justify-between text-[11.5px] text-zinc-500">
            <span>{s().label}</span>
            <span>~{bits()} bits</span>
          </div>
        </div>

        <div class="flex gap-1 rounded-md bg-zinc-100 p-0.5 dark:bg-zinc-800">
          <For2 items={["password", "passphrase"] as const} value={o().mode} onChange={(m) => set("mode", m)} />
        </div>

        <Show
          when={o().mode === "password"}
          fallback={
            <div class="space-y-3">
              <Slider label="Words" min={5} max={9} value={o().words} onChange={(v) => set("words", v)} />
              <label class="flex items-center justify-between">
                <span>Separator</span>
                <input class="input h-8 w-20 text-center" maxLength={3} value={o().separator} onInput={(e) => set("separator", e.currentTarget.value)} />
              </label>
              <Check label="Capitalize words" checked={o().capitalize} onChange={(v) => set("capitalize", v)} />
              <Check label="Add a number" checked={o().number} onChange={(v) => set("number", v)} />
            </div>
          }
        >
          <div class="space-y-3">
            <Slider label="Length" min={6} max={64} value={o().length} onChange={(v) => set("length", v)} />
            <div class="grid grid-cols-2 gap-2">
              <Check label="Lowercase (a-z)" checked={o().lower} onChange={(v) => set("lower", v)} />
              <Check label="Uppercase (A-Z)" checked={o().upper} onChange={(v) => set("upper", v)} />
              <Check label="Digits (0-9)" checked={o().digits} onChange={(v) => set("digits", v)} />
              <Check label="Symbols" checked={o().symbols_enabled} onChange={(v) => set("symbols_enabled", v)} />
            </div>
            <Show when={o().symbols_enabled}>
              <label class="flex items-center justify-between gap-3">
                <span class="shrink-0">Symbol set</span>
                <input
                  class="input h-8 font-mono text-[12.5px]"
                  placeholder="!@#$%^&*()-_=+[]{};:,.?/~"
                  value={o().symbols ?? ""}
                  onChange={(e) => set("symbols", e.currentTarget.value)}
                />
              </label>
            </Show>
            <Check label="Exclude look-alikes (I l 1 O 0 o)" checked={o().exclude_lookalikes} onChange={(v) => set("exclude_lookalikes", v)} />
          </div>
        </Show>
      </div>
    </Modal>
  );
}

function For2<T extends string>(props: { items: readonly T[]; value: T; onChange: (v: T) => void }) {
  return (
    <>
      {props.items.map((item) => (
        <button
          class="h-7 flex-1 rounded text-[12.5px] capitalize"
          classList={{
            "bg-white shadow-sm dark:bg-zinc-700": props.value === item,
            "text-zinc-500": props.value !== item,
          }}
          onClick={() => props.onChange(item)}
        >
          {item}
        </button>
      ))}
    </>
  );
}

function Slider(props: { label: string; min: number; max: number; value: number; onChange: (v: number) => void }) {
  return (
    <label class="flex items-center gap-3">
      <span class="w-16 shrink-0">{props.label}</span>
      <input
        type="range"
        class="flex-1 accent-[var(--color-accent-600)]"
        min={props.min}
        max={props.max}
        value={props.value}
        onInput={(e) => props.onChange(Number(e.currentTarget.value))}
      />
      <span class="w-8 text-right tabular-nums">{props.value}</span>
    </label>
  );
}

function Check(props: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label class="flex cursor-default items-center gap-2">
      <input
        type="checkbox"
        class="h-4 w-4 accent-[var(--color-accent-600)]"
        checked={props.checked}
        onChange={(e) => props.onChange(e.currentTarget.checked)}
      />
      <span>{props.label}</span>
    </label>
  );
}
