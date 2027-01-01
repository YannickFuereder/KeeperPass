import { Lock, LogOut } from "lucide-solid";
import { createSignal, For, onMount, Show, type JSX } from "solid-js";
import { api, errorMessage } from "../lib/api";
import { toast } from "../lib/toast";
import type { Settings, UpdateStatus } from "../lib/types";
import { Modal } from "./Modal";

const LOCK_OPTIONS = [1, 2, 5, 10, 15, 30, 60, 120, 240];
const CLIPBOARD_OPTIONS = [5, 10, 15, 20, 30, 45, 60, 120];

const APP_SHORTCUTS: [string, string][] = [
  ["Ctrl F", "Search"],
  ["Ctrl N", "New entry"],
  ["Ctrl E / Enter", "Edit entry"],
  ["Del", "Delete entry"],
  ["Ctrl B", "Copy user name"],
  ["Ctrl C", "Copy password"],
  ["Ctrl T", "Copy one-time code"],
  ["Ctrl U", "Open URL"],
  ["Ctrl V", "Auto-Type selected entry"],
  ["Ctrl S", "Save (in the editor)"],
  ["Ctrl L", "Lock"],
];

export function SettingsDialog(props: { settings: Settings; onSaved: (s: Settings) => void; onClose: () => void }) {
  const [s, setS] = createSignal<Settings>({ ...props.settings });
  const [saving, setSaving] = createSignal(false);
  const set = <K extends keyof Settings>(k: K, v: Settings[K]) => setS({ ...s(), [k]: v });

  const save = async () => {
    setSaving(true);
    try {
      props.onSaved(await api.setSettings(s()));
      props.onClose();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title="Settings"
      width="560px"
      onClose={props.onClose}
      footer={
        <>
          <button class="btn-ghost h-8 px-2.5 text-[12.5px]" onClick={() => api.lock()}>
            <Lock size={14} /> Lock now
          </button>
          <button
            class="btn-ghost h-8 px-2.5 text-[12.5px] text-red-600 dark:text-red-400"
            onClick={() => api.logout().catch((e) => toast(errorMessage(e), "error"))}
          >
            <LogOut size={14} /> Sign out
          </button>
          <div class="flex-1" />
          <button class="btn-secondary h-8 px-3 text-[12.5px]" onClick={props.onClose}>
            Cancel
          </button>
          <button class="btn-primary h-8 px-3 text-[12.5px]" disabled={saving()} onClick={save}>
            Save
          </button>
        </>
      }
    >
      <div class="space-y-6 px-5 py-4 text-[13px]">
        <Section title="Security">
          <Option label="Lock after inactivity" hint="Also locks when Windows locks or goes to sleep.">
            <select
              class="input h-8 w-36"
              value={Math.round(s().idle_lock_secs / 60)}
              onChange={(e) => set("idle_lock_secs", Number(e.currentTarget.value) * 60)}
            >
              <For each={LOCK_OPTIONS}>{(m) => <option value={m}>{m < 60 ? `${m} min` : `${m / 60} h`}</option>}</For>
            </select>
          </Option>
          <Option label="Clear clipboard after" hint="Only if the clipboard still holds what KeeperPass copied.">
            <select
              class="input h-8 w-36"
              value={s().clipboard_clear_secs}
              onChange={(e) => set("clipboard_clear_secs", Number(e.currentTarget.value))}
            >
              <For each={CLIPBOARD_OPTIONS}>{(v) => <option value={v}>{v} s</option>}</For>
            </select>
          </Option>
        </Section>

        <Section title="Window">
          <Option label="Closing the window" hint="Hidden or minimized, KeeperPass keeps running and its hotkeys keep working.">
            <select
              class="input h-8 w-44"
              value={s().close_action}
              onChange={(e) => set("close_action", e.currentTarget.value as Settings["close_action"])}
            >
              <option value="tray">Hides it to the tray</option>
              <option value="minimize">Minimizes it to the taskbar</option>
              <option value="quit">Quits KeeperPass</option>
            </select>
          </Option>
        </Section>

        <Section title="Auto-Type">
          <Option label="Global hotkey" hint="Types into the window in front, picking the entry by window title.">
            <HotkeyInput value={s().autotype_hotkey} onChange={(v) => set("autotype_hotkey", v)} />
          </Option>
          <Option label="Default sequence" hint="Used when an entry has no sequence of its own.">
            <input
              class="input h-8 w-64 font-mono text-[12px]"
              spellcheck={false}
              value={s().autotype_sequence}
              onInput={(e) => set("autotype_sequence", e.currentTarget.value)}
            />
          </Option>
          <p class="text-[11.5px] leading-relaxed text-zinc-500">
            Placeholders: <code>{"{USERNAME} {PASSWORD} {TOTP} {URL} {TITLE} {NOTES} {S:Field}"}</code>; keys{" "}
            <code>{"{TAB} {ENTER} {UP} {F5} {DELAY 500} {DELAY=20} {VKEY 13} {CLEARFIELD}"}</code>; modifiers{" "}
            <code>^</code> Ctrl, <code>%</code> Alt, <code>+</code> Shift, <code>~</code> Enter.
          </p>
        </Section>

        <Section title="Quick search">
          <Option label="Global hotkey" hint="Opens the search popup from anywhere.">
            <HotkeyInput value={s().quick_hotkey} onChange={(v) => set("quick_hotkey", v)} />
          </Option>
          <Option label="Enter does" hint="Entries with a default action, such as Remote Desktop, run that instead. Tab shows every action.">
            <select
              class="input h-8 w-44"
              value={s().quick_action}
              onChange={(e) => set("quick_action", e.currentTarget.value as Settings["quick_action"])}
            >
              <option value="autotype">Auto-Type</option>
              <option value="copy-password">Copy password</option>
              <option value="open-url">Open URL</option>
            </select>
          </Option>
        </Section>

        <Section title="Updates">
          <Option label="Check for updates automatically" hint="Downloads new versions in the background. They install when you restart.">
            <input type="checkbox" class="h-4 w-4" checked={s().auto_update} onChange={(e) => set("auto_update", e.currentTarget.checked)} />
          </Option>
          <UpdateRow />
        </Section>

        <Section title="Keyboard shortcuts">
          <div class="grid grid-cols-2 gap-x-6 gap-y-1.5 text-[12.5px]">
            <For each={APP_SHORTCUTS}>
              {([keys, label]) => (
                <div class="flex items-center justify-between gap-3">
                  <span class="text-zinc-600 dark:text-zinc-400">{label}</span>
                  <span class="kbd">{keys}</span>
                </div>
              )}
            </For>
            <div class="flex items-center justify-between gap-3">
              <span class="text-zinc-600 dark:text-zinc-400">Lock (global)</span>
              <span class="kbd">Ctrl Alt L</span>
            </div>
          </div>
        </Section>
      </div>
    </Modal>
  );
}

export function Section(props: { title: string; children: JSX.Element }) {
  return (
    <section class="space-y-3">
      <h3 class="text-[11px] font-semibold uppercase tracking-wider text-zinc-500">{props.title}</h3>
      {props.children}
    </section>
  );
}

export function Option(props: { label: string; hint: string; children: JSX.Element }) {
  return (
    <div class="flex items-center justify-between gap-4">
      <div>
        <div class="font-medium">{props.label}</div>
        <div class="mt-0.5 text-[11.5px] text-zinc-500">{props.hint}</div>
      </div>
      {props.children}
    </div>
  );
}

function UpdateRow() {
  const [status, setStatus] = createSignal<UpdateStatus>();
  const [text, setText] = createSignal<string>();
  const [checking, setChecking] = createSignal(false);
  onMount(() => void api.updateStatus().then(setStatus, () => {}));
  const check = async () => {
    setChecking(true);
    setText("Checking…");
    try {
      const info = await api.updateCheck();
      setText(info ? `Version ${info.version} is ready. Restart from the status bar to install it.` : "KeeperPass is up to date.");
      setStatus(await api.updateStatus());
    } catch (e) {
      setText(errorMessage(e));
    } finally {
      setChecking(false);
    }
  };
  return (
    <div class="flex items-center justify-between gap-4 text-[12px] text-zinc-500">
      <span>
        Version {status()?.current_version ?? "…"}
        <Show when={text()}>{(t) => <> · {t()}</>}</Show>
        <Show when={status() && !status()!.configured}> · updates are not set up in this build</Show>
      </span>
      <button class="btn-secondary h-8 shrink-0 px-3 text-[12.5px]" disabled={checking() || !status()?.configured} onClick={check}>
        Check now
      </button>
    </div>
  );
}

/** Records a key combination by pressing it. Stored in the global-shortcut format ("ctrl+alt+a"). */
function HotkeyInput(props: { value: string; onChange: (v: string) => void }) {
  const [recording, setRecording] = createSignal(false);
  const pretty = (v: string) =>
    v
      .split("+")
      .map((p) => (p.length === 1 ? p.toUpperCase() : p.charAt(0).toUpperCase() + p.slice(1)))
      .join(" + ");
  const onKey = (e: KeyboardEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.key === "Escape") return setRecording(false);
    if (["Control", "Alt", "Shift", "Meta"].includes(e.key)) return;
    const mods = [e.ctrlKey && "ctrl", e.altKey && "alt", e.shiftKey && "shift", e.metaKey && "super"].filter(Boolean);
    if (mods.length === 0) return;
    const code = e.code.startsWith("Key") ? e.code.slice(3).toLowerCase() : e.code.startsWith("Digit") ? e.code.slice(5) : e.code.toLowerCase();
    props.onChange([...mods, code].join("+"));
    setRecording(false);
  };
  return (
    <button
      class="input flex h-8 w-44 items-center justify-center text-[12.5px]"
      classList={{ "ring-2 ring-accent-500": recording() }}
      data-capture-keys={recording() ? "" : undefined}
      onClick={() => setRecording(true)}
      onBlur={() => setRecording(false)}
      onKeyDown={(e) => recording() && onKey(e)}
    >
      {recording() ? "Press the keys…" : pretty(props.value)}
    </button>
  );
}
