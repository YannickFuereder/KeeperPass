import { Dices, Eye, EyeOff, LoaderCircle, Plus, Trash2 } from "lucide-solid";
import { createSignal, For, Index, Match, onCleanup, onMount, Show, Switch } from "solid-js";
import { createStore, produce, reconcile, unwrap } from "solid-js/store";
import { api, errorMessage } from "../lib/api";
import { fieldLabel, recordType } from "../lib/records";
import {
  convertFields,
  emptyFields,
  fieldInfo,
  hasValue,
  loadSchema,
  MULTILINE_TYPES,
  normalizeTotp,
  SECRET_ELEMENTS,
  SECRET_TYPES,
} from "../lib/schema";
import { toast } from "../lib/toast";
import { actionLabel, uniqueActions } from "../lib/plugins";
import type { EditField, FieldTypeInfo, FieldValue, PluginAction, RecordData, Schema } from "../lib/types";
import { GeneratorDialog } from "./Generator";
import { ConfirmDialog, Modal } from "./Modal";

const SEQ = "keeperpass:autotype";
const WIN = "keeperpass:autotype-window";
const URL_OVERRIDE = "keeperpass:url-override";
const DEFAULT_ACTION = "keeperpass:default-action";
const VPN = "keeperpass:vpn";
const isMeta = (label?: string | null) => !!label && label.toLowerCase().startsWith("keeperpass:");

const CUSTOM_TYPES = ["text", "secret", "multiline", "url", "login", "email", "phone", "pinCode", "oneTimeCode", "date"];

export function EntryEditor(props: {
  uid?: string;
  folderUid?: string | null;
  folderLabel?: string;
  onSaved: (uid: string) => void;
  onClose: () => void;
}) {
  const [schema, setSchema] = createSignal<Schema>();
  const [data, setData] = createStore<{ r?: RecordData }>({});
  const [saving, setSaving] = createSignal(false);
  const [dirty, setDirty] = createSignal(false);
  const [error, setError] = createSignal<string>();
  const [generatorFor, setGeneratorFor] = createSignal<(v: string) => void>();
  const [askDiscard, setAskDiscard] = createSignal(false);
  const [pluginActions, setPluginActions] = createSignal<PluginAction[]>([]);
  onMount(() => {
    if (props.uid) api.pluginActions(props.uid).then((a) => setPluginActions(uniqueActions(a)), () => {});
  });

  onMount(async () => {
    try {
      const s = await loadSchema();
      setSchema(s);
      if (props.uid) {
        setData("r", await api.recordGetFull(props.uid));
      } else {
        const type = s.record_types.some((t) => t.name === "login") ? "login" : (s.record_types[0]?.name ?? "login");
        setData("r", {
          kind: "typed",
          type,
          title: "",
          notes: "",
          fields: emptyFields(s, type),
          custom: [],
          folder_uid: props.folderUid ?? null,
        });
      }
    } catch (e) {
      setError(errorMessage(e));
    }
  });

  // Drop every value the editor held when it closes.
  onCleanup(() => setData(reconcile({})));

  const update = (fn: (r: RecordData) => void) => {
    setData("r", produce((r) => r && fn(r)));
    setDirty(true);
  };

  const close = () => {
    if (dirty()) setAskDiscard(true);
    else props.onClose();
  };

  const changeType = (type: string) => {
    const s = schema();
    const r = data.r;
    if (!s || !r || r.kind !== "typed") return;
    const next = convertFields(s, type, structuredClone(unwrap(r.fields)), structuredClone(unwrap(r.custom)));
    update((d) => {
      if (d.kind !== "typed") return;
      d.type = type;
      d.fields = next.fields;
      d.custom = next.custom;
    });
  };

  const save = async () => {
    const r = data.r;
    if (!r) return;
    if (!r.title.trim()) {
      toast("Enter a title.", "error");
      return;
    }
    const payload = structuredClone(unwrap(r)) as RecordData;
    if (payload.kind === "typed") {
      const clean = (f: EditField): EditField => ({
        ...f,
        values: f.values
          .map((v) => (f.type === "oneTimeCode" || f.type === "otp") && typeof v === "string" ? normalizeTotp(v) : v)
          .filter(hasValue),
      });
      payload.fields = payload.fields.map(clean);
      payload.custom = payload.custom.map(clean).filter((f) => f.values.length > 0 || f.label);
    } else {
      payload.totp = payload.totp ? normalizeTotp(payload.totp) : payload.totp;
      payload.custom = payload.custom.filter((c) => c.name.trim());
    }
    setSaving(true);
    try {
      const res = await api.recordSave(payload);
      setDirty(false);
      props.onSaved(res.uid);
      props.onClose();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setSaving(false);
    }
  };

  onMount(() => {
    const key = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.key.toLowerCase() === "s") {
        e.preventDefault();
        void save();
      }
    };
    window.addEventListener("keydown", key);
    onCleanup(() => window.removeEventListener("keydown", key));
  });

  const generate = (apply: (v: string) => void) => setGeneratorFor(() => apply);

  // KeeperPass settings live in custom fields with a "keeperpass:" label (SPEC §6.8).
  const getMeta = (label: string): string => {
    const r = data.r;
    if (!r) return "";
    if (r.kind === "typed") {
      const v = r.custom.find((f) => f.label?.toLowerCase() === label)?.values[0];
      return typeof v === "string" ? v : "";
    }
    return r.custom.find((c) => c.name.toLowerCase() === label)?.value ?? "";
  };
  const setMeta = (label: string, value: string) =>
    update((r) => {
      if (r.kind === "typed") {
        const i = r.custom.findIndex((f) => f.label?.toLowerCase() === label);
        if (!value) {
          if (i >= 0) r.custom.splice(i, 1);
        } else if (i >= 0) r.custom[i].values = [value];
        else r.custom.push({ type: "text", label, values: [value] });
      } else {
        const i = r.custom.findIndex((c) => c.name.toLowerCase() === label);
        if (!value) {
          if (i >= 0) r.custom.splice(i, 1);
        } else if (i >= 0) r.custom[i].value = value;
        else r.custom.push({ name: label, value });
      }
    });

  return (
    <Modal
      title={props.uid ? "Edit entry" : "New entry"}
      width="680px"
      onClose={close}
      footer={
        <>
          <Show when={!props.uid && props.folderLabel}>
            <span class="text-[12px] text-zinc-500">In {props.folderLabel}</span>
          </Show>
          <div class="flex-1" />
          <button class="btn-secondary h-8 px-3 text-[12.5px]" onClick={close}>
            Cancel
          </button>
          <button class="btn-primary h-8 px-3 text-[12.5px]" disabled={saving() || !data.r} onClick={save} title="Ctrl+S">
            <Show when={saving()}>
              <LoaderCircle size={14} class="animate-spin" />
            </Show>
            Save
          </button>
        </>
      }
    >
      <Show
        when={data.r && schema()}
        fallback={
          <div class="flex h-40 items-center justify-center text-[12.5px] text-zinc-500">
            {error() ?? <LoaderCircle size={18} class="animate-spin" />}
          </div>
        }
      >
        <div class="space-y-5 px-5 py-4 text-[13px]">
          <div class="flex gap-3">
            <label class="block min-w-0 flex-1">
              <span class="label">Title</span>
              <input
                ref={(el) => setTimeout(() => !props.uid && el.focus())}
                class="input mt-1 h-9 text-[14px] font-medium"
                value={data.r!.title}
                onInput={(e) => update((r) => (r.title = e.currentTarget.value))}
              />
            </label>
            <Show when={data.r!.kind === "typed"}>
              <label class="block w-52 shrink-0">
                <span class="label">Type</span>
                <select
                  class="input mt-1 h-9"
                  value={(data.r as { type: string }).type}
                  onChange={(e) => changeType(e.currentTarget.value)}
                >
                  <For each={schema()!.record_types}>
                    {(t) => <option value={t.name}>{recordType(t.name).label}</option>}
                  </For>
                </select>
              </label>
            </Show>
          </div>

          <Switch>
            <Match when={data.r!.kind === "typed" && data.r}>
              {(_) => (
                <>
                  <div class="space-y-3">
                    <Index each={(data.r as { fields: EditField[] }).fields}>
                      {(f, i) => (
                        <Show when={f().type !== "fileRef"}>
                          <FieldEditor
                            field={f()}
                            info={fieldInfo(schema()!, f().type)}
                            onChange={(values) =>
                              update((r) => r.kind === "typed" && (r.fields[i].values = values))
                            }
                            onGenerate={generate}
                          />
                        </Show>
                      )}
                    </Index>
                  </div>

                  <div>
                    <div class="mb-2 flex items-center justify-between">
                      <span class="text-[11.5px] font-semibold uppercase tracking-wider text-zinc-500">Custom fields</span>
                      <button
                        class="btn-ghost h-7 px-2 text-[12px]"
                        onClick={() =>
                          update((r) => r.kind === "typed" && r.custom.push({ type: "text", label: "", values: [] }))
                        }
                      >
                        <Plus size={14} /> Add field
                      </button>
                    </div>
                    <div class="space-y-3">
                      <Index each={(data.r as { custom: EditField[] }).custom}>
                        {(f, i) => (
                          <Show when={!isMeta(f().label)}>
                          <div class="rounded-md border border-zinc-200 p-2.5 dark:border-zinc-800">
                            <div class="mb-2 flex gap-2">
                              <input
                                class="input h-8 flex-1 text-[12.5px]"
                                placeholder="Label"
                                value={f().label ?? ""}
                                onInput={(e) =>
                                  update((r) => r.kind === "typed" && (r.custom[i].label = e.currentTarget.value))
                                }
                              />
                              <select
                                class="input h-8 w-36 text-[12.5px]"
                                value={f().type}
                                onChange={(e) =>
                                  update((r) => {
                                    if (r.kind !== "typed") return;
                                    r.custom[i].type = e.currentTarget.value;
                                    r.custom[i].values = [];
                                  })
                                }
                              >
                                <For each={CUSTOM_TYPES.includes(f().type) ? CUSTOM_TYPES : [f().type, ...CUSTOM_TYPES]}>
                                  {(t) => <option value={t}>{fieldLabel({ type: t })}</option>}
                                </For>
                              </select>
                              <button
                                class="icon-btn"
                                title="Remove field"
                                onClick={() => update((r) => r.kind === "typed" && r.custom.splice(i, 1))}
                              >
                                <Trash2 size={14} />
                              </button>
                            </div>
                            <FieldEditor
                              field={f()}
                              info={fieldInfo(schema()!, f().type)}
                              bare
                              onChange={(values) => update((r) => r.kind === "typed" && (r.custom[i].values = values))}
                              onGenerate={generate}
                            />
                          </div>
                          </Show>
                        )}
                      </Index>
                    </div>
                  </div>
                </>
              )}
            </Match>

            <Match when={data.r!.kind === "legacy"}>
              <LegacyFields
                data={data.r as Extract<RecordData, { kind: "legacy" }>}
                update={(fn) => update((r) => r.kind === "legacy" && fn(r))}
                onGenerate={generate}
              />
            </Match>
          </Switch>

          <details class="rounded-md border border-zinc-200 dark:border-zinc-800" open={!!getMeta(SEQ) || !!getMeta(WIN)}>
            <summary class="cursor-default px-3 py-2 text-[11.5px] font-semibold uppercase tracking-wider text-zinc-500">
              Auto-Type
            </summary>
            <div class="space-y-3 px-3 pb-3">
              <Labeled label="Sequence">
                <input
                  class="input h-9 font-mono text-[12.5px]"
                  spellcheck={false}
                  placeholder="Default: {USERNAME}{TAB}{PASSWORD}{ENTER}"
                  value={getMeta(SEQ)}
                  onInput={(e) => setMeta(SEQ, e.currentTarget.value)}
                />
              </Labeled>
              <Labeled label="Windows">
                <textarea
                  class="input min-h-16 py-2 font-mono text-[12.5px]"
                  spellcheck={false}
                  placeholder={"One pattern per line, e.g. *Remote Desktop*\nor //regex//. Empty: match by URL host or title."}
                  value={getMeta(WIN)}
                  onInput={(e) => setMeta(WIN, e.currentTarget.value)}
                />
              </Labeled>
            </div>
          </details>

          <details
            class="rounded-md border border-zinc-200 dark:border-zinc-800"
            open={!!getMeta(URL_OVERRIDE) || !!getMeta(DEFAULT_ACTION) || !!getMeta(VPN)}
          >
            <summary class="cursor-default px-3 py-2 text-[11.5px] font-semibold uppercase tracking-wider text-zinc-500">
              Plugins
            </summary>
            <div class="space-y-3 px-3 pb-3">
              <Labeled label="URL override">
                <input
                  class="input h-9 font-mono text-[12.5px]"
                  spellcheck={false}
                  placeholder={'Ctrl+U opens this instead, e.g. cmd://"C:\\Tools\\putty.exe" -ssh {USERNAME}@{HOST}'}
                  value={getMeta(URL_OVERRIDE)}
                  onInput={(e) => setMeta(URL_OVERRIDE, e.currentTarget.value)}
                />
              </Labeled>
              <Labeled label="Default action">
                <select
                  class="input h-9 text-[12.5px]"
                  value={getMeta(DEFAULT_ACTION)}
                  onChange={(e) => setMeta(DEFAULT_ACTION, e.currentTarget.value)}
                >
                  <option value="">None</option>
                  <Show when={getMeta(DEFAULT_ACTION) && !pluginActions().some((a) => a.reference === getMeta(DEFAULT_ACTION))}>
                    <option value={getMeta(DEFAULT_ACTION)}>{getMeta(DEFAULT_ACTION)}</option>
                  </Show>
                  <For each={pluginActions()}>
                    {(a) => <option value={a.reference}>{`${a.plugin_name}: ${actionLabel({ ...a, target: null })}`}</option>}
                  </For>
                </select>
              </Labeled>
              <Labeled label="Needs VPN">
                <input
                  class="input h-9 text-[12.5px]"
                  placeholder="e.g. Office VPN. Shown as a reminder before you connect."
                  value={getMeta(VPN)}
                  onInput={(e) => setMeta(VPN, e.currentTarget.value)}
                />
              </Labeled>
              <p class="text-[11.5px] leading-relaxed text-zinc-500">
                Placeholders: <code>{"{USERNAME} {PASSWORD} {HOST} {URL} {TITLE} {NOTES} {TOTP} {S:Field}"}</code>. Or{" "}
                <code>plugin:rdp/connect</code> to run a plugin action. The default action is listed first everywhere, and Enter in quick search runs it.
                These settings are saved as <code>keeperpass:</code> custom fields, so people you share the entry with get them too.
              </p>
            </div>
          </details>

          <label class="block">
            <span class="label">Notes</span>
            <textarea
              class="input mt-1 min-h-24 py-2 font-sans text-[13px] leading-relaxed"
              value={data.r!.notes ?? ""}
              onInput={(e) => update((r) => (r.notes = e.currentTarget.value))}
            />
          </label>
        </div>
      </Show>

      <Show when={askDiscard()}>
        <ConfirmDialog
          title="Discard changes?"
          message="Your changes to this entry have not been saved."
          confirm="Discard"
          danger
          onConfirm={() => props.onClose()}
          onClose={() => setAskDiscard(false)}
        />
      </Show>
      <Show when={generatorFor()}>
        {(apply) => <GeneratorDialog onUse={(v) => apply()(v)} onClose={() => setGeneratorFor()} />}
      </Show>
    </Modal>
  );
}

function LegacyFields(props: {
  data: Extract<RecordData, { kind: "legacy" }>;
  update: (fn: (r: Extract<RecordData, { kind: "legacy" }>) => void) => void;
  onGenerate: (apply: (v: string) => void) => void;
}) {
  return (
    <div class="space-y-3">
      <Labeled label="Username">
        <input class="input h-9" value={props.data.login ?? ""} onInput={(e) => props.update((r) => (r.login = e.currentTarget.value))} />
      </Labeled>
      <Labeled label="Password">
        <SecretInput
          value={props.data.password ?? ""}
          onChange={(v) => props.update((r) => (r.password = v))}
          onGenerate={() => props.onGenerate((v) => props.update((r) => (r.password = v)))}
        />
      </Labeled>
      <Labeled label="Website">
        <input class="input h-9" value={props.data.url ?? ""} onInput={(e) => props.update((r) => (r.url = e.currentTarget.value))} />
      </Labeled>
      <Labeled label="One-time code">
        <SecretInput
          value={props.data.totp ?? ""}
          placeholder="otpauth:// link or secret key"
          onChange={(v) => props.update((r) => (r.totp = v))}
        />
      </Labeled>
      <div>
        <div class="mb-2 flex items-center justify-between">
          <span class="text-[11.5px] font-semibold uppercase tracking-wider text-zinc-500">Custom fields</span>
          <button class="btn-ghost h-7 px-2 text-[12px]" onClick={() => props.update((r) => r.custom.push({ name: "", value: "" }))}>
            <Plus size={14} /> Add field
          </button>
        </div>
        <div class="space-y-2">
          <Index each={props.data.custom}>
            {(c, i) => (
              <Show when={!isMeta(c().name)}>
              <div class="flex gap-2">
                <input
                  class="input h-8 w-44 text-[12.5px]"
                  placeholder="Name"
                  value={c().name}
                  onInput={(e) => props.update((r) => (r.custom[i].name = e.currentTarget.value))}
                />
                <div class="flex-1">
                  <SecretInput value={c().value} onChange={(v) => props.update((r) => (r.custom[i].value = v))} small />
                </div>
                <button class="icon-btn" title="Remove" onClick={() => props.update((r) => r.custom.splice(i, 1))}>
                  <Trash2 size={14} />
                </button>
              </div>
              </Show>
            )}
          </Index>
        </div>
      </div>
    </div>
  );
}

/** Editor for one field: one input per value (at least one), shaped by the field's kind. */
function FieldEditor(props: {
  field: EditField;
  info: FieldTypeInfo;
  bare?: boolean;
  onChange: (values: FieldValue[]) => void;
  onGenerate: (apply: (v: string) => void) => void;
}) {
  const values = (): FieldValue[] => (props.field.values.length ? props.field.values : [emptyValue(props.info)]);
  const setAt = (j: number, v: FieldValue) => {
    const next = [...values()];
    next[j] = v;
    props.onChange(next);
  };
  const type = () => props.field.type;
  const secret = () => SECRET_TYPES.has(type());
  const isTotp = () => type() === "oneTimeCode" || type() === "otp";

  const body = () => (
    <div class="space-y-1.5">
      <Index each={values()}>
        {(v, j) => (
          <Switch
            fallback={
              <Show
                when={MULTILINE_TYPES.has(type())}
                fallback={
                  <Show
                    when={secret()}
                    fallback={
                      <input
                        class="input h-9"
                        type={type() === "email" ? "email" : "text"}
                        value={(v() as string) ?? ""}
                        onInput={(e) => setAt(j, e.currentTarget.value)}
                      />
                    }
                  >
                    <SecretInput
                      value={(v() as string) ?? ""}
                      placeholder={isTotp() ? "otpauth:// link or secret key" : undefined}
                      onChange={(x) => setAt(j, x)}
                      onBlur={isTotp() ? (x) => setAt(j, normalizeTotp(x)) : undefined}
                      onGenerate={type() === "password" ? () => props.onGenerate((x) => setAt(j, x)) : undefined}
                    />
                  </Show>
                }
              >
                <SecretArea value={(v() as string) ?? ""} secret={secret()} onChange={(x) => setAt(j, x)} />
              </Show>
            }
          >
            <Match when={props.info.kind === "bool"}>
              <input
                type="checkbox"
                class="h-4 w-4 accent-[var(--color-accent-600)]"
                checked={!!v()}
                onChange={(e) => setAt(j, e.currentTarget.checked)}
              />
            </Match>
            <Match when={props.info.kind === "number"}>
              <input
                type="date"
                class="input h-9 w-48"
                value={typeof v() === "number" && v() ? new Date(v() as number).toISOString().slice(0, 10) : ""}
                onInput={(e) => setAt(j, e.currentTarget.value ? new Date(e.currentTarget.value).getTime() : null)}
              />
            </Match>
            <Match when={props.info.kind === "complex"}>
              <ComplexInput
                type={type()}
                elements={props.info.elements ?? []}
                value={(v() as Record<string, string>) ?? {}}
                onChange={(x) => setAt(j, x)}
              />
            </Match>
          </Switch>
        )}
      </Index>
    </div>
  );

  return (
    <Show when={!props.bare} fallback={body()}>
      <Labeled label={fieldLabel(props.field)}>{body()}</Labeled>
    </Show>
  );
}

function ComplexInput(props: {
  type: string;
  elements: string[];
  value: Record<string, string>;
  onChange: (v: Record<string, string>) => void;
}) {
  const set = (k: string, v: string) => props.onChange({ ...props.value, [k]: v });
  const wide = () => props.type === "keyPair";
  return (
    <div class={wide() ? "space-y-2" : "grid grid-cols-2 gap-2"}>
      <For each={props.elements}>
        {(el) => (
          <label class="block">
            <span class="text-[11px] text-zinc-500">{humanize(el)}</span>
            <Show
              when={wide()}
              fallback={
                <Show
                  when={SECRET_ELEMENTS.has(el)}
                  fallback={
                    <input class="input mt-0.5 h-8 text-[12.5px]" value={props.value[el] ?? ""} onInput={(e) => set(el, e.currentTarget.value)} />
                  }
                >
                  <SecretInput value={props.value[el] ?? ""} onChange={(v) => set(el, v)} small />
                </Show>
              }
            >
              <SecretArea value={props.value[el] ?? ""} secret={SECRET_ELEMENTS.has(el)} mono onChange={(v) => set(el, v)} />
            </Show>
          </label>
        )}
      </For>
    </div>
  );
}

function SecretInput(props: {
  value: string;
  placeholder?: string;
  small?: boolean;
  onChange: (v: string) => void;
  onBlur?: (v: string) => void;
  onGenerate?: () => void;
}) {
  const [show, setShow] = createSignal(false);
  return (
    <div class="flex gap-1">
      <input
        class="input min-w-0 flex-1 font-mono"
        classList={{ "h-9": !props.small, "h-8 text-[12.5px]": !!props.small }}
        type={show() ? "text" : "password"}
        autocomplete="off"
        spellcheck={false}
        placeholder={props.placeholder}
        value={props.value}
        onInput={(e) => props.onChange(e.currentTarget.value)}
        onBlur={(e) => props.onBlur?.(e.currentTarget.value)}
      />
      <button class="icon-btn shrink-0" title={show() ? "Hide" : "Show"} onClick={() => setShow(!show())}>
        {show() ? <EyeOff size={15} /> : <Eye size={15} />}
      </button>
      <Show when={props.onGenerate}>
        <button class="icon-btn shrink-0" title="Generate" onClick={props.onGenerate}>
          <Dices size={15} />
        </button>
      </Show>
    </div>
  );
}

function SecretArea(props: { value: string; secret: boolean; mono?: boolean; onChange: (v: string) => void }) {
  const [show, setShow] = createSignal(!props.secret || !props.value);
  return (
    <Show
      when={show()}
      fallback={
        <button class="btn-ghost h-8 w-full justify-start px-2 text-[12.5px] text-zinc-500" onClick={() => setShow(true)}>
          <Eye size={14} /> Show to edit
        </button>
      }
    >
      <textarea
        class="input mt-0.5 min-h-20 py-2 text-[12.5px]"
        classList={{ "font-mono": !!props.mono }}
        spellcheck={false}
        value={props.value}
        onInput={(e) => props.onChange(e.currentTarget.value)}
      />
    </Show>
  );
}

function Labeled(props: { label: string; children: any }) {
  return (
    <div class="grid grid-cols-[130px_1fr] items-start gap-3">
      <span class="pt-2 text-[12.5px] text-zinc-500">{props.label}</span>
      <div class="min-w-0">{props.children}</div>
    </div>
  );
}

function emptyValue(info: FieldTypeInfo): FieldValue {
  if (info.kind === "complex") return {};
  if (info.kind === "number") return null;
  if (info.kind === "bool") return false;
  return "";
}

function humanize(s: string): string {
  const spaced = s.replace(/([a-z])([A-Z])/g, "$1 $2");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}
