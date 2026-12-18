import { openUrl } from "@tauri-apps/plugin-opener";
import { ArrowLeft, ExternalLink, LoaderCircle, Mail, ShieldCheck, Smartphone } from "lucide-solid";
import { createSignal, For, Match, onCleanup, onMount, Show, Switch, type JSX } from "solid-js";
import { api, errorMessage, events } from "../lib/api";
import { toast } from "../lib/toast";
import type { AuthStep, TwoFactorChannel } from "../lib/types";
import { Logo } from "../components/TitleBar";

const REGIONS = [
  { label: "United States", host: "keepersecurity.com" },
  { label: "Europe", host: "keepersecurity.eu" },
  { label: "Australia", host: "keepersecurity.com.au" },
  { label: "Canada", host: "keepersecurity.ca" },
  { label: "Japan", host: "keepersecurity.jp" },
  { label: "US Government", host: "govcloud.keepersecurity.us" },
];

export function Login(props: {
  username: string | null;
  server: string | null;
  initialStep?: AuthStep;
  onConnected: () => void;
  onBack?: () => void;
}) {
  const [step, setStep] = createSignal<AuthStep | undefined>(props.initialStep);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string>();

  const apply = (s: AuthStep) => {
    setError();
    if (s.state === "connected") props.onConnected();
    else setStep(s);
  };

  const run = async (fn: () => Promise<AuthStep>) => {
    setBusy(true);
    setError();
    try {
      apply(await fn());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  onMount(() => {
    const listener = events.onAuthStep((s) => {
      if (step()) apply(s);
    });
    onCleanup(() => void listener.then((off) => off()));
  });

  const restart = async () => {
    await api.authCancel().catch(() => {});
    setStep(undefined);
    setError();
  };

  return (
    <div class="flex h-full items-center justify-center overflow-y-auto p-6">
      <div class="animate-slide-up w-full max-w-[380px]">
        <div class="mb-7 flex flex-col items-center text-center">
          <Logo size={44} />
          <h1 class="mt-4 text-xl font-semibold tracking-tight">
            <Switch fallback="Sign in to Keeper">
              <Match when={step()?.state === "password"}>Enter your master password</Match>
              <Match when={step()?.state === "two_factor"}>Two-factor authentication</Match>
              <Match when={step()?.state === "device_approval"}>Approve this device</Match>
              <Match when={step()?.state === "sso_token"}>Single sign-on</Match>
              <Match when={step()?.state === "sso_data_key"}>Waiting for approval</Match>
            </Switch>
          </h1>
        </div>

        <div class="card p-6">
          <Switch>
            <Match when={!step()}>
              <StartForm
                username={props.username}
                server={props.server}
                busy={busy()}
                onSubmit={(u, s, persist) => run(() => api.authStart(u, s, persist))}
              />
            </Match>
            <Match when={step()?.state === "password"}>
              <PasswordForm busy={busy()} onSubmit={(pw) => run(() => api.authSubmit("password", {}, pw))} />
            </Match>
            <Match when={step()?.state === "two_factor" && (step() as Extract<AuthStep, { state: "two_factor" }>)}>
              {(s) => <TwoFactorForm step={s()} busy={busy()} run={run} />}
            </Match>
            <Match when={step()?.state === "device_approval" && (step() as Extract<AuthStep, { state: "device_approval" }>)}>
              {(s) => <DeviceApprovalForm step={s()} busy={busy()} run={run} />}
            </Match>
            <Match when={step()?.state === "sso_token" && (step() as Extract<AuthStep, { state: "sso_token" }>)}>
              {(s) => <SsoTokenForm step={s()} busy={busy()} run={run} />}
            </Match>
            <Match when={step()?.state === "sso_data_key" && (step() as Extract<AuthStep, { state: "sso_data_key" }>)}>
              {(s) => <DataKeyForm step={s()} busy={busy()} run={run} />}
            </Match>
            <Match when={step()?.state === "error" && (step() as Extract<AuthStep, { state: "error" }>)}>
              {(s) => <Problem text={s().message || "Login failed."} onRetry={restart} />}
            </Match>
            <Match when={step()?.state === "restricted"}>
              <Problem
                text="Your Keeper administrator does not allow logins from this network or device."
                onRetry={restart}
              />
            </Match>
            <Match when={step()?.state === "account_recovery"}>
              <Problem text="Account recovery is not supported in KeeperPass yet. Use the Keeper web vault." onRetry={restart} />
            </Match>
            <Match when={step()}>
              <Problem text={`Unexpected login step: ${step()?.state}`} onRetry={restart} />
            </Match>
          </Switch>

          <Show when={error()}>
            <p class="mt-4 rounded-lg bg-red-50 px-3 py-2 text-[12.5px] text-red-700 dark:bg-red-950/50 dark:text-red-300">
              {error()}
            </p>
          </Show>
        </div>

        <div class="mt-4 flex justify-center">
          <Show
            when={step()}
            fallback={
              <Show when={props.onBack}>
                <button class="btn-ghost h-8 text-[12px]" onClick={props.onBack}>
                  <ArrowLeft size={14} /> Back
                </button>
              </Show>
            }
          >
            <button class="btn-ghost h-8 text-[12px]" onClick={restart}>
              <ArrowLeft size={14} /> Start over
            </button>
          </Show>
        </div>
      </div>
    </div>
  );
}

function StartForm(props: {
  username: string | null;
  server: string | null;
  busy: boolean;
  onSubmit: (username: string, server: string, persistent: boolean) => void;
}) {
  const [username, setUsername] = createSignal(props.username ?? "");
  const [server, setServer] = createSignal(props.server ?? "keepersecurity.com");
  const [persist, setPersist] = createSignal(true);
  return (
    <form
      class="flex flex-col gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (username().trim()) props.onSubmit(username().trim(), server(), persist());
      }}
    >
      <div>
        <label class="label" for="email">Email</label>
        <input
          id="email"
          class="input"
          type="email"
          autocomplete="username"
          autofocus
          value={username()}
          onInput={(e) => setUsername(e.currentTarget.value)}
        />
      </div>
      <div>
        <label class="label" for="region">Data center</label>
        <select id="region" class="input" value={server()} onChange={(e) => setServer(e.currentTarget.value)}>
          <For each={REGIONS}>{(r) => <option value={r.host}>{r.label}</option>}</For>
          <Show when={!REGIONS.some((r) => r.host === server())}>
            <option value={server()}>{server()}</option>
          </Show>
        </select>
      </div>
      <label class="flex cursor-pointer items-start gap-2.5 rounded-lg p-1 text-[12.5px]">
        <input
          type="checkbox"
          class="mt-0.5 h-4 w-4 accent-accent-600"
          checked={persist()}
          onChange={(e) => setPersist(e.currentTarget.checked)}
        />
        <span>
          <span class="font-medium">Stay signed in on this device</span>
          <span class="mt-0.5 block text-zinc-500">
            Unlock with Windows Hello instead of your master password. Turns on Keeper's persistent login for your
            account.
          </span>
        </span>
      </label>
      <button class="btn-primary h-10" type="submit" disabled={props.busy || !username().trim()}>
        <Spinner when={props.busy} />
        Continue
      </button>
    </form>
  );
}

function PasswordForm(props: { busy: boolean; onSubmit: (pw: string) => void }) {
  let input!: HTMLInputElement;
  const submit = (e: Event) => {
    e.preventDefault();
    const pw = input.value;
    input.value = "";
    if (pw) props.onSubmit(pw);
  };
  return (
    <form class="flex flex-col gap-4" onSubmit={submit}>
      <div>
        <label class="label" for="pw">Master password</label>
        <input ref={input} id="pw" class="input" type="password" autocomplete="current-password" autofocus />
      </div>
      <button class="btn-primary h-10" type="submit" disabled={props.busy}>
        <Spinner when={props.busy} />
        Unlock
      </button>
    </form>
  );
}

type Run = (fn: () => Promise<AuthStep>) => Promise<void>;

const DURATIONS: Record<string, string> = {
  EveryLogin: "Every login",
  Every12Hours: "12 hours",
  Every24Hours: "24 hours",
  Every30Days: "30 days",
  Forever: "Forever",
};

function TwoFactorForm(props: { step: Extract<AuthStep, { state: "two_factor" }>; busy: boolean; run: Run }) {
  const channels = () => props.step.channels;
  const [selected, setSelected] = createSignal(props.step.default_channel || channels()[0]?.channel);
  const [code, setCode] = createSignal("");
  const [duration, setDuration] = createSignal(props.step.duration || "EveryLogin");
  const [waiting, setWaiting] = createSignal(false);
  const channel = (): TwoFactorChannel | undefined => channels().find((c) => c.channel === selected());
  const pushes = () => channel()?.push_actions.filter((a) => a !== "None") ?? [];

  return (
    <div class="flex flex-col gap-4">
      <Show when={channels().length > 1}>
        <div class="flex flex-wrap gap-1.5">
          <For each={channels()}>
            {(c) => (
              <button
                type="button"
                class="rounded-full border px-3 py-1 text-[12px] transition-colors"
                classList={{
                  "border-accent-500 bg-accent-500/10 text-accent-600 dark:text-accent-300": c.channel === selected(),
                  "border-zinc-200 text-zinc-600 hover:bg-zinc-100 dark:border-zinc-700 dark:text-zinc-400 dark:hover:bg-zinc-800":
                    c.channel !== selected(),
                }}
                onClick={() => setSelected(c.channel)}
              >
                {channelLabel(c.channel)}
              </button>
            )}
          </For>
        </div>
      </Show>

      <Show when={channel()?.is_code}>
        <form
          class="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            void props.run(() =>
              api.authSubmit("2fa.code", { channel: selected(), code: code().trim(), duration: duration() }),
            );
          }}
        >
          <div>
            <label class="label" for="code">
              {channel()?.phone ? `Code sent to ${channel()?.phone}` : `Code from ${channelLabel(selected() ?? "")}`}
            </label>
            <input
              id="code"
              class="input text-center font-mono text-lg tracking-[0.35em]"
              inputmode="numeric"
              autocomplete="one-time-code"
              autofocus
              value={code()}
              onInput={(e) => setCode(e.currentTarget.value)}
            />
          </div>
          <div class="flex items-center justify-between gap-3">
            <label class="text-[12px] text-zinc-500" for="duration">Remember this device</label>
            <select
              id="duration"
              class="input h-8 w-auto text-[12.5px]"
              value={duration()}
              onChange={(e) => setDuration(e.currentTarget.value)}
            >
              <For each={props.step.durations}>{(d) => <option value={d}>{DURATIONS[d] ?? d}</option>}</For>
            </select>
          </div>
          <button class="btn-primary h-10" type="submit" disabled={props.busy || !code().trim()}>
            <Spinner when={props.busy} />
            Verify
          </button>
        </form>
      </Show>

      <Show when={pushes().length > 0}>
        <div class="flex flex-col gap-2">
          <For each={pushes()}>
            {(action) => (
              <button
                class="btn-secondary"
                disabled={props.busy}
                onClick={async () => {
                  setWaiting(true);
                  await props.run(() => api.authSubmit("2fa.push", { push_action: action }));
                }}
              >
                <Smartphone size={15} /> {pushLabel(action)}
              </button>
            )}
          </For>
        </div>
      </Show>

      <Show when={waiting() || channel()?.is_code === false}>
        <WaitingNote
          text="Approve the request on your device. This screen continues automatically."
          busy={props.busy}
          onCheck={() => props.run(() => api.authSubmit("2fa.resume"))}
        />
      </Show>
    </div>
  );
}

function DeviceApprovalForm(props: { step: Extract<AuthStep, { state: "device_approval" }>; busy: boolean; run: Run }) {
  const [sent, setSent] = createSignal<string>();
  const [code, setCode] = createSignal("");

  const send = (channel: string) => {
    setSent(channel);
    void props.run(() => api.authSubmit("device.push", { channel }));
  };

  return (
    <div class="flex flex-col gap-4">
      <p class="text-[13px] text-zinc-600 dark:text-zinc-400">
        Keeper does not recognize this device yet. Choose how to approve it.
      </p>
      <div class="flex flex-col gap-2">
        <For each={props.step.channels}>
          {(c) => (
            <button
              class="btn-secondary justify-start"
              classList={{ "!border-accent-500": sent() === c }}
              disabled={props.busy}
              onClick={() => send(c)}
            >
              {c === "Email" ? <Mail size={15} /> : c === "KeeperPush" ? <Smartphone size={15} /> : <ShieldCheck size={15} />}
              {c === "Email"
                ? "Email me an approval link or code"
                : c === "KeeperPush"
                  ? "Send a push to my other devices"
                  : "Use my two-factor code"}
            </button>
          )}
        </For>
      </div>

      <Show when={sent() === "Email" || sent() === "TwoFactorAuth"}>
        <form
          class="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void props.run(() => api.authSubmit("device.code", { channel: sent(), code: code().trim() }));
          }}
        >
          <input
            class="input font-mono"
            placeholder="Code"
            autofocus
            value={code()}
            onInput={(e) => setCode(e.currentTarget.value)}
          />
          <button class="btn-primary h-10" type="submit" disabled={props.busy || !code().trim()}>
            Verify
          </button>
        </form>
      </Show>

      <Show when={sent()}>
        <WaitingNote
          text="If you approved it on another device or via the email link, continue here."
          busy={props.busy}
          onCheck={() => props.run(() => api.authSubmit("device.resume"))}
        />
      </Show>
    </div>
  );
}

function SsoTokenForm(props: { step: Extract<AuthStep, { state: "sso_token" }>; busy: boolean; run: Run }) {
  let token!: HTMLTextAreaElement;
  return (
    <div class="flex flex-col gap-4">
      <p class="text-[13px] text-zinc-600 dark:text-zinc-400">
        Sign in with your identity provider. When the page shows a token, copy it and paste it here.
      </p>
      <button class="btn-secondary" onClick={() =>
          openUrl(props.step.sso_login_url).catch((e) => toast(`Cannot open the sign-on page: ${errorMessage(e)}`, "error", 6000))
        }
      >
        <ExternalLink size={15} /> Open single sign-on page
      </button>
      <form
        class="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          const value = token.value.trim();
          token.value = "";
          if (value) void props.run(() => api.authSubmit("sso.token", {}, value));
        }}
      >
        <textarea ref={token} class="input h-24 resize-none py-2 font-mono text-[12px]" placeholder="Paste token" />
        <button class="btn-primary h-10" type="submit" disabled={props.busy}>
          <Spinner when={props.busy} />
          Continue
        </button>
      </form>
      <button class="btn-ghost h-8 text-[12px]" onClick={() => props.run(() => api.authSubmit("sso.password"))}>
        Use master password instead
      </button>
    </div>
  );
}

function DataKeyForm(props: { step: Extract<AuthStep, { state: "sso_data_key" }>; busy: boolean; run: Run }) {
  return (
    <div class="flex flex-col gap-4">
      <p class="text-[13px] text-zinc-600 dark:text-zinc-400">
        This device needs approval to access your vault.
      </p>
      <For each={props.step.channels}>
        {(c) => (
          <button
            class="btn-secondary"
            disabled={props.busy}
            onClick={() => props.run(() => api.authSubmit("datakey.request", { channel: c }))}
          >
            {c === "AdminApproval" ? "Ask my administrator" : "Send a push to my other devices"}
          </button>
        )}
      </For>
      <WaitingNote
        text="Continue once the request has been approved."
        busy={props.busy}
        onCheck={() => props.run(() => api.authSubmit("datakey.resume"))}
      />
    </div>
  );
}

function WaitingNote(props: { text: string; busy: boolean; onCheck: () => void }) {
  return (
    <div class="flex items-center justify-between gap-3 rounded-lg bg-zinc-100 px-3 py-2.5 text-[12px] text-zinc-600 dark:bg-zinc-800/60 dark:text-zinc-400">
      <span>{props.text}</span>
      <button class="btn-ghost h-7 shrink-0 px-2.5 text-[12px]" disabled={props.busy} onClick={props.onCheck}>
        <Spinner when={props.busy} />
        Check
      </button>
    </div>
  );
}

function Problem(props: { text: string; onRetry: () => void }) {
  return (
    <div class="flex flex-col gap-4">
      <p class="text-[13px] text-zinc-700 dark:text-zinc-300">{props.text}</p>
      <button class="btn-secondary" onClick={props.onRetry}>
        Try again
      </button>
    </div>
  );
}

function Spinner(props: { when: boolean }): JSX.Element {
  return (
    <Show when={props.when}>
      <LoaderCircle size={15} class="animate-spin" />
    </Show>
  );
}

function channelLabel(c: string): string {
  return (
    {
      Authenticator: "Authenticator app",
      TextMessage: "Text message",
      DuoSecurity: "Duo",
      RSASecurID: "RSA SecurID",
      KeeperDNA: "Keeper DNA",
      SecurityKey: "Security key",
      Other: "Other",
    }[c] ?? c
  );
}

function pushLabel(a: string): string {
  return (
    {
      DuoPush: "Send Duo push",
      DuoTextMessage: "Text me a Duo code",
      DuoVoiceCall: "Call me (Duo)",
      TextMessage: "Text me a code",
    }[a] ?? a
  );
}
