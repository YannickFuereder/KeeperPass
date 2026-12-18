import { Fingerprint, KeyRound, LoaderCircle, UserRoundPlus } from "lucide-solid";
import { createSignal, onMount, Show } from "solid-js";
import { api, errorCode, errorMessage } from "../lib/api";
import type { AppState, AuthStep } from "../lib/types";
import { Logo } from "../components/TitleBar";

export function LockScreen(props: {
  state: AppState;
  onStep: (step: AuthStep) => void;
  onUsePassword: () => void;
  onSwitchAccount: () => void;
}) {
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string>();
  const user = () => props.state.last_username ?? "";

  const unlock = async () => {
    setBusy(true);
    setError();
    try {
      props.onStep(await api.unlock());
    } catch (e) {
      if (errorCode(e) !== "hello_canceled") setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  onMount(() => {
    if (props.state.hello_available) void unlock();
  });

  return (
    <div class="flex h-full items-center justify-center p-6">
      <div class="animate-slide-up flex w-full max-w-sm flex-col items-center text-center">
        <Logo size={56} />
        <h1 class="mt-5 text-xl font-semibold tracking-tight">Vault locked</h1>
        <div class="mt-4 flex items-center gap-3 rounded-full border border-zinc-200 bg-white py-1.5 pl-1.5 pr-4 dark:border-zinc-800 dark:bg-zinc-900">
          <span class="flex h-8 w-8 items-center justify-center rounded-full bg-accent-500/15 text-[13px] font-semibold uppercase text-accent-600 dark:text-accent-300">
            {user().charAt(0)}
          </span>
          <span class="selectable text-[13px] text-zinc-700 dark:text-zinc-300">{user()}</span>
        </div>

        <div class="mt-8 flex w-full flex-col gap-2.5">
          <Show when={props.state.hello_available}>
            <button class="btn-primary h-11 w-full text-[14px]" disabled={busy()} onClick={unlock}>
              <Show when={busy()} fallback={<Fingerprint size={18} />}>
                <LoaderCircle size={18} class="animate-spin" />
              </Show>
              Unlock with Windows Hello
            </button>
          </Show>
          <button
            class={props.state.hello_available ? "btn-secondary h-10 w-full" : "btn-primary h-11 w-full"}
            disabled={busy()}
            onClick={props.onUsePassword}
          >
            <KeyRound size={16} />
            Use master password
          </button>
        </div>

        <Show when={error()}>
          <p class="mt-4 text-[12.5px] text-red-600 dark:text-red-400">{error()}</p>
        </Show>
        <Show when={!props.state.hello_available}>
          <p class="mt-4 text-[12px] text-zinc-500">
            Set up Windows Hello in Windows Settings to unlock without your master password.
          </p>
        </Show>

        <button class="btn-ghost mt-6 h-8 text-[12px]" onClick={props.onSwitchAccount}>
          <UserRoundPlus size={14} />
          Use a different account
        </button>
      </div>
    </div>
  );
}
