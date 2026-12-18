import { LoaderCircle } from "lucide-solid";
import { createSignal, Match, onCleanup, onMount, Switch } from "solid-js";
import { api, errorMessage, events } from "./lib/api";
import { toast } from "./lib/toast";
import type { AppState, AuthStep } from "./lib/types";
import { TitleBar } from "./components/TitleBar";
import { Toasts } from "./components/Toasts";
import { LockScreen } from "./screens/LockScreen";
import { Login } from "./screens/Login";
import { Vault } from "./screens/Vault";

type View =
  | { kind: "loading" }
  | { kind: "locked" }
  | { kind: "login"; username: string | null; server: string | null; step?: AuthStep; canGoBack: boolean }
  | { kind: "vault" };

export default function App() {
  const [state, setState] = createSignal<AppState>();
  const [view, setView] = createSignal<View>({ kind: "loading" });

  const refresh = async () => {
    try {
      const s = await api.getState();
      setState(s);
      if (s.phase === "unlocked") setView({ kind: "vault" });
      else if (s.phase === "locked") setView({ kind: "locked" });
      else setView({ kind: "login", username: s.last_username, server: s.last_server, canGoBack: false });
    } catch (e) {
      toast(errorMessage(e), "error", 8000);
    }
  };

  const onStep = (step: AuthStep) => {
    if (step.state === "connected") {
      setView({ kind: "vault" });
      return;
    }
    const s = state();
    setView({ kind: "login", username: s?.last_username ?? null, server: s?.last_server ?? null, step, canGoBack: true });
  };

  onMount(() => {
    void refresh();
    const listeners = [
      events.onLocked((reason) => {
        void refresh();
        if (reason !== "manual" && reason !== "logout") toast(lockMessage(reason));
      }),
      events.onEngineError((m) => toast(`Engine error: ${m}`, "error", 8000)),
      events.onAutotypeError((m) => toast(m, "error", 6000)),
    ];
    onCleanup(() => listeners.forEach((p) => void p.then((off) => off())));
  });

  return (
    <div class="flex h-full flex-col">
      <Switch>
        <Match when={view().kind === "loading"}>
          <TitleBar />
          <div class="flex flex-1 items-center justify-center text-zinc-500">
            <LoaderCircle class="animate-spin" size={22} />
          </div>
        </Match>
        <Match when={view().kind === "locked" && state()}>
          {(s) => (
            <>
              <TitleBar />
              <div class="min-h-0 flex-1">
                <LockScreen
                  state={s()}
                  onStep={onStep}
                  onUsePassword={() =>
                    setView({ kind: "login", username: s().last_username, server: s().last_server, canGoBack: true })
                  }
                  onSwitchAccount={() => setView({ kind: "login", username: null, server: null, canGoBack: true })}
                />
              </div>
            </>
          )}
        </Match>
        <Match when={view().kind === "login" && (view() as Extract<View, { kind: "login" }>)}>
          {(v) => (
            <>
              <TitleBar />
              <div class="min-h-0 flex-1">
                <Login
                  username={v().username}
                  server={v().server}
                  initialStep={v().step}
                  onConnected={() => setView({ kind: "vault" })}
                  onBack={v().canGoBack && state()?.last_username ? () => setView({ kind: "locked" }) : undefined}
                />
              </div>
            </>
          )}
        </Match>
        <Match when={view().kind === "vault" && state()}>
          <Vault
            settings={state()!.settings}
            onSettingsChanged={(settings) => setState((s) => (s ? { ...s, settings } : s))}
          />
        </Match>
      </Switch>
      <Toasts />
    </div>
  );
}

function lockMessage(reason: string): string {
  switch (reason) {
    case "idle":
      return "Locked after inactivity";
    case "session":
      return "Locked because Windows was locked";
    case "suspend":
      return "Locked before sleep";
    default:
      return "Vault locked";
  }
}
