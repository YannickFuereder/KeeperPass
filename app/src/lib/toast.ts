import { createSignal } from "solid-js";

export type ToastKind = "info" | "success" | "error";
export interface Toast {
  id: number;
  kind: ToastKind;
  text: string;
}

const [toasts, setToasts] = createSignal<Toast[]>([]);
let next = 1;

export { toasts };

export function toast(text: string, kind: ToastKind = "info", ms = 3200) {
  const id = next++;
  setToasts((list) => [...list.slice(-2), { id, kind, text }]);
  setTimeout(() => setToasts((list) => list.filter((t) => t.id !== id)), ms);
}
