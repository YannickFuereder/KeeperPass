import { render } from "solid-js/web";
import App from "./App";
import { QuickSearch } from "./screens/QuickSearch";
import "./styles.css";

document.addEventListener("contextmenu", (e) => {
  if (!(e.target as HTMLElement).closest("input, textarea, .selectable")) e.preventDefault();
});

// The same bundle serves the main window and the quick-search popup (index.html#quick).
render(() => (location.hash === "#quick" ? <QuickSearch /> : <App />), document.getElementById("root")!);
