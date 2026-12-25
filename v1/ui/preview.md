# oni v1 — chrome UI (`chrome.html`)

Single self-contained file: no external assets, fonts, scripts, URLs, no build step.
Fixed height `84px` (36px tab strip + 48px toolbar + 2px loading line), `overflow: hidden`.
Load with `include_str!("ui/chrome.html")` in the chrome webview; the content webview sits below.

## JS -> Rust

`window.ipc.postMessage(JSON.stringify(msg))`, guarded by `window.ipc && typeof window.ipc.postMessage === "function"`.
Without `window.ipc` (plain browser preview) messages go to `console.debug` only.

| msg | when |
|---|---|
| `{"type":"navigate","url":"<trimmed omnibox text>"}` | Enter in omnibox, "Ir" button |
| `{"type":"back"}` / `{"type":"forward"}` | nav buttons (only when enabled) |
| `{"type":"reload"}` / `{"type":"stop"}` | reload button (button shows reload when not loading, stop when loading) |
| `{"type":"newTab"}` | "+" button, Ctrl+T |
| `{"type":"closeTab","tabId":<number>}` | tab close button, Ctrl+W (active tab) |
| `{"type":"selectTab","tabId":<number>}` | tab click / Enter / Space on focused tab |

## Rust -> JS

`window.__oni` is assigned before any event listener is registered:

- `window.__oni.dispatch(msg)` — pass the parsed object. Handles `{"event":"state","activeTabId":..,"status":"..","tabs":[{id,title,url,loading,canGoBack,canGoForward}, ...]}`.
- `window.__oni.focusOmnibox()` — focus + select all (call on Ctrl+L from the content webview).
- `window.__oni.getState()` — deep copy of the last normalized state.

### State handling

- Active tab is resolved by `activeTabId`, falling back to the first tab; missing/invalid `tabs` yields an empty strip.
- `status` (non-empty string) is shown as a red toast pill over the bottom of the toolbar for 6 s (`#status`, `role="status"`), used by the host for policy blocks (e.g. `javascript:` URLs, `.onion` unavailable in v1).
- `loading` is read from the active tab: adds `is-loading` to `#app` (shows the bottom indicator, swaps reload -> stop and its `title`/`aria-label` to "Parar").
- `canGoBack` / `canGoForward` set `disabled` on the back/forward buttons.
- Omnibox sync:
  - programmatic set clears `dirty`;
  - `input` event sets `dirty = true`;
  - on `state`: syncs when the active tab changed (clears `dirty`), when the omnibox is not focused, or when it is focused but not dirty; leaves user edits alone while focused + dirty on the same tab;
  - `about:blank` displays as empty; any other URL is shown as given;
  - https URLs switch the leading icon from globe to lock; any other value shows the globe.
- Enter: posts `navigate` with trimmed text (empty input posts nothing), clears `dirty`, blurs input/go.
- Escape: restores the active tab URL, clears `dirty`, keeps focus.
- Tabs: letter circle for titled pages (hue from title+id), globe for empty/"Nova aba"/"New Tab" titles; `role="tab"`, `aria-selected`, `aria-label`; close button is a real `<button>` that stops propagation so it never triggers `selectTab`.
- Tabs flex from 220px down to `min-width: 56px`; the strip clips (no scrollbar) and the "+" button never shrinks.

## Keyboard (within the chrome webview)

- Ctrl+T -> `newTab`; Ctrl+W -> `closeTab` for active tab; Ctrl+L -> focus + select omnibox. All `preventDefault()`.
- Enter / Space on a focused tab selects it.

## Preview

Open `chrome.html` directly in a browser: it renders one default tab ("Nova aba") and logs outgoing messages via `console.debug`.
For a populated preview, call `window.__oni.dispatch({...})` from the console or an injected script.
