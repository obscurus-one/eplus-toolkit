# ePlus AI Toolkit (Rust + GPUI)

Native Rust + [GPUI](https://gpui.rs) rewrite of **ePlus AI Toolkit**, designed for minimal RAM footprint and compact binary size without Python, Node.js, or Textual runtime dependencies.

## Features

- **Native GPUI Desktop UI** (`Start`, `Plans`, `Direct Ultra`, `Activity` tabs):
  - **Device & Account Toolbar**: Auto-detects ADB devices, allows explicit device selection, refreshes transport state, and verifies the active Google Play Store account via `uiautomator` dump + `dumpsys account` with masked account display.
  - **Plans -> Pro trials**: Read-only scan of Google AI Pro trial products (`assets/catalog/sku_catalog.json`) showing zero-priced first-phase offers sorted shortest-first, interactive checkboxes, `Select all` / `Exclude 15-month` / `Clear`, Antigravity 15-month compatibility warning, and gated checkout launch after explicit approval.
  - **Plans -> Paid stage & Direct Ultra**: Read-only BillingClient 9.1.0 catalog check (`g1.30gb`, `g1.workspace_addon`, `g1.ai.pro`) and 3-stage Plan A transition (`Initial` -> `Add Ultra` -> `Strip base`) with `library.db` purchase-token verification and per-stage approval modals.
  - **Pure-Rust Frida 16.5.9 D-Bus Client**: Talks directly to `frida-server 16.5.9` over `adb forward tcp:27042` via peer-to-peer D-Bus (`zbus`), eliminating the ~148 MB `libfrida-core` native library bloat.
  - **Activity & Privacy Controls**: Masks email addresses and device serials in diagnostic logs, never prints offer/purchase tokens, and persists redacted stage history in `logs/stage-history/`.

## Build & Run

```sh
cargo test
cargo build --release
./target/release/eplus-toolkit
```

## Prerequisites

- Android SDK Platform-Tools (`adb` on `PATH` or `ADB_PATH`)
- Rooted Android device or emulator with Google Play Store and Google One signed in
- Linux host requires Wayland/X11 + Vulkan (standard GPUI runtime dependencies)

## Attribution & Disclaimer

- Upstream inspiration: [gylive/google-ultra](https://github.com/gylive/google-ultra)
- Maintainer of `google-ai`: [@hoangsvit](https://github.com/hoangsvit)
- Unofficial toolkit provided **as is**. Checkout actions open real Google Play billing screens and can incur real charges; always verify account, charges, and renewal dates directly in Google Play.
