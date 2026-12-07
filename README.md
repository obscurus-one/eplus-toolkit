# ePlus AI Toolkit (Rust + GPUI)

Native Rust + [GPUI](https://gpui.rs) rewrite of **ePlus AI Toolkit**, designed for minimal RAM usage and a compact standalone binary without Python, Node.js, or Textual runtime dependencies.

## Features

- **Native GPUI Desktop UI** (`Start`, `Plans`, `Direct Ultra`, `Activity` tabs) with icon-only **Light / Dark mode toggle** (`☾` / `☀`).
- **Device & Account Toolbar**: Auto-detects ADB devices, allows explicit device selection, refreshes transport state, and verifies the active Google Play Store account via `uiautomator` dump + `dumpsys account` with masked account display.
- **Plans -> Pro trials**: Read-only scan of embedded Google AI Pro trial SKUs showing zero-priced first-phase offers sorted shortest-first, interactive checkboxes (`Select all` / `Exclude 15-month` / `Clear`), Antigravity 15-month compatibility warning, and gated checkout launch after explicit approval.
- **Plans -> Paid stage & Direct Ultra**: Read-only BillingClient 9.1.0 catalog check (`g1.30gb`, `g1.workspace_addon`, `g1.ai.pro`) and 3-stage Plan A transition (`Initial` -> `Add Ultra` -> `Strip base`) with `library.db` purchase-token verification and separate per-stage approval modals.
- **Pure-Rust Frida 16.5.9 Client**: Connects directly to `frida-server 16.5.9` over `adb forward tcp:27042` using WebSocket + peer-to-peer D-Bus (`zbus`), eliminating `libfrida-core` bloat.
- **Physical Device & Waydroid Support**: Includes `monkey` + `am start` fallback launching for Google Play Store / Google One when needed.
- **Terminal-Ordered Activity Logs & Privacy Controls**: Newest logs append at the bottom with auto-scroll (`Activity` tab and `logs/toolkit.log`), emails and device serials are masked in diagnostic output, offer/purchase tokens are never printed, and redacted stage history is stored under `logs/stage-history/`.

## Portable Releases (Linux & Windows)

Prebuilt archives are built via GitHub Actions (`.github/workflows/release.yml`):

- **Windows (`eplus-toolkit-windows-x86_64-portable.zip`)**:
  - Extract anywhere and run `eplus-toolkit.exe` (single portable GUI binary with static CRT `+crt-static`; no Python and no Visual C++ Redistributable required).
  - Embedded assets (SKU catalog, Frida scripts, and Billing module `9.1.0`) are compiled into the binary; `logs/` and `multiline-ultra-report/` are created alongside `eplus-toolkit.exe`.
  - Ensure `adb.exe` is available either next to `eplus-toolkit.exe`, in `platform-tools\adb.exe` next to it, on `PATH`, or inside an installed emulator (such as MuMuPlayer).
- **Linux (`eplus-toolkit-linux-x86_64.tar.gz`)**:
  - Extract and run `./eplus-toolkit` with `adb` available on `PATH` (or `ADB_PATH`) on Wayland/X11 + Vulkan.

## Build from Source

### Linux (`x86_64`)

Install GPUI build dependencies on Debian/Ubuntu:

```sh
sudo apt-get update
sudo apt-get install -y \
  pkg-config libxcb1-dev libxcb-xkb-dev libxkbcommon-dev libxkbcommon-x11-dev \
  libwayland-dev libfontconfig1-dev libvulkan-dev
```

Then test and build:

```sh
cargo test --locked
cargo build --release --locked
./target/release/eplus-toolkit
```

### Windows (`x86_64` MSVC Portable)

Requires Rust stable (`x86_64-pc-windows-msvc`), Visual Studio Build Tools, and Windows 10/11 SDK (`fxc.exe` for GPUI HLSL shaders):

```powershell
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo test --locked
cargo build --release --locked
.\target\release\eplus-toolkit.exe
```

## GitHub Actions Workflows

- **CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))**: Runs `cargo test --locked` and release builds on both `ubuntu-latest` and `windows-latest` for every push (`main`, `dev`) and pull request.
- **Release ([`.github/workflows/release.yml`](.github/workflows/release.yml))**: Triggered by pushing a SemVer tag (`v*`, e.g. `git tag v0.1.0 && git push origin v0.1.0`) or manually via **Actions -> Release (Linux & Windows Portable) -> Run workflow**. Produces `eplus-toolkit-linux-x86_64.tar.gz`, `eplus-toolkit-windows-x86_64-portable.zip`, and `SHA256SUMS.txt`.

## Prerequisites

- Android SDK Platform-Tools (`adb` / `adb.exe` on `PATH`, `ADB_PATH`, or alongside the portable executable)
- Rooted Android device or emulator (e.g. physical rooted phone, Waydroid, MuMuPlayer) with Google Play Store and Google One signed in
- Linux runtime requires Wayland/X11 + Vulkan

## Attribution & Disclaimer

- Upstream inspiration: [gylive/google-ultra](https://github.com/gylive/google-ultra)
- Maintainer of `google-ai`: [@hoangsvit](https://github.com/hoangsvit)
- Unofficial toolkit provided **as is**. Read-only scans check available offers without buying, while checkout actions open real Google Play billing screens and can incur real charges; always verify account, charges, and renewal dates directly in Google Play.
