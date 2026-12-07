use crate::security::{is_valid_email, is_valid_serial};
use base64::Engine;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub const FRIDA_REQUIRED: &str = "16.5.9";
pub const ANDROID_16_SDK: u32 = 36;
pub const GOOGLE_ONE_PKG: &str = "com.google.android.apps.subscriptions.red";
pub const GOOGLE_PLAY_PKG: &str = "com.android.vending";
pub const MODULE_521_REMOTE: &str = "/data/local/tmp/module_521.apk";
pub const MODULE_910_REMOTE: &str = "/data/local/tmp/module_910.apk";
pub const FRIDA_REMOTE: &str = "/data/local/tmp/frida-server";

pub const EMBEDDED_MODULE_521_B64: &str = include_str!("../assets/modules/module_521.b64");
pub const EMBEDDED_MODULE_910_APK: &[u8] = include_bytes!("../modules/module_910.apk");

pub const BLOCKING_APPS: [(&str, &str); 3] = [
    ("Google One", GOOGLE_ONE_PKG),
    ("Google Pay", "com.google.android.apps.walletnfcrel"),
    ("Google Pay", "com.google.android.apps.nbu.paisa.user"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Connected,
    Disconnected,
    MissingAdb,
    AdbError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionStatus {
    pub state: ConnectionState,
    pub devices: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionDiagnosis {
    pub status: String,
    pub headline: String,
    pub details: Vec<String>,
    pub guidance: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub serial: String,
    pub release: String,
    pub sdk: String,
    pub abi: String,
    pub root_status: String,
    pub play_installed: bool,
    pub google_one_installed: bool,
}

fn safe_text_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9._:/-]{1,90}$").unwrap())
}

fn boot_uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12}$").unwrap()
    })
}

fn email_extract_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap())
}

pub fn locate_adb() -> Option<String> {
    if let Ok(configured) = std::env::var("ADB_PATH") {
        let p = Path::new(&configured);
        if p.is_file() {
            return Some(configured);
        }
        if let Some(resolved) = find_in_path(&configured) {
            return Some(resolved);
        }
    }

    if let Some(found) = find_in_path(if cfg!(windows) { "adb.exe" } else { "adb" }) {
        return Some(found);
    }

    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_default();

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));

    let mut candidates: Vec<PathBuf> = if cfg!(target_os = "windows") {
        let local_appdata = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| home.clone());
        let program_files =
            std::env::var("PROGRAMFILES").unwrap_or_else(|_| "C:\\Program Files".to_string());
        vec![
            PathBuf::from("adb.exe"),
            PathBuf::from("platform-tools/adb.exe"),
            PathBuf::from(&local_appdata).join("google-ai/platform-tools/adb.exe"),
            PathBuf::from(&home).join("AppData/Local/Android/Sdk/platform-tools/adb.exe"),
            PathBuf::from(&local_appdata).join("Android/Sdk/platform-tools/adb.exe"),
            PathBuf::from("C:/Program Files/Netease/MuMuPlayer-12.0/shell/adb.exe"),
            PathBuf::from("C:/Program Files/Netease/MuMuPlayerGlobal-12.0/shell/adb.exe"),
            PathBuf::from("C:/Program Files (x86)/Netease/MuMuPlayer-12.0/shell/adb.exe"),
            PathBuf::from("D:/Program Files/Netease/MuMu/nx_main/adb.exe"),
            PathBuf::from("D:/Program Files/Netease/MuMu/nx_device/12.0/shell/adb.exe"),
            PathBuf::from("C:/Program Files/Netease/MuMu/nx_main/adb.exe"),
            PathBuf::from(program_files).join("Netease/MuMu Player 12/shell/adb.exe"),
        ]
    } else if cfg!(target_os = "macos") {
        vec![
            PathBuf::from("/opt/homebrew/bin/adb"),
            PathBuf::from("/usr/local/bin/adb"),
            PathBuf::from(&home).join("Library/Android/sdk/platform-tools/adb"),
            PathBuf::from(&home).join("Android/Sdk/platform-tools/adb"),
        ]
    } else {
        vec![
            PathBuf::from("/usr/bin/adb"),
            PathBuf::from("/usr/local/bin/adb"),
            PathBuf::from(&home).join("Android/Sdk/platform-tools/adb"),
            PathBuf::from("/opt/android-sdk/platform-tools/adb"),
        ]
    };

    if let Some(dir) = exe_dir {
        let bin = if cfg!(windows) { "adb.exe" } else { "adb" };
        candidates.insert(0, dir.join("platform-tools").join(bin));
        candidates.insert(0, dir.join(bin));
    }

    candidates
        .into_iter()
        .find(|p| p.is_file())
        .map(|p| p.to_string_lossy().to_string())
}

fn find_in_path(bin: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().to_string());
        }
    }
    None
}

pub fn run_adb_raw(adb: &str, args: &[&str], timeout: Duration) -> Option<(i32, String, String)> {
    let mut cmd = Command::new(adb);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status.code().unwrap_or(-1)),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break None,
        }
    };
    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    exit_code.map(|code| {
        (
            code,
            String::from_utf8_lossy(&stdout_bytes).to_string(),
            String::from_utf8_lossy(&stderr_bytes).to_string(),
        )
    })
}

pub fn adb_shell(adb: &str, serial: &str, shell_args: &[&str], timeout: Duration) -> Option<(i32, String)> {
    let mut args = Vec::with_capacity(shell_args.len() + 3);
    args.push("-s");
    args.push(serial);
    args.push("shell");
    args.extend_from_slice(shell_args);
    let (code, stdout, _) = run_adb_raw(adb, &args, timeout)?;
    Some((code, stdout.trim().to_string()))
}

pub fn poll_connection() -> ConnectionStatus {
    let Some(adb) = locate_adb() else {
        return ConnectionStatus {
            state: ConnectionState::MissingAdb,
            devices: Vec::new(),
        };
    };
    let Some((code, stdout, _)) = run_adb_raw(&adb, &["devices"], Duration::from_secs(8)) else {
        return ConnectionStatus {
            state: ConnectionState::AdbError,
            devices: Vec::new(),
        };
    };
    if code != 0 {
        return ConnectionStatus {
            state: ConnectionState::AdbError,
            devices: Vec::new(),
        };
    }

    let mut online: Vec<String> = stdout
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let serial = parts.next()?;
            let state = parts.next()?;
            if state == "device" && safe_text_re().is_match(serial) {
                Some(serial.to_string())
            } else {
                None
            }
        })
        .collect();
    online.sort();
    online.dedup();

    if online.is_empty() {
        ConnectionStatus {
            state: ConnectionState::Disconnected,
            devices: Vec::new(),
        }
    } else {
        ConnectionStatus {
            state: ConnectionState::Connected,
            devices: online,
        }
    }
}

pub fn parse_adb_devices_table(stdout: &str) -> Vec<(String, String)> {
    stdout
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let serial = parts.next()?;
            let state = parts.next()?;
            if safe_text_re().is_match(serial) {
                Some((serial.to_string(), state.to_string()))
            } else {
                None
            }
        })
        .collect()
}

pub fn online_serials(adb: &str) -> Option<Vec<String>> {
    let (code, stdout, _) = run_adb_raw(adb, &["devices"], Duration::from_secs(8))?;
    if code != 0 {
        return None;
    }
    let online = parse_adb_devices_table(&stdout)
        .into_iter()
        .filter(|(_, state)| state == "device")
        .map(|(serial, _)| serial)
        .collect();
    Some(online)
}

pub fn boot_uuid(adb: &str, serial: &str) -> String {
    let Some((code, stdout)) = adb_shell(
        adb,
        serial,
        &["cat", "/proc/sys/kernel/random/boot_id"],
        Duration::from_secs(6),
    ) else {
        return String::new();
    };
    if code != 0 {
        return String::new();
    }
    let trimmed = stdout.trim();
    if boot_uuid_re().is_match(trimmed) {
        trimmed.to_lowercase()
    } else {
        String::new()
    }
}

pub fn prefer_alias(serials: &[String]) -> String {
    let mut sorted = serials.to_vec();
    sorted.sort_by(|a, b| {
        let a_emu = a.starts_with("emulator-") && a["emulator-".len()..].chars().all(|c| c.is_ascii_digit());
        let b_emu = b.starts_with("emulator-") && b["emulator-".len()..].chars().all(|c| c.is_ascii_digit());
        (if a_emu { 0 } else { 1 }, a.as_str()).cmp(&(if b_emu { 0 } else { 1 }, b.as_str()))
    });
    sorted.into_iter().next().unwrap_or_default()
}

pub fn same_boot_transports(adb: &str, selected: &str, serials: &[String]) -> bool {
    let unique: Vec<String> = {
        let mut seen = HashSet::new();
        serials
            .iter()
            .filter(|s| seen.insert((*s).clone()))
            .cloned()
            .collect()
    };
    if !unique.iter().any(|s| s == selected) {
        return false;
    }
    if unique.len() == 1 {
        return true;
    }
    let identity = boot_uuid(adb, selected);
    if identity.is_empty() {
        return false;
    }
    unique
        .iter()
        .filter(|s| s.as_str() != selected)
        .all(|s| boot_uuid(adb, s) == identity)
}

pub fn auto_select_device(adb: &str, preferred: Option<&str>, serials: &[String]) -> Option<String> {
    let mut seen = HashSet::new();
    let online: Vec<String> = serials
        .iter()
        .filter(|s| seen.insert((*s).clone()))
        .cloned()
        .collect();
    if let Some(pref) = preferred {
        return online.iter().find(|s| s.as_str() == pref).cloned();
    }
    if online.is_empty() {
        return None;
    }
    if online.len() == 1 {
        return Some(online[0].clone());
    }

    let mut groups: HashMap<String, Vec<String>> = HashMap::new();
    for serial in &online {
        let boot = boot_uuid(adb, serial);
        let key = if boot.is_empty() {
            format!("transport:{serial}")
        } else {
            format!("boot:{boot}")
        };
        groups.entry(key).or_default().push(serial.clone());
    }
    let representatives: Vec<String> = groups.values().map(|g| prefer_alias(g)).collect();
    if representatives.len() == 1 {
        return Some(representatives[0].clone());
    }

    let running: Vec<String> = representatives
        .iter()
        .filter(|s| is_package_running(adb, s, GOOGLE_ONE_PKG))
        .cloned()
        .collect();
    if running.len() == 1 {
        return Some(running[0].clone());
    }
    if running.len() > 1 {
        return None;
    }

    let installed: Vec<String> = representatives
        .iter()
        .filter(|s| is_package_installed(adb, s, GOOGLE_ONE_PKG))
        .cloned()
        .collect();
    if installed.len() == 1 {
        return Some(installed[0].clone());
    }
    None
}

pub fn is_package_running(adb: &str, serial: &str, pkg: &str) -> bool {
    get_package_pid(adb, serial, pkg).is_some()
}

pub fn get_package_pid(adb: &str, serial: &str, pkg: &str) -> Option<u32> {
    let parse_pids = |out: &str| -> Option<u32> {
        let pids: Vec<u32> = out
            .split_whitespace()
            .filter_map(|t| t.parse::<u32>().ok())
            .collect();
        pids.into_iter().next()
    };
    if let Some((code, out)) = adb_shell(adb, serial, &["pidof", pkg], Duration::from_secs(6)) {
        if code == 0 {
            if let Some(pid) = parse_pids(&out) {
                return Some(pid);
            }
        }
    }
    let root_cmd = format!("pidof {pkg}");
    if let Some((code, out)) = shell_root(adb, serial, &root_cmd, Duration::from_secs(6)) {
        if code == 0 {
            return parse_pids(&out);
        }
    }
    None
}

pub fn is_package_installed(adb: &str, serial: &str, pkg: &str) -> bool {
    let Some((code, out)) = adb_shell(adb, serial, &["pm", "path", pkg], Duration::from_secs(8)) else {
        return false;
    };
    code == 0 && out.contains("package:")
}

pub fn close_blocking_apps(adb: &str, serial: &str) -> Vec<String> {
    let mut closed = Vec::new();
    for (label, package) in BLOCKING_APPS {
        if !is_package_running(adb, serial, package) {
            continue;
        }
        if let Some((code, _)) = adb_shell(adb, serial, &["am", "force-stop", package], Duration::from_secs(15)) {
            if code == 0 && !closed.iter().any(|l| l == label) {
                closed.push(label.to_string());
            }
        }
    }
    closed
}

pub fn linux_frida_compatibility_issue(adb: &str, serial: &str) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let Some((code, sdk)) = adb_shell(adb, serial, &["getprop", "ro.build.version.sdk"], Duration::from_secs(6)) else {
        return Some("Could not read the Android SDK version. Check the USB connection and retry.".to_string());
    };
    if code != 0 {
        return Some("Could not read the Android SDK version. Check the USB connection and retry.".to_string());
    }
    let Ok(sdk_num) = sdk.trim().parse::<u32>() else {
        return Some("Could not read the Android SDK version. Check the USB connection and retry.".to_string());
    };
    if sdk_num >= ANDROID_16_SDK {
        return Some(format!(
            "Device setup blocked on Android SDK {sdk_num}. The pinned Frida {FRIDA_REQUIRED} predates Android 16 support."
        ));
    }
    None
}

pub fn inspect_device_info(adb: &str, serial: &str) -> DeviceInfo {
    let release = adb_shell(adb, serial, &["getprop", "ro.build.version.release"], Duration::from_secs(5))
        .filter(|(c, _)| *c == 0)
        .map(|(_, s)| s)
        .unwrap_or_else(|| "?".to_string());
    let sdk = adb_shell(adb, serial, &["getprop", "ro.build.version.sdk"], Duration::from_secs(5))
        .filter(|(c, _)| *c == 0)
        .map(|(_, s)| s)
        .unwrap_or_else(|| "?".to_string());
    let abi = adb_shell(adb, serial, &["getprop", "ro.product.cpu.abi"], Duration::from_secs(5))
        .filter(|(c, _)| *c == 0)
        .map(|(_, s)| s)
        .unwrap_or_else(|| "unknown".to_string());
    let root_out = adb_shell(adb, serial, &["id"], Duration::from_secs(5))
        .filter(|(c, _)| *c == 0)
        .map(|(_, s)| s)
        .unwrap_or_default();
    let root_status = if root_out.contains("uid=0(") {
        "root".to_string()
    } else {
        "non-root (su may be available)".to_string()
    };
    let play_installed = is_package_installed(adb, serial, GOOGLE_PLAY_PKG);
    let google_one_installed = is_package_installed(adb, serial, GOOGLE_ONE_PKG);

    DeviceInfo {
        serial: serial.to_string(),
        release,
        sdk,
        abi,
        root_status,
        play_installed,
        google_one_installed,
    }
}

pub fn inspect_connection() -> ConnectionDiagnosis {
    let mut details = vec![format!(
        "Host: {} ({})",
        std::env::consts::OS,
        std::env::consts::ARCH
    )];
    details.push(format!("Frida target protocol: {FRIDA_REQUIRED} (built-in Rust D-Bus client)"));

    let Some(adb) = locate_adb() else {
        return ConnectionDiagnosis {
            status: "missing_adb".to_string(),
            headline: "ADB not found".to_string(),
            details,
            guidance: "Install Android SDK Platform-Tools and add adb to PATH or set ADB_PATH.".to_string(),
        };
    };
    details.push(format!("ADB: {adb}"));

    let Some((code, stdout, _)) = run_adb_raw(&adb, &["devices"], Duration::from_secs(8)) else {
        return ConnectionDiagnosis {
            status: "adb_error".to_string(),
            headline: "ADB did not respond".to_string(),
            details,
            guidance: "Check Android SDK Platform-Tools and ADB permissions. No checkout started.".to_string(),
        };
    };
    if code != 0 {
        return ConnectionDiagnosis {
            status: "adb_error".to_string(),
            headline: "ADB returned an error".to_string(),
            details,
            guidance: "Check Android SDK Platform-Tools and ADB server status.".to_string(),
        };
    }

    let rows = parse_adb_devices_table(&stdout);
    let online: Vec<String> = rows
        .iter()
        .filter(|(_, state)| state == "device")
        .map(|(serial, _)| serial.clone())
        .collect();

    if online.is_empty() {
        let states: Vec<&str> = rows.iter().map(|(_, s)| s.as_str()).collect();
        details.push(format!(
            "Android devices: {} (states: {})",
            rows.len(),
            if states.is_empty() {
                "none".to_string()
            } else {
                states.join(", ")
            }
        ));
        let guidance = if states.contains(&"unauthorized") {
            "Unlock Android and approve its USB debugging authorization prompt."
        } else if states.contains(&"offline") {
            "Restart the Android instance and verify ADB reports 'device'."
        } else {
            "Start emulator or connect rooted Android device via USB with ADB debugging enabled."
        };
        return ConnectionDiagnosis {
            status: "no_online_device".to_string(),
            headline: "No authorized Android device".to_string(),
            details,
            guidance: guidance.to_string(),
        };
    }

    if online.len() > 1 {
        details.push(format!("Online Android transports: {}", online.len()));
        return ConnectionDiagnosis {
            status: "ambiguous".to_string(),
            headline: "Multiple Android transports".to_string(),
            details,
            guidance: "Select the intended device in the Device dropdown or disconnect extra devices.".to_string(),
        };
    }

    let serial = &online[0];
    let info = inspect_device_info(&adb, serial);
    details.push(format!("Android {} (SDK {}) · ABI {}", info.release, info.sdk, info.abi));
    details.push(format!(
        "Google Play Store: {}",
        if info.play_installed { "installed" } else { "not detected" }
    ));
    details.push(format!(
        "Google One: {}",
        if info.google_one_installed { "installed" } else { "not detected" }
    ));
    details.push(format!("ADB shell: {}", info.root_status));

    if let Some(issue) = linux_frida_compatibility_issue(&adb, serial) {
        return ConnectionDiagnosis {
            status: "frida_compatibility_blocked".to_string(),
            headline: "Android connected; setup blocked".to_string(),
            details,
            guidance: issue,
        };
    }
    if !info.play_installed {
        return ConnectionDiagnosis {
            status: "missing_google_play".to_string(),
            headline: "Google Play Store not detected".to_string(),
            details,
            guidance: "Enable Google Play Store or use a Google Play-enabled emulator image.".to_string(),
        };
    }
    if !info.google_one_installed {
        return ConnectionDiagnosis {
            status: "missing_google_one".to_string(),
            headline: "Google One not detected".to_string(),
            details,
            guidance: "Install Google One from Google Play Store on the selected device.".to_string(),
        };
    }

    ConnectionDiagnosis {
        status: "connected".to_string(),
        headline: "Basic Android connection found".to_string(),
        details,
        guidance: "Ready to run Environment check or Scan offers.".to_string(),
    }
}

pub fn ensure_root(adb: &str, serial: &str) -> Result<(), String> {
    let check_uid = || {
        adb_shell(adb, serial, &["id"], Duration::from_secs(12))
            .map(|(_, s)| s)
            .unwrap_or_default()
    };
    let mut uid = check_uid();
    if !uid.contains("uid=0") {
        let _ = run_adb_raw(adb, &["-s", serial, "root"], Duration::from_secs(20));
        std::thread::sleep(Duration::from_secs(2));
        uid = check_uid();
    }
    if !uid.contains("uid=0") {
        if let Some((_, su_out)) = adb_shell(adb, serial, &["su", "-c", "id"], Duration::from_secs(12)) {
            uid = su_out;
        }
    }
    if !uid.contains("uid=0") {
        return Err("Root is unavailable. Enable root in emulator settings and restart, or run adb root manually.".to_string());
    }
    Ok(())
}

pub fn shell_root(adb: &str, serial: &str, cmd: &str, timeout: Duration) -> Option<(i32, String)> {
    let direct_uid = adb_shell(adb, serial, &["id"], Duration::from_secs(5))
        .map(|(_, s)| s)
        .unwrap_or_default();
    if direct_uid.contains("uid=0") {
        adb_shell(adb, serial, &[cmd], timeout)
    } else {
        let escaped = format!("'{}'", cmd.replace('\'', "'\\''"));
        adb_shell(adb, serial, &["su", "-c", &escaped], timeout)
    }
}

pub fn ensure_network(adb: &str, serial: &str, log: &mut dyn FnMut(&str)) {
    if let Some((_, proxy)) = adb_shell(
        adb,
        serial,
        &["settings", "get", "global", "http_proxy"],
        Duration::from_secs(8),
    ) {
        if !proxy.is_empty() && proxy != "null" && proxy != ":0" {
            let _ = adb_shell(
                adb,
                serial,
                &["settings", "put", "global", "http_proxy", ":0"],
                Duration::from_secs(8),
            );
            log(&format!("Cleared Android proxy (previous value: {proxy}) to restore network access"));
        }
    }
    for vpn in [
        "com.github.metacubex.clash.meta",
        "com.github.kr328.clash",
    ] {
        if is_package_installed(adb, serial, vpn) {
            let _ = adb_shell(adb, serial, &["am", "force-stop", vpn], Duration::from_secs(8));
            log(&format!("Temporarily stopped {vpn}, which may intercept Google Play traffic"));
        }
    }
}

fn resolve_launcher_activity(adb: &str, serial: &str, pkg: &str, fallback: Option<&str>) -> Option<String> {
    if let Some((_, out)) = adb_shell(
        adb,
        serial,
        &[
            "cmd", "package", "resolve-activity", "--brief",
            "-a", "android.intent.action.MAIN",
            "-c", "android.intent.category.LAUNCHER",
            "-p", pkg,
        ],
        Duration::from_secs(8),
    ) {
        if let Some(comp) = out.lines().find(|l| l.trim().starts_with(&format!("{pkg}/"))) {
            return Some(comp.trim().to_string());
        }
    }
    fallback.map(|s| s.to_string())
}

fn launch_package_with_fallback(
    adb: &str,
    serial: &str,
    pkg: &str,
    label: &str,
    fallback_activity: Option<&str>,
    log: &mut dyn FnMut(&str),
) -> bool {
    let (m_code, m_out) = adb_shell(
        adb,
        serial,
        &["monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"],
        Duration::from_secs(20),
    )
    .unwrap_or((-1, String::new()));

    let monkey_failed = m_code != 0
        || m_out.contains("No activities found")
        || m_out.contains("monkey aborted")
        || m_out.contains("Exception");
    if monkey_failed {
        let preview = m_out.lines().next().unwrap_or("").trim();
        log(&format!(
            "{label} monkey launch returned code={m_code} ({preview}); trying am start..."
        ));
    } else {
        for _ in 0..5 {
            std::thread::sleep(Duration::from_secs(1));
            if is_package_running(adb, serial, pkg) {
                return true;
            }
        }
        log(&format!(
            "{label} did not appear via monkey within 5s; trying am start..."
        ));
    }

    if let Some(comp) = resolve_launcher_activity(adb, serial, pkg, fallback_activity) {
        let (a_code, a_out) = adb_shell(
            adb,
            serial,
            &["am", "start", "-W", "-n", &comp],
            Duration::from_secs(20),
        )
        .unwrap_or((-1, String::new()));
        if a_code != 0 {
            let preview = a_out.lines().next().unwrap_or("").trim();
            log(&format!("{label} am start -n {comp} returned code={a_code} ({preview})"));
        }
    } else {
        let (a_code, a_out) = adb_shell(
            adb,
            serial,
            &[
                "am", "start", "-W",
                "-a", "android.intent.action.MAIN",
                "-c", "android.intent.category.LAUNCHER",
                "-p", pkg,
            ],
            Duration::from_secs(20),
        )
        .unwrap_or((-1, String::new()));
        if a_code != 0 {
            let preview = a_out.lines().next().unwrap_or("").trim();
            log(&format!("{label} am start launcher intent returned code={a_code} ({preview})"));
        }
    }

    for _ in 0..15 {
        if is_package_running(adb, serial, pkg) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

pub fn ensure_vending(adb: &str, serial: &str, restart: bool, log: &mut dyn FnMut(&str)) -> bool {
    if !is_package_installed(adb, serial, GOOGLE_PLAY_PKG) {
        log("Google Play Store (com.android.vending) is not installed on this device.");
        return false;
    }
    if is_package_running(adb, serial, GOOGLE_PLAY_PKG) {
        if !restart {
            log("Google Play Store process is running");
            return true;
        }
        log("Refreshing Google Play Store before checking offers.");
        if cfg!(target_os = "macos") {
            let _ = dismiss_play_account_dialog_on_mac(adb, serial);
        } else {
            let _ = adb_shell(adb, serial, &["am", "force-stop", GOOGLE_PLAY_PKG], Duration::from_secs(15));
        }
    } else {
        log("Google Play Store is not running; attempting to start it...");
    }

    let fallback = format!("{GOOGLE_PLAY_PKG}/com.google.android.finsky.activities.MainActivity");
    for attempt in 0..2 {
        if attempt > 0 {
            log("Google Play Store did not start; restarting once.");
            if !cfg!(target_os = "macos") {
                let _ = adb_shell(adb, serial, &["am", "force-stop", GOOGLE_PLAY_PKG], Duration::from_secs(15));
            }
        }
        if launch_package_with_fallback(
            adb,
            serial,
            GOOGLE_PLAY_PKG,
            "Google Play Store",
            Some(&fallback),
            log,
        ) {
            log("Google Play Store started");
            std::thread::sleep(Duration::from_secs(2));
            return true;
        }
    }
    log("Google Play Store did not start. Open it manually or restart the emulator.");
    false
}

pub fn launch_google_one(adb: &str, serial: &str, log: &mut dyn FnMut(&str)) -> Option<u32> {
    if !is_package_installed(adb, serial, GOOGLE_ONE_PKG) {
        log("Google One is not installed or enabled.");
        return None;
    }
    log("Restarting Google One before querying offers");
    let _ = adb_shell(adb, serial, &["am", "force-stop", GOOGLE_ONE_PKG], Duration::from_secs(15));
    let fallback = format!("{GOOGLE_ONE_PKG}/{GOOGLE_ONE_PKG}.LauncherActivity");
    if launch_package_with_fallback(
        adb,
        serial,
        GOOGLE_ONE_PKG,
        "Google One",
        Some(&fallback),
        log,
    ) {
        if let Some(pid) = get_package_pid(adb, serial, GOOGLE_ONE_PKG) {
            log(&format!("Google One running (PID {pid})"));
            return Some(pid);
        }
    }
    log("Google One did not launch cleanly.");
    None
}

pub fn ensure_module_apk(
    adb: &str,
    serial: &str,
    remote_path: &str,
    use_910: bool,
    log: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let quoted = format!("'{}'", remote_path.replace('\'', "'\\''"));
    let check_cmd = format!(
        "if [ -L {quoted} ]; then echo invalid; elif [ -f {quoted} ]; then echo present; elif [ -e {quoted} ]; then echo invalid; else echo missing; fi"
    );
    let (_, state) = adb_shell(adb, serial, &[&check_cmd], Duration::from_secs(15))
        .ok_or_else(|| "Billing module setup failed".to_string())?;
    let state = state.trim();
    if state != "present" && state != "missing" {
        return Err("Billing module setup failed: unexpected remote file type".to_string());
    }
    if state == "missing" {
        log("Pushing billing module to Android (one-time setup)...");
        let tmp = tempfile::NamedTempFile::new()
            .map_err(|_| "Billing module setup failed: cannot create temp file".to_string())?;
        if use_910 {
            std::fs::write(tmp.path(), EMBEDDED_MODULE_910_APK)
                .map_err(|_| "Billing module setup failed: cannot write module_910".to_string())?;
        } else {
            let cleaned: String = EMBEDDED_MODULE_521_B64
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(cleaned)
                .map_err(|_| "Billing module setup failed: invalid embedded module".to_string())?;
            std::fs::write(tmp.path(), decoded)
                .map_err(|_| "Billing module setup failed: cannot write module_521".to_string())?;
        }
        let tmp_path = tmp.path().to_string_lossy().to_string();
        let (code, _, _) = run_adb_raw(
            adb,
            &["-s", serial, "push", &tmp_path, remote_path],
            Duration::from_secs(120),
        )
        .ok_or_else(|| "Billing module setup failed: adb push timed out".to_string())?;
        if code != 0 {
            return Err("Billing module setup failed: adb push failed".to_string());
        }
    }
    let perm_cmd = format!("test ! -L {quoted} && test -f {quoted} && chmod 644 {quoted} && echo ok");
    let ok_direct = adb_shell(adb, serial, &[&perm_cmd], Duration::from_secs(15))
        .map(|(_, s)| s.trim() == "ok")
        .unwrap_or(false);
    if !ok_direct {
        let ok_su = shell_root(adb, serial, &perm_cmd, Duration::from_secs(15))
            .map(|(_, s)| s.trim() == "ok")
            .unwrap_or(false);
        if !ok_su {
            return Err("Billing module setup failed: permission check failed".to_string());
        }
    }
    log(if state == "present" {
        "Billing module is already installed"
    } else {
        "Billing module installed"
    });
    Ok(())
}

pub fn available_google_accounts(adb: &str, serial: &str) -> Vec<String> {
    let Some((code, out)) = adb_shell(
        adb,
        serial,
        &["dumpsys account | grep 'type=com.google'"],
        Duration::from_secs(12),
    ) else {
        return Vec::new();
    };
    if code != 0 {
        return Vec::new();
    }
    let mut found = HashSet::new();
    for line in out.lines() {
        if !line.contains("type=com.google") {
            continue;
        }
        for m in email_extract_re().find_iter(line) {
            let email = m.as_str().to_lowercase();
            if email.len() <= 254 && is_valid_email(&email) {
                found.insert(email);
            }
        }
    }
    let mut list: Vec<String> = found.into_iter().collect();
    list.sort();
    list
}

#[derive(Debug, Clone)]
pub struct UiNode {
    pub text: String,
    pub desc: String,
    pub package: String,
    pub class: String,
    pub enabled: bool,
    pub clickable: bool,
    pub x: i32,
    pub y: i32,
}

fn attr_val(tag: &str, name: &str) -> String {
    let needle = format!(r#"{name}=""#);
    if let Some(start) = tag.find(&needle) {
        let rest = &tag[start + needle.len()..];
        if let Some(end) = rest.find('"') {
            return rest[..end].to_string();
        }
    }
    String::new()
}

pub fn parse_ui_nodes(xml: &str) -> Vec<UiNode> {
    static BOUNDS_RE: OnceLock<Regex> = OnceLock::new();
    let bounds_re = BOUNDS_RE.get_or_init(|| {
        Regex::new(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]").unwrap()
    });
    static NODE_RE: OnceLock<Regex> = OnceLock::new();
    let node_re = NODE_RE.get_or_init(|| Regex::new(r"<node[^>]*>").unwrap());

    let mut nodes = Vec::new();
    for m in node_re.find_iter(xml) {
        let tag = m.as_str();
        let bounds = attr_val(tag, "bounds");
        let Some(caps) = bounds_re.captures(&bounds) else {
            continue;
        };
        let x1: i32 = caps[1].parse().unwrap_or(0);
        let y1: i32 = caps[2].parse().unwrap_or(0);
        let x2: i32 = caps[3].parse().unwrap_or(0);
        let y2: i32 = caps[4].parse().unwrap_or(0);
        nodes.push(UiNode {
            text: attr_val(tag, "text"),
            desc: attr_val(tag, "content-desc"),
            package: attr_val(tag, "package"),
            class: attr_val(tag, "class"),
            enabled: attr_val(tag, "enabled") == "true",
            clickable: attr_val(tag, "clickable") == "true",
            x: (x1 + x2) / 2,
            y: (y1 + y2) / 2,
        });
    }
    nodes
}

fn capture_ui_once(adb: &str, serial: &str) -> Result<String, String> {
    let nonce = format!("{:x}", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0));
    let remote = format!("/sdcard/eplus-ui-{nonce}.xml");
    let result = (|| {
        let (dump_code, _, dump_err) = run_adb_raw(
            adb,
            &["-s", serial, "shell", "uiautomator", "dump", &remote],
            Duration::from_secs(20),
        )
        .ok_or_else(|| "Android UI capture failed".to_string())?;
        if dump_code != 0 && dump_code != 139 {
            if dump_err.to_lowercase().contains("sigsegv")
                || dump_err.to_lowercase().contains("segmentation fault")
            {
                return Err("Android UI capture failed".to_string());
            }
            return Ok(String::new());
        }
        if let Some((cat_code, xml)) = adb_shell(adb, serial, &["cat", &remote], Duration::from_secs(6)) {
            if cat_code == 0 {
                let trimmed = xml.trim();
                if trimmed.contains("<hierarchy") && trimmed.ends_with("</hierarchy>") {
                    return Ok(trimmed.to_string());
                }
            }
        }
        if dump_code == 139 {
            return Err("Android UI capture failed".to_string());
        }
        Ok(String::new())
    })();
    let _ = adb_shell(adb, serial, &["rm", "-f", &remote], Duration::from_secs(4));
    result
}

pub fn capture_ui_xml(adb: &str, serial: &str) -> Result<String, String> {
    for attempt in 0..2 {
        if let Ok(xml) = capture_ui_once(adb, serial) {
            if !xml.is_empty() {
                return Ok(xml);
            }
        }
        if attempt == 0 {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    Err("Android UI capture failed".to_string())
}

fn dismiss_play_account_dialog_on_mac(adb: &str, serial: &str) -> bool {
    let Ok(xml) = capture_ui_once(adb, serial) else {
        return false;
    };
    if xml.is_empty() {
        return false;
    }
    let nodes = parse_ui_nodes(&xml);
    let pkgs: HashSet<&str> = nodes
        .iter()
        .map(|n| n.package.as_str())
        .filter(|p| !p.is_empty())
        .collect();
    if pkgs.len() != 1 || !pkgs.contains(GOOGLE_PLAY_PKG) {
        return false;
    }
    for n in &nodes {
        if n.package == GOOGLE_PLAY_PKG
            && n.desc.eq_ignore_ascii_case("close account menu")
            && n.enabled
            && n.clickable
        {
            let _ = adb_shell(adb, serial, &["input", "keyevent", "4"], Duration::from_secs(10));
            return true;
        }
    }
    false
}

pub fn current_play_account(adb: &str, serial: &str, restart: bool) -> Result<Option<String>, String> {
    let mut xml = if restart {
        if cfg!(target_os = "macos") {
            dismiss_play_account_dialog_on_mac(adb, serial);
        } else {
            let _ = adb_shell(adb, serial, &["am", "force-stop", GOOGLE_PLAY_PKG], Duration::from_secs(15));
        }
        String::new()
    } else {
        capture_ui_xml(adb, serial)?
    };

    if !xml.contains(&format!("package=\"{GOOGLE_PLAY_PKG}\"")) {
        let target = format!("{GOOGLE_PLAY_PKG}/com.google.android.finsky.activities.MainActivity");
        let resolved = adb_shell(
            adb,
            serial,
            &[
                "cmd", "package", "resolve-activity", "--brief",
                "-a", "android.intent.action.MAIN",
                "-c", "android.intent.category.LAUNCHER",
                "-p", GOOGLE_PLAY_PKG,
            ],
            Duration::from_secs(8),
        )
        .and_then(|(_, out)| {
            out.lines()
                .find(|l| l.starts_with(&format!("{GOOGLE_PLAY_PKG}/")))
                .map(|s| s.trim().to_string())
        })
        .unwrap_or(target);

        let _ = adb_shell(adb, serial, &["am", "start", "-n", &resolved], Duration::from_secs(25));
        std::thread::sleep(Duration::from_secs(3));
        xml = capture_ui_xml(adb, serial)?;
    }

    if !xml.contains(&format!("package=\"{GOOGLE_PLAY_PKG}\"")) {
        return Ok(None);
    }

    let profile_nodes = parse_ui_nodes(&xml);
    static SIGNED_IN_RE: OnceLock<Regex> = OnceLock::new();
    let signed_in_re = SIGNED_IN_RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:(?:Google Account|Tài khoản Google|Google 帐号|Google 账号)\s*[:：]|Signed in as\s+)").unwrap()
    });

    let mut active = HashSet::new();
    for n in &profile_nodes {
        if signed_in_re.is_match(&n.desc) {
            for m in email_extract_re().find_iter(&n.desc) {
                active.insert(m.as_str().to_lowercase());
            }
        }
    }
    if active.len() == 1 {
        return Ok(active.into_iter().next());
    }
    if active.len() > 1 {
        return Ok(None);
    }

    let settings_labels = [
        "Account and settings",
        "账号和设置",
        "Аккаунт и настройки",
        "Tài khoản và chế độ cài đặt",
    ];
    let mut opened_profile = false;
    for n in &profile_nodes {
        let lower_desc = n.desc.to_lowercase();
        if settings_labels.iter().any(|lbl| lower_desc.contains(&lbl.to_lowercase())) {
            let tap_cmd = format!("input tap {} {}", n.x, n.y);
            let _ = adb_shell(adb, serial, &[&tap_cmd], Duration::from_secs(8));
            std::thread::sleep(Duration::from_secs(3));
            opened_profile = true;
            break;
        }
    }
    if !opened_profile {
        return Ok(None);
    }
    let popup_xml = capture_ui_xml(adb, serial)?;
    let _ = adb_shell(adb, serial, &["input", "keyevent", "4"], Duration::from_secs(8));

    let mut emails = HashSet::new();
    for n in parse_ui_nodes(&popup_xml) {
        let combined = format!("{} {}", n.desc, n.text);
        for m in email_extract_re().find_iter(&combined) {
            emails.insert(m.as_str().to_lowercase());
        }
    }
    if emails.len() == 1 {
        Ok(emails.into_iter().next())
    } else {
        Ok(None)
    }
}

pub fn open_android_accounts(serial: &str) -> Result<(), String> {
    if !is_valid_serial(serial) {
        return Err("Invalid ADB serial".to_string());
    }
    let adb = locate_adb().ok_or_else(|| "ADB is unavailable".to_string())?;
    let (code, stdout, _) = run_adb_raw(
        &adb,
        &[
            "-s", serial, "shell", "am", "start", "-W",
            "-a", "android.settings.SYNC_SETTINGS",
            "-p", "com.android.settings",
        ],
        Duration::from_secs(20),
    )
    .ok_or_else(|| "Failed to open Android account settings".to_string())?;
    if code == 0 && stdout.lines().any(|l| l.trim() == "Status: ok") {
        Ok(())
    } else {
        Err("Android settings did not open cleanly".to_string())
    }
}

pub fn open_official_url(serial: &str, url: &str) -> Result<(), String> {
    if !is_valid_serial(serial) {
        return Err("Invalid ADB serial".to_string());
    }
    let adb = locate_adb().ok_or_else(|| "ADB is unavailable".to_string())?;
    let (code, stdout, _) = run_adb_raw(
        &adb,
        &[
            "-s", serial, "shell", "am", "start", "-W",
            "-a", "android.intent.action.VIEW", "-d", url,
        ],
        Duration::from_secs(20),
    )
    .ok_or_else(|| "Failed to launch official URL on Android".to_string())?;
    if code == 0 && stdout.lines().any(|l| l.trim() == "Status: ok") {
        Ok(())
    } else {
        Err("Official page launch failed on Android".to_string())
    }
}

pub fn connect_common_emulator_ports(adb: &str) -> Option<String> {
    let existing = online_serials(adb).unwrap_or_default();
    if !existing.is_empty() {
        return auto_select_device(adb, None, &existing);
    }
    for port in ["16384", "7555", "16416", "62001", "21503"] {
        let target = format!("127.0.0.1:{port}");
        let _ = run_adb_raw(adb, &["connect", &target], Duration::from_secs(6));
        let online = online_serials(adb).unwrap_or_default();
        if !online.is_empty() {
            return auto_select_device(adb, None, &online);
        }
    }
    None
}
