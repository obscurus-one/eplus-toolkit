use crate::adb::{
    adb_shell, ensure_module_apk, ensure_network, ensure_root, ensure_vending, get_package_pid,
    launch_google_one, run_adb_raw, shell_root, FRIDA_REMOTE, FRIDA_REQUIRED, GOOGLE_ONE_PKG,
    MODULE_910_REMOTE,
};
use base64::Engine;
use futures_lite::future;
use serde_json::Value;
use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zbus::interface;
use zbus::zvariant::Value as ZValue;

pub const EMBEDDED_PLAN_A_JS: &str = include_str!("../assets/frida/plan_a_billing.js");
pub const EMBEDDED_BILLING_READONLY_JS: &str = include_str!("../assets/frida/billing.js");
pub const EMBEDDED_SKU_QUERY_JS: &str = include_str!("../assets/frida/sku_query_readonly.js");

pub const FRIDA_DEFAULT_PORT: u16 = 27042;

type AgentScriptId = (u32,);
type AgentSessionId = (String,);
type AgentMessage = (i32, AgentScriptId, String, bool, Vec<u8>);

type LogSink = Arc<Mutex<Box<dyn FnMut(&str) + Send>>>;

struct SinkState {
    messages: Arc<Mutex<Vec<Value>>>,
    logger: LogSink,
}

#[interface(name = "re.frida.AgentMessageSink16")]
impl SinkState {
    async fn post_messages(&self, messages: Vec<AgentMessage>, _batch_id: u32) {
        let mut guard = self.messages.lock().unwrap();
        for (kind, _script_id, text, _has_data, _data) in messages {
            if kind == 1 {
                if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                    if let Some(ev) = parsed
                        .get("payload")
                        .and_then(|p| p.get("ev"))
                        .and_then(|e| e.as_str())
                    {
                        if let Ok(mut log) = self.logger.lock() {
                            log(&format!("[Frida JS] event: {ev}"));
                        }
                    } else if let Some(msg_type) = parsed.get("type").and_then(|t| t.as_str()) {
                        if msg_type == "error" {
                            let desc = parsed
                                .get("description")
                                .and_then(|d| d.as_str())
                                .unwrap_or("script error");
                            if let Ok(mut log) = self.logger.lock() {
                                log(&format!("[Frida JS] error: {desc}"));
                            }
                        }
                    }
                    guard.push(parsed);
                }
            }
        }
    }
}

/// Encode a single RFC 6455 WebSocket frame (binary opcode 0x02 by default, client-masked when `mask_key` is Some).
pub fn encode_ws_frame(opcode: u8, payload: &[u8], mask_key: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask_key.is_some() { 0x80 } else { 0x00 };
    let len = payload.len();
    if len <= 125 {
        out.push(mask_bit | (len as u8));
    } else if len <= 65535 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(key) = mask_key {
        out.extend_from_slice(&key);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ key[i % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

/// Decode one RFC 6455 WebSocket frame from a buffered reader + initial leftover slice.
pub fn read_ws_frame<R: Read>(
    reader: &mut R,
    leftover: &mut Vec<u8>,
) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut read_exact_buf = |dst: &mut [u8]| -> std::io::Result<bool> {
        let mut filled = 0;
        if !leftover.is_empty() {
            let take = leftover.len().min(dst.len());
            dst[..take].copy_from_slice(&leftover[..take]);
            leftover.drain(..take);
            filled += take;
        }
        while filled < dst.len() {
            let n = reader.read(&mut dst[filled..])?;
            if n == 0 {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated WebSocket frame",
                ));
            }
            filled += n;
        }
        Ok(true)
    };

    let mut hdr = [0u8; 2];
    if !read_exact_buf(&mut hdr)? {
        return Ok(None);
    }
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7f) as usize;
    if len == 126 {
        let mut ext = [0u8; 2];
        if !read_exact_buf(&mut ext)? {
            return Ok(None);
        }
        len = u16::from_be_bytes(ext) as usize;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        if !read_exact_buf(&mut ext)? {
            return Ok(None);
        }
        len = u64::from_be_bytes(ext) as usize;
    }
    if len > 32 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "WebSocket frame too large",
        ));
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        if !read_exact_buf(&mut m)? {
            return Ok(None);
        }
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    if len > 0 && !read_exact_buf(&mut payload)? {
        return Ok(None);
    }
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    Ok(Some((opcode, payload)))
}

#[cfg(unix)]
fn create_local_stream_pair() -> std::io::Result<(
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
)> {
    std::os::unix::net::UnixStream::pair()
}

#[cfg(not(unix))]
fn create_local_stream_pair() -> std::io::Result<(TcpStream, TcpStream)> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let client = TcpStream::connect(addr)?;
    let (server, _) = listener.accept()?;
    Ok((client, server))
}

#[cfg(unix)]
type LocalStream = std::os::unix::net::UnixStream;
#[cfg(not(unix))]
type LocalStream = TcpStream;

/// Perform HTTP/1.1 WebSocket upgrade to `/ws` on `frida-server` and bridge raw D-Bus bytes
/// across a local duplex stream so `zbus` communicates cleanly over Frida's WebService.
pub fn connect_frida_websocket_dbus(
    host: &str,
    port: u16,
    timeout: Duration,
    log: &mut dyn FnMut(&str),
) -> Result<(LocalStream, Arc<AtomicBool>), String> {
    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .map_err(|e| format!("Invalid Frida socket address: {e}"))?;
    log(&format!("[Frida] Connecting TCP {addr}..."));
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("Failed connecting to frida-server on {addr}: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

    let nonce_bytes: [u8; 16] = {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(123456789);
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&nanos.to_le_bytes());
        arr
    };
    let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce_bytes);
    let req = format!(
        "GET /ws HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Origin: http://{host}:{port}\r\n\
         User-Agent: Frida/{FRIDA_REQUIRED}\r\n\
         \r\n"
    );
    tcp.write_all(req.as_bytes())
        .map_err(|e| format!("Failed sending WebSocket upgrade to frida-server: {e}"))?;
    tcp.flush()
        .map_err(|e| format!("Failed flushing WebSocket upgrade: {e}"))?;

    let mut hdr_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let hdr_end;
    loop {
        let n = tcp
            .read(&mut chunk)
            .map_err(|e| format!("WebSocket handshake read failed from frida-server: {e}"))?;
        if n == 0 {
            return Err("frida-server closed connection during WebSocket handshake".to_string());
        }
        hdr_buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            hdr_end = pos + 4;
            break;
        }
        if hdr_buf.len() > 16384 {
            return Err("WebSocket handshake response exceeded 16 KB".to_string());
        }
    }

    let header_str = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
    let status_line = header_str.lines().next().unwrap_or("");
    if !status_line.contains("101") {
        return Err(format!(
            "frida-server rejected WebSocket /ws upgrade: {status_line}"
        ));
    }
    let leftover = hdr_buf[hdr_end..].to_vec();
    // Clear read timeout for long-lived message pump
    let _ = tcp.set_read_timeout(None);

    log("[Frida] WebSocket /ws handshake 101 Switching Protocols OK");

    let (dbus_end, bridge_end) = create_local_stream_pair()
        .map_err(|e| format!("Failed creating local stream pair for Frida D-Bus: {e}"))?;
    let shutdown = Arc::new(AtomicBool::new(false));

    let mut tcp_reader = tcp
        .try_clone()
        .map_err(|e| format!("Failed cloning Frida TCP stream: {e}"))?;
    let tcp_writer = Arc::new(Mutex::new(tcp));
    let tcp_writer_pong = Arc::clone(&tcp_writer);

    let mut bridge_writer = bridge_end
        .try_clone()
        .map_err(|e| format!("Failed cloning local bridge stream: {e}"))?;
    let mut bridge_reader = bridge_end;

    let shutdown_rx = Arc::clone(&shutdown);
    std::thread::Builder::new()
        .name("frida-ws-rx".into())
        .spawn(move || {
            let mut rem = leftover;
            while !shutdown_rx.load(Ordering::Relaxed) {
                match read_ws_frame(&mut tcp_reader, &mut rem) {
                    Ok(Some((opcode, payload))) => match opcode {
                        0x0 | 0x1 | 0x2 => {
                            if !payload.is_empty() && bridge_writer.write_all(&payload).is_err() {
                                break;
                            }
                            let _ = bridge_writer.flush();
                        }
                        0x8 => break, // Close
                        0x9 => {
                            // Ping -> Pong
                            let pong = encode_ws_frame(0xA, &payload, Some([0x12, 0x34, 0x56, 0x78]));
                            if let Ok(mut w) = tcp_writer_pong.lock() {
                                let _ = w.write_all(&pong);
                                let _ = w.flush();
                            }
                        }
                        _ => {}
                    },
                    Ok(None) | Err(_) => break,
                }
            }
            shutdown_rx.store(true, Ordering::Relaxed);
            #[cfg(unix)]
            let _ = bridge_writer.shutdown(std::net::Shutdown::Both);
        })
        .map_err(|e| format!("Failed spawning Frida WS reader thread: {e}"))?;

    let shutdown_tx = Arc::clone(&shutdown);
    std::thread::Builder::new()
        .name("frida-ws-tx".into())
        .spawn(move || {
            let mut buf = [0u8; 65536];
            let mut mask_seed: u32 = 0x9e37_79b9;
            while !shutdown_tx.load(Ordering::Relaxed) {
                match bridge_reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        mask_seed = mask_seed.wrapping_mul(1664525).wrapping_add(1013904223);
                        let frame = encode_ws_frame(0x2, &buf[..n], Some(mask_seed.to_be_bytes()));
                        if let Ok(mut w) = tcp_writer.lock() {
                            if w.write_all(&frame).is_err() || w.flush().is_err() {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
            }
            shutdown_tx.store(true, Ordering::Relaxed);
        })
        .map_err(|e| format!("Failed spawning Frida WS writer thread: {e}"))?;

    Ok((dbus_end, shutdown))
}

async fn with_timeout<T, F>(dur: Duration, label: &str, fut: F) -> Result<T, String>
where
    F: std::future::Future<Output = Result<T, String>>,
{
    let label_owned = label.to_string();
    future::or(fut, async move {
        async_io::Timer::after(dur).await;
        Err(format!("Timed out after {}s during: {label_owned}", dur.as_secs()))
    })
    .await
}

pub fn ensure_frida_server(
    adb: &str,
    serial: &str,
    log: &mut dyn FnMut(&str),
) -> Result<(), String> {
    log("[Frida] Checking frida-server status on device...");
    let running = adb_shell(adb, serial, &["pidof frida-server || true"], Duration::from_secs(6))
        .map(|(_, s)| s)
        .unwrap_or_default();
    let version_cmd = format!("{FRIDA_REMOTE} --version 2>/dev/null");
    let deployed_version = adb_shell(adb, serial, &[&version_cmd], Duration::from_secs(10))
        .map(|(_, s)| s)
        .unwrap_or_default();

    if !running.is_empty() && deployed_version == FRIDA_REQUIRED {
        log(&format!("[Frida] frida-server {FRIDA_REQUIRED} already running (PID {running})"));
        return Ok(());
    }

    if !running.is_empty() {
        log(&format!(
            "[Frida] Restarting frida-server (device version: {})",
            if deployed_version.is_empty() { "unknown" } else { &deployed_version }
        ));
        for pid in running.split_whitespace() {
            if pid.chars().all(|c| c.is_ascii_digit()) {
                let cmd = format!("kill {pid}");
                let _ = adb_shell(adb, serial, &[&cmd], Duration::from_secs(6));
            }
        }
        std::thread::sleep(Duration::from_secs(1));
        let rem = adb_shell(adb, serial, &["pidof frida-server || true"], Duration::from_secs(6))
            .map(|(_, s)| s)
            .unwrap_or_default();
        if !rem.is_empty() {
            for pid in rem.split_whitespace() {
                if pid.chars().all(|c| c.is_ascii_digit()) {
                    let cmd = format!("kill -9 {pid}");
                    let _ = shell_root(adb, serial, &cmd, Duration::from_secs(6));
                }
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let still = adb_shell(adb, serial, &["pidof frida-server || true"], Duration::from_secs(6))
            .map(|(_, s)| s)
            .unwrap_or_default();
        if !still.is_empty() {
            return Err("Cannot stop old Frida server; restart emulator and retry.".to_string());
        }
    }

    if deployed_version != FRIDA_REQUIRED {
        let abi = adb_shell(adb, serial, &["getprop", "ro.product.cpu.abi"], Duration::from_secs(6))
            .map(|(_, s)| s)
            .unwrap_or_default();
        let arch = match abi.trim() {
            "arm64-v8a" => "arm64",
            "armeabi-v7a" | "armeabi" => "arm",
            "x86_64" => "x86_64",
            "x86" => "x86",
            other => return Err(format!("Unsupported device ABI: {other}")),
        };
        let url = format!(
            "https://github.com/frida/frida/releases/download/{FRIDA_REQUIRED}/frida-server-{FRIDA_REQUIRED}-android-{arch}.xz"
        );
        log(&format!("[Frida] Downloading official frida-server {FRIDA_REQUIRED} ({arch})..."));
        let resp = ureq::get(&url)
            .timeout(Duration::from_secs(120))
            .call()
            .map_err(|e| format!("Failed to download frida-server {FRIDA_REQUIRED}: {e}"))?;
        let mut compressed = Vec::new();
        resp.into_reader()
            .take(64 * 1024 * 1024)
            .read_to_end(&mut compressed)
            .map_err(|e| format!("Failed reading frida-server download: {e}"))?;

        log("[Frida] Decompressing frida-server XZ archive...");
        let mut decompressed = Vec::new();
        lzma_rs::xz_decompress(&mut Cursor::new(&compressed), &mut decompressed)
            .map_err(|e| format!("Failed decompressing frida-server .xz: {e}"))?;

        let tmp = tempfile::NamedTempFile::new()
            .map_err(|e| format!("Failed creating temp file for frida-server: {e}"))?;
        std::fs::write(tmp.path(), &decompressed)
            .map_err(|e| format!("Failed writing frida-server binary: {e}"))?;
        let tmp_str = tmp.path().to_string_lossy().to_string();

        log("[Frida] Pushing frida-server to Android...");
        let (code, _, _) = run_adb_raw(
            adb,
            &["-s", serial, "push", &tmp_str, FRIDA_REMOTE],
            Duration::from_secs(180),
        )
        .ok_or_else(|| "adb push frida-server timed out".to_string())?;
        if code != 0 {
            return Err("Failed pushing frida-server to Android".to_string());
        }
        let chmod_cmd = format!("chmod 755 {FRIDA_REMOTE}");
        let _ = shell_root(adb, serial, &chmod_cmd, Duration::from_secs(10));
    }

    log("[Frida] Starting frida-server daemon (-D)...");
    let start_cmd = format!(
        "{FRIDA_REMOTE} -D -l 0.0.0.0:{FRIDA_DEFAULT_PORT} </dev/null >/dev/null 2>&1"
    );
    let _ = shell_root(adb, serial, &start_cmd, Duration::from_secs(10));

    for attempt in 1..=20 {
        std::thread::sleep(Duration::from_millis(500));
        let pid = adb_shell(adb, serial, &["pidof frida-server || true"], Duration::from_secs(4))
            .map(|(_, s)| s)
            .unwrap_or_default();
        if !pid.is_empty() {
            log(&format!(
                "[Frida] frida-server {FRIDA_REQUIRED} started (PID {pid}, attempt {attempt})"
            ));
            return Ok(());
        }
    }
    Err(format!("frida-server {FRIDA_REQUIRED} could not start"))
}

pub struct FridaSession {
    conn: zbus::Connection,
    session_path: String,
    script_id: AgentScriptId,
    messages: Arc<Mutex<Vec<Value>>>,
    batch_id: u32,
    ws_shutdown: Arc<AtomicBool>,
}

impl FridaSession {
    pub fn attach_and_load(
        adb: &str,
        serial: &str,
        pid: u32,
        port: u16,
        script_source: &str,
        timeout: Duration,
        cancel: &Arc<AtomicBool>,
        log: &mut dyn FnMut(&str),
    ) -> Result<Self, String> {
        let forward_spec = format!("tcp:{port}");
        log(&format!("[Frida] Forwarding ADB {forward_spec}..."));
        let (fwd_code, _, fwd_err) = run_adb_raw(
            adb,
            &["-s", serial, "forward", &forward_spec, &forward_spec],
            Duration::from_secs(10),
        )
        .ok_or_else(|| "adb forward timed out".to_string())?;
        if fwd_code != 0 {
            return Err(format!("Could not forward Frida port over ADB: {fwd_err}"));
        }

        let Some(live_pid) = get_package_pid(adb, serial, GOOGLE_ONE_PKG) else {
            return Err("Google One is not running on the selected device".to_string());
        };
        if live_pid != pid {
            return Err("Google One PID changed before attaching".to_string());
        }

        let (dbus_stream, ws_shutdown) =
            connect_frida_websocket_dbus("127.0.0.1", port, Duration::from_secs(8), log)?;

        let messages = Arc::new(Mutex::new(Vec::new()));
        let script_owned = script_source.to_string();
        let msgs_clone = Arc::clone(&messages);
        let shared_logger: LogSink = Arc::new(Mutex::new(Box::new(|_: &str| {})));
        // We keep JS event logs in messages + print status inside wait_for_event too.

        log("[Frida] Building D-Bus p2p session over WebSocket...");
        let (conn, session_path, script_id) = async_io::block_on(async {
            let async_sock = async_io::Async::new(dbus_stream)
                .map_err(|e| format!("Failed wrapping Frida socket for async I/O: {e}"))?;

            // GLib DBusConnection in frida-server uses DELAY_MESSAGE_PROCESSING without
            // AUTHENTICATION_SERVER/CLIENT over WebSocket /ws, so raw D-Bus frames start
            // immediately with no SASL \0AUTH exchange.
            let conn = with_timeout(Duration::from_secs(15), "D-Bus p2p handshake", async {
                zbus::connection::Builder::authenticated_socket(async_sock, zbus::Guid::generate())
                    .map_err(|e| format!("Frida D-Bus socket setup failed: {e}"))?
                    .p2p()
                    .build()
                    .await
                    .map_err(|e| format!("Frida D-Bus handshake failed: {e}"))
            })
            .await?;

            log(&format!("[Frida] Calling HostSession16.Attach({pid})..."));
            let opts: HashMap<&str, ZValue<'_>> = HashMap::new();
            let reply = with_timeout(Duration::from_secs(20), &format!("Attach(pid={pid})"), async {
                conn.call_method(
                    Option::<&str>::None,
                    "/re/frida/HostSession",
                    Some("re.frida.HostSession16"),
                    "Attach",
                    &(pid, opts),
                )
                .await
                .map_err(|e| format!("Frida Attach({pid}) failed: {e}"))
            })
            .await?;

            let session_id: AgentSessionId = reply
                .body()
                .deserialize()
                .map_err(|e| format!("Invalid Attach response: {e}"))?;
            log(&format!("[Frida] Attach OK (session={})", session_id.0));
            let sink_path = format!("/re/frida/AgentMessageSink/{}", session_id.0);
            let session_path = format!("/re/frida/AgentSession/{}", session_id.0);

            log("[Frida] Registering AgentMessageSink16...");
            conn.object_server()
                .at(
                    sink_path.as_str(),
                    SinkState {
                        messages: msgs_clone,
                        logger: shared_logger,
                    },
                )
                .await
                .map_err(|e| format!("Failed registering AgentMessageSink: {e}"))?;

            log("[Frida] Calling AgentSession16.CreateScript...");
            let script_opts: HashMap<&str, ZValue<'_>> = HashMap::new();
            let script_reply = with_timeout(Duration::from_secs(20), "CreateScript", async {
                conn.call_method(
                    Option::<&str>::None,
                    session_path.as_str(),
                    Some("re.frida.AgentSession16"),
                    "CreateScript",
                    &(script_owned.as_str(), script_opts),
                )
                .await
                .map_err(|e| format!("Frida CreateScript failed: {e}"))
            })
            .await?;

            let script_id: AgentScriptId = script_reply
                .body()
                .deserialize()
                .map_err(|e| format!("Invalid CreateScript response: {e}"))?;

            log(&format!("[Frida] Calling AgentSession16.LoadScript(id={})...", script_id.0));
            with_timeout(Duration::from_secs(20), "LoadScript", async {
                conn.call_method(
                    Option::<&str>::None,
                    session_path.as_str(),
                    Some("re.frida.AgentSession16"),
                    "LoadScript",
                    &(script_id,),
                )
                .await
                .map_err(|e| format!("Frida LoadScript failed: {e}"))
            })
            .await?;

            Ok::<_, String>((conn, session_path, script_id))
        })?;

        log(&format!(
            "[Frida] Attached (PID {pid}), script loaded (id={}), waiting for BillingClient 'ready'...",
            script_id.0
        ));

        let session = Self {
            conn,
            session_path,
            script_id,
            messages,
            batch_id: 1,
            ws_shutdown,
        };
        let _ = session.wait_for_event("ready", timeout, cancel, log)?;
        log("[Frida] BillingClient 9.1.0 ready!");
        Ok(session)
    }

    pub fn post_command(&mut self, payload: &Value) -> Result<(), String> {
        let mut obj = serde_json::Map::new();
        obj.insert("type".to_string(), Value::String("command".to_string()));
        if let Some(src) = payload.as_object() {
            for (k, v) in src {
                obj.insert(k.clone(), v.clone());
            }
        }
        let text = serde_json::to_string(&Value::Object(obj))
            .map_err(|e| format!("JSON encode error: {e}"))?;
        let batch = self.batch_id;
        self.batch_id = self.batch_id.wrapping_add(1);
        let msg: Vec<AgentMessage> = vec![(1, self.script_id, text, false, Vec::new())];
        let conn = self.conn.clone();
        let path = self.session_path.clone();

        async_io::block_on(async {
            with_timeout(Duration::from_secs(15), "PostMessages", async {
                conn.call_method(
                    Option::<&str>::None,
                    path.as_str(),
                    Some("re.frida.AgentSession16"),
                    "PostMessages",
                    &(msg, batch),
                )
                .await
                .map_err(|e| format!("Frida PostMessages failed: {e}"))
            })
            .await?;
            Ok(())
        })
    }

    pub fn wait_for_event(
        &self,
        event_name: &str,
        timeout: Duration,
        cancel: &Arc<AtomicBool>,
        log: &mut dyn FnMut(&str),
    ) -> Result<Value, String> {
        let start = Instant::now();
        let mut seen_diagnostic_idx = 0usize;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err("Operation stopped by user.".to_string());
            }
            if self.ws_shutdown.load(Ordering::Relaxed) {
                return Err(format!(
                    "Frida WebSocket connection closed while waiting for '{event_name}'."
                ));
            }
            {
                let mut guard = self.messages.lock().unwrap();
                while seen_diagnostic_idx < guard.len() {
                    if let Some(ev) = guard[seen_diagnostic_idx]
                        .get("payload")
                        .and_then(|p| p.get("ev"))
                        .and_then(|e| e.as_str())
                    {
                        log(&format!("[Frida JS] -> {ev}"));
                    }
                    seen_diagnostic_idx += 1;
                }

                if let Some(err_pos) = guard.iter().position(|m| {
                    m.get("type").and_then(|v| v.as_str()) == Some("send")
                        && m.get("payload")
                            .and_then(|p| p.get("ev"))
                            .and_then(|e| e.as_str())
                            == Some("error")
                }) {
                    let err_msg = guard.remove(err_pos);
                    let payload = &err_msg["payload"];
                    let where_s = payload.get("where").and_then(|v| v.as_str()).unwrap_or("Frida");
                    let msg_s = payload
                        .get("message")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown error");
                    return Err(format!("{where_s}: {msg_s}"));
                }

                if let Some(pos) = guard.iter().position(|m| {
                    m.get("type").and_then(|v| v.as_str()) == Some("send")
                        && m.get("payload")
                            .and_then(|p| p.get("ev"))
                            .and_then(|e| e.as_str())
                            == Some(event_name)
                }) {
                    let msg = guard.remove(pos);
                    return Ok(msg.get("payload").cloned().unwrap_or(Value::Null));
                }

                if let Some(err_pos) = guard.iter().position(|m| {
                    m.get("type").and_then(|v| v.as_str()) == Some("error")
                }) {
                    let err = guard.remove(err_pos);
                    let desc = err
                        .get("description")
                        .or_else(|| err.get("stack"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("Frida JavaScript error");
                    return Err(desc.to_string());
                }
            }

            if start.elapsed() >= timeout {
                return Err(format!(
                    "Timed out ({}s) waiting for Frida event: {event_name}",
                    timeout.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn query_offers(
        &mut self,
        products: &[String],
        timeout: Duration,
        cancel: &Arc<AtomicBool>,
        log: &mut dyn FnMut(&str),
    ) -> Result<Vec<Value>, String> {
        log(&format!("[Frida] Querying {} product SKU(s)...", products.len()));
        let cmd = serde_json::json!({
            "action": "query",
            "products": products,
        });
        self.post_command(&cmd)?;
        let payload = self.wait_for_event("offers", timeout, cancel, log)?;
        Ok(payload
            .get("rows")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default())
    }

    pub fn launch_checkout(
        &mut self,
        message: &Value,
        timeout: Duration,
        cancel: &Arc<AtomicBool>,
        log: &mut dyn FnMut(&str),
    ) -> Result<Value, String> {
        log("[Frida] Launching Google Play BillingFlow...");
        self.post_command(message)?;
        self.wait_for_event("launched", timeout, cancel, log)
    }

    pub fn close(self) {
        self.ws_shutdown.store(true, Ordering::Relaxed);
        let conn = self.conn.clone();
        let path = self.session_path.clone();
        let sid = self.script_id;
        let _ = async_io::block_on(async {
            let _ = with_timeout(Duration::from_secs(3), "DestroyScript", async {
                let _ = conn
                    .call_method(
                        Option::<&str>::None,
                        path.as_str(),
                        Some("re.frida.AgentSession16"),
                        "DestroyScript",
                        &(sid,),
                    )
                    .await;
                Ok(())
            })
            .await;
            let _ = with_timeout(Duration::from_secs(3), "Close", async {
                let _ = conn
                    .call_method(
                        Option::<&str>::None,
                        path.as_str(),
                        Some("re.frida.AgentSession16"),
                        "Close",
                        &(),
                    )
                    .await;
                Ok(())
            })
            .await;
            Ok::<(), String>(())
        });
    }
}

pub fn prepare_verified_frida_bridge(
    adb: &str,
    serial: &str,
    expected_account: Option<&str>,
    catalog_only: bool,
    cancel: &Arc<AtomicBool>,
    log: &mut dyn FnMut(&str),
) -> Result<FridaSession, String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("Operation stopped by user.".to_string());
    }
    log("[Step 1/7] Verifying root access on device...");
    ensure_root(adb, serial)?;

    if cancel.load(Ordering::Relaxed) {
        return Err("Operation stopped by user.".to_string());
    }
    log("[Step 2/7] Checking network / proxy settings...");
    ensure_network(adb, serial, log);

    if cancel.load(Ordering::Relaxed) {
        return Err("Operation stopped by user.".to_string());
    }
    log("[Step 3/7] Ensuring Google Play Store is running...");
    if !ensure_vending(adb, serial, true, log) {
        return Err("Google Play Store could not be started.".to_string());
    }

    if let Some(account) = expected_account {
        if cancel.load(Ordering::Relaxed) {
            return Err("Operation stopped by user.".to_string());
        }
        log("[Step 4/7] Verifying active Google Play account via UI dump...");
        let active = crate::adb::current_play_account(adb, serial, false)?;
        let Some(active_email) = active else {
            return Err("Could not verify the active Google Play account. Open Play Store profile and retry.".to_string());
        };
        if !active_email.eq_ignore_ascii_case(account) {
            return Err("Play Store is using a different account than the one selected.".to_string());
        }
        log("[Step 4/7] Active Google Play account verified.");
    } else {
        log("[Step 4/7] Skipping account binding (read-only catalog mode).");
    }

    if cancel.load(Ordering::Relaxed) {
        return Err("Operation stopped by user.".to_string());
    }
    log("[Step 5/7] Checking/starting frida-server 16.5.9...");
    ensure_frida_server(adb, serial, log)?;

    if cancel.load(Ordering::Relaxed) {
        return Err("Operation stopped by user.".to_string());
    }
    log("[Step 6/7] Checking Billing 9.1.0 module on device...");
    ensure_module_apk(adb, serial, MODULE_910_REMOTE, true, log)?;

    if cancel.load(Ordering::Relaxed) {
        return Err("Operation stopped by user.".to_string());
    }
    log("[Step 7/7] Launching Google One & attaching Frida...");
    let pid = launch_google_one(adb, serial, log)
        .ok_or_else(|| "Google One did not start.".to_string())?;

    let mut source = EMBEDDED_PLAN_A_JS.to_string();
    if catalog_only {
        source = source.replacen("var CATALOG_ONLY = false;", "var CATALOG_ONLY = true;", 1);
    }
    FridaSession::attach_and_load(
        adb,
        serial,
        pid,
        FRIDA_DEFAULT_PORT,
        &source,
        Duration::from_secs(90),
        cancel,
        log,
    )
}
