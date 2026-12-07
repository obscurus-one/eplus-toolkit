use crate::adb::{
    open_android_accounts, open_official_url, poll_connection, ConnectionDiagnosis, ConnectionState,
    ConnectionStatus, DeviceInfo, FRIDA_REQUIRED, GOOGLE_ONE_PKG,
};
use crate::billing::{PlanACatalogOffer, PlanAStage, TrialOfferView};
use crate::catalog::shared_catalog;
use crate::history::{latest_history, read_history, record_history, HistoryEntry};
use crate::security::{account_picker_options, mask_email, redact_diagnostic};
use crate::worker::{
    detect_accounts_and_device, run_environment_check, run_launch_pro_checkout,
    run_scan_plan_a_catalog, run_scan_pro_trials, run_ultra_stage_launch, StreamEvent,
};
use chrono::Local;
use gpui::{
    div, prelude::*, px, rgb, rgba, ClipboardItem, Context, CursorStyle, FontWeight, MouseButton,
    Rgba, ScrollHandle, SharedString, Window,
};
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Start,
    Plans,
    DirectUltra,
    Activity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlansMode {
    PaidStage,
    ProTrials,
}

#[derive(Debug, Clone)]
pub enum ModalState {
    None,
    Approval {
        title: String,
        body: String,
        action: PendingCheckoutAction,
    },
    AccountPicker {
        serial: String,
        options: Vec<(String, String)>,
        selected_idx: usize,
        has_hidden: bool,
    },
    Notice {
        title: String,
        body: String,
    },
}

#[derive(Debug, Clone)]
pub enum PendingCheckoutAction {
    ProTrials {
        serial: String,
        account: String,
        products: Vec<String>,
    },
    DirectUltra {
        serial: String,
        account: String,
        stage: PlanAStage,
        sequence: bool,
    },
}

#[derive(Clone, Copy)]
pub struct Palette {
    pub window_bg: Rgba,
    pub card_bg: Rgba,
    pub surface_bg: Rgba,
    pub tab_inactive_bg: Rgba,
    pub border: Rgba,
    pub border_strong: Rgba,
    pub text_primary: Rgba,
    pub text_secondary: Rgba,
    pub text_muted: Rgba,
    pub input_bg: Rgba,
    pub btn_bg: Rgba,
    pub btn_hover: Rgba,
    pub btn_border: Rgba,
    pub btn_text: Rgba,
    pub btn_disabled_bg: Rgba,
    pub btn_disabled_border: Rgba,
    pub btn_disabled_text: Rgba,
    pub primary_bg: Rgba,
    pub primary_hover: Rgba,
    pub primary_border: Rgba,
    pub primary_text: Rgba,
    pub accent_bg: Rgba,
    pub accent_text: Rgba,
    pub table_header_bg: Rgba,
    pub row_alt_bg: Rgba,
    pub row_hover_bg: Rgba,
    pub row_divider: Rgba,
    pub warn_bg: Rgba,
    pub warn_border: Rgba,
    pub warn_text: Rgba,
    pub ok_bg: Rgba,
    pub ok_border: Rgba,
    pub ok_text: Rgba,
    pub log_bg: Rgba,
    pub log_border: Rgba,
    pub log_text: Rgba,
    pub modal_backdrop: Rgba,
    pub link_text: Rgba,
    pub link_hover: Rgba,
}

impl Palette {
    pub fn light() -> Self {
        Self {
            window_bg: rgb(0xf5f6f8),
            card_bg: rgb(0xffffff),
            surface_bg: rgb(0xf8fafc),
            tab_inactive_bg: rgb(0xe9ecef),
            border: rgb(0xd0d5dd),
            border_strong: rgb(0x9ca3af),
            text_primary: rgb(0x111827),
            text_secondary: rgb(0x374151),
            text_muted: rgb(0x6b7280),
            input_bg: rgb(0xffffff),
            btn_bg: rgb(0xf3f4f6),
            btn_hover: rgb(0xe5e7eb),
            btn_border: rgb(0xcbd5e1),
            btn_text: rgb(0x1f2937),
            btn_disabled_bg: rgb(0xf3f4f6),
            btn_disabled_border: rgb(0xd1d5db),
            btn_disabled_text: rgb(0x9ca3af),
            primary_bg: rgb(0x2563eb),
            primary_hover: rgb(0x1d4ed8),
            primary_border: rgb(0x1d4ed8),
            primary_text: rgb(0xffffff),
            accent_bg: rgb(0xeff6ff),
            accent_text: rgb(0x1d4ed8),
            table_header_bg: rgb(0xf3f4f6),
            row_alt_bg: rgb(0xfafbfc),
            row_hover_bg: rgb(0xeff6ff),
            row_divider: rgb(0xf3f4f6),
            warn_bg: rgb(0xfffbeb),
            warn_border: rgb(0xfcd34d),
            warn_text: rgb(0x92400e),
            ok_bg: rgb(0xf0fdf4),
            ok_border: rgb(0x16a34a),
            ok_text: rgb(0x15803d),
            log_bg: rgb(0x0f172a),
            log_border: rgb(0x334155),
            log_text: rgb(0xe2e8f0),
            modal_backdrop: rgba(0x00000066),
            link_text: rgb(0x1d4ed8),
            link_hover: rgb(0x1e40af),
        }
    }

    pub fn dark() -> Self {
        Self {
            window_bg: rgb(0x0b1220),
            card_bg: rgb(0x111a2b),
            surface_bg: rgb(0x162238),
            tab_inactive_bg: rgb(0x172033),
            border: rgb(0x26354d),
            border_strong: rgb(0x384b6b),
            text_primary: rgb(0xf1f5f9),
            text_secondary: rgb(0xcbd5e1),
            text_muted: rgb(0x94a3b8),
            input_bg: rgb(0x0f172a),
            btn_bg: rgb(0x1e293b),
            btn_hover: rgb(0x334155),
            btn_border: rgb(0x3b4c68),
            btn_text: rgb(0xe2e8f0),
            btn_disabled_bg: rgb(0x162032),
            btn_disabled_border: rgb(0x243247),
            btn_disabled_text: rgb(0x64748b),
            primary_bg: rgb(0x2563eb),
            primary_hover: rgb(0x3b82f6),
            primary_border: rgb(0x3b82f6),
            primary_text: rgb(0xffffff),
            accent_bg: rgb(0x172554),
            accent_text: rgb(0x93c5fd),
            table_header_bg: rgb(0x162238),
            row_alt_bg: rgb(0x131e31),
            row_hover_bg: rgb(0x1e2e4a),
            row_divider: rgb(0x1f2d42),
            warn_bg: rgb(0x2d2007),
            warn_border: rgb(0x92400e),
            warn_text: rgb(0xfbbf24),
            ok_bg: rgb(0x0c2918),
            ok_border: rgb(0x15803d),
            ok_text: rgb(0x4ade80),
            log_bg: rgb(0x070d18),
            log_border: rgb(0x26354d),
            log_text: rgb(0xdbeafe),
            modal_backdrop: rgba(0x00000099),
            link_text: rgb(0x60a5fa),
            link_hover: rgb(0x93c5fd),
        }
    }
}

pub struct ToolkitApp {
    repo: PathBuf,
    dark_mode: bool,
    active_tab: ActiveTab,
    plans_mode: PlansMode,

    // Device & Account state
    devices: Vec<String>,
    selected_device: Option<String>,
    device_dropdown_open: bool,
    connection_state: ConnectionState,
    device_info: Option<DeviceInfo>,
    diagnosis: Option<ConnectionDiagnosis>,

    selected_account: Option<String>,
    active_play_account: Option<String>,
    account_candidates: Vec<String>,

    // Plans -> Pro trials
    trials: Vec<TrialOfferView>,
    // Plans -> Paid stage catalog
    plan_a_offers: Vec<PlanACatalogOffer>,

    // Direct Ultra state
    ultra_stage: PlanAStage,
    ultra_guided_sequence: bool,
    ultra_verified_stages: HashSet<String>,
    ultra_review_pending: bool,

    // Execution & status
    busy: bool,
    busy_is_paid: bool,
    stop_after_step: bool,
    cancel_flag: Arc<AtomicBool>,
    started_at: Option<Instant>,
    elapsed_secs: u64,
    footer_status: String,

    // Live streaming log channel
    stream_tx: Sender<StreamEvent>,
    stream_rx: Receiver<StreamEvent>,

    // Activity & Logs
    history: Vec<HistoryEntry>,
    logs: Vec<String>,
    log_scroll_handle: ScrollHandle,
    modal: ModalState,
}

impl ToolkitApp {
    pub fn new(repo: PathBuf, cx: &mut Context<Self>) -> Self {
        let initial_history = latest_history(&repo);
        let (stream_tx, stream_rx) = mpsc::channel();
        let ts = Local::now().format("%H:%M:%S");
        let mut app = Self {
            repo,
            dark_mode: false,
            active_tab: ActiveTab::Plans,
            plans_mode: PlansMode::ProTrials,
            devices: Vec::new(),
            selected_device: None,
            device_dropdown_open: false,
            connection_state: ConnectionState::Disconnected,
            device_info: None,
            diagnosis: None,
            selected_account: None,
            active_play_account: None,
            account_candidates: Vec::new(),
            trials: Vec::new(),
            plan_a_offers: Vec::new(),
            ultra_stage: PlanAStage::Initial,
            ultra_guided_sequence: false,
            ultra_verified_stages: HashSet::new(),
            ultra_review_pending: false,
            busy: false,
            busy_is_paid: false,
            stop_after_step: false,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            started_at: None,
            elapsed_secs: 0,
            footer_status: "Ready".to_string(),
            stream_tx,
            stream_rx,
            history: initial_history,
            logs: vec![format!("[{ts}] ePlus AI Toolkit (Rust + GPUI) initialized.")],
            log_scroll_handle: ScrollHandle::new(),
            modal: ModalState::None,
        };
        app.start_background_timers(cx);
        app.refresh_devices(cx);
        app
    }

    fn palette(&self) -> Palette {
        if self.dark_mode {
            Palette::dark()
        } else {
            Palette::light()
        }
    }

    fn append_log_file(&self, line: &str) {
        let log_dir = self.repo.join("logs");
        if std::fs::create_dir_all(&log_dir).is_ok() {
            let path = log_dir.join("toolkit.log");
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    fn drain_stream_events(&mut self) -> bool {
        let mut changed = false;
        while let Ok(ev) = self.stream_rx.try_recv() {
            changed = true;
            match ev {
                StreamEvent::Log(line) => {
                    let serial = self.selected_device.as_deref();
                    let clean = redact_diagnostic(&line, serial);
                    self.append_log_file(&clean);
                    self.logs.push(clean);
                    if self.logs.len() > 500 {
                        let overflow = self.logs.len() - 500;
                        self.logs.drain(0..overflow);
                    }
                    self.log_scroll_handle.scroll_to_bottom();
                }
                StreamEvent::Status(status) => {
                    if self.busy {
                        self.footer_status = status;
                    }
                }
            }
        }
        changed
    }

    fn start_background_timers(&self, cx: &mut Context<Self>) {
        // 100ms live stream drain + 1s elapsed timer
        cx.spawn(async move |this, cx| {
            let mut ticks = 0u64;
            loop {
                cx.background_executor().timer(Duration::from_millis(120)).await;
                ticks += 1;
                let ok = this.update(cx, |app, cx| {
                    let drained = app.drain_stream_events();
                    let mut elapsed_changed = false;
                    if app.busy && ticks % 8 == 0 {
                        if let Some(started) = app.started_at {
                            let secs = started.elapsed().as_secs();
                            if secs != app.elapsed_secs {
                                app.elapsed_secs = secs;
                                elapsed_changed = true;
                            }
                        }
                    }
                    if drained || elapsed_changed {
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();

        // 5-second idle ADB transport monitor (pauses while busy or modal open)
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(5)).await;
                let should_poll = this
                    .read_with(cx, |app, _| {
                        !app.busy && matches!(app.modal, ModalState::None)
                    })
                    .unwrap_or(false);
                if !should_poll {
                    continue;
                }
                let status = cx
                    .background_executor()
                    .spawn(async move { poll_connection() })
                    .await;
                let ok = this.update(cx, |app, cx| {
                    if !app.busy {
                        app.apply_connection_status(status);
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn apply_connection_status(&mut self, status: ConnectionStatus) {
        self.connection_state = status.state;
        self.devices = status.devices;
        if let Some(current) = &self.selected_device {
            if !self.devices.contains(current) {
                self.selected_device = self.devices.first().cloned();
                self.active_play_account = None;
            }
        } else {
            self.selected_device = self.devices.first().cloned();
        }
    }

    fn push_log(&mut self, line: &str) {
        let ts = Local::now().format("%H:%M:%S");
        let serial = self.selected_device.as_deref();
        let clean = redact_diagnostic(line, serial);
        let formatted = format!("[{ts}] {clean}");
        self.append_log_file(&formatted);
        self.logs.push(formatted);
        if self.logs.len() > 500 {
            let overflow = self.logs.len() - 500;
            self.logs.drain(0..overflow);
        }
        self.log_scroll_handle.scroll_to_bottom();
    }

    fn effective_account(&self) -> Option<String> {
        self.selected_account
            .clone()
            .or_else(|| self.active_play_account.clone())
    }

    fn account_display_text(&self) -> String {
        if let Some(acc) = &self.active_play_account {
            format!("{} (verified)", mask_email(acc))
        } else if let Some(sel) = &self.selected_account {
            format!("{} (selected)", mask_email(sel))
        } else if !self.account_candidates.is_empty() {
            if self.account_candidates.len() == 1 {
                format!("{} (unverified)", mask_email(&self.account_candidates[0]))
            } else {
                format!("{} accounts detected", self.account_candidates.len())
            }
        } else {
            "Not detected — click Detect".to_string()
        }
    }

    fn begin_task(&mut self, status: &str, paid: bool) {
        self.busy = true;
        self.busy_is_paid = paid;
        self.stop_after_step = false;
        self.cancel_flag = Arc::new(AtomicBool::new(false));
        self.started_at = Some(Instant::now());
        self.elapsed_secs = 0;
        self.footer_status = status.to_string();
        self.device_dropdown_open = false;
        self.push_log(status);
    }

    fn finish_task(&mut self, status: &str) {
        self.drain_stream_events();
        self.busy = false;
        self.busy_is_paid = false;
        self.stop_after_step = false;
        self.started_at = None;
        self.footer_status = status.to_string();
    }

    fn refresh_devices(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.footer_status = "Refreshing ADB devices...".to_string();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let status = cx
                .background_executor()
                .spawn(async move { poll_connection() })
                .await;
            let _ = this.update(cx, |app, cx| {
                let count = status.devices.len();
                let st = status.state.clone();
                app.apply_connection_status(status);
                app.footer_status = match st {
                    ConnectionState::Connected => format!("Connected ({count} device(s))"),
                    ConnectionState::MissingAdb => "ADB not found — install Platform-Tools".to_string(),
                    ConnectionState::AdbError => "ADB error — check adb server".to_string(),
                    ConnectionState::Disconnected => "No Android device connected".to_string(),
                };
                app.push_log(&app.footer_status.clone());
                cx.notify();
            });
        })
        .detach();
    }

    fn detect_account(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let preferred = self.selected_device.clone();
        self.begin_task("Detecting Android accounts & Play Store profile...", false);
        let tx = self.stream_tx.clone();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { detect_accounts_and_device(preferred.as_deref(), false, &tx) })
                .await;
            let _ = this.update(cx, |app, cx| match result {
                Ok(res) => {
                    app.selected_device = Some(res.serial.clone());
                    app.device_info = res.device_info;
                    app.account_candidates = res.candidates.clone();
                    app.active_play_account = res.active_play.clone();
                    if let Some(active) = &res.active_play {
                        app.selected_account = Some(active.clone());
                        app.history = read_history(&app.repo, active);
                        app.finish_task(&format!(
                            "Active Play account detected: {}",
                            mask_email(active)
                        ));
                    } else if !res.candidates.is_empty() {
                        let options = account_picker_options(&res.candidates);
                        let has_hidden = options.len() != res.candidates.len();
                        if !options.is_empty() {
                            app.modal = ModalState::AccountPicker {
                                serial: res.serial,
                                options,
                                selected_idx: 0,
                                has_hidden,
                            };
                        }
                        app.finish_task("Select an account or switch in Google Play Store");
                    } else {
                        app.finish_task("No Play account detected — open Play Store on Android");
                    }
                    cx.notify();
                }
                Err(err) => {
                    app.drain_stream_events();
                    app.push_log(&format!("ERROR: {err}"));
                    app.finish_task(&err);
                    app.modal = ModalState::Notice {
                        title: "Account detection failed".to_string(),
                        body: format!("{err}\n\nOpen the Activity tab (or logs/toolkit.log) for detailed step logs."),
                    };
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn run_diagnose(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.begin_task("Diagnosing Android connection...", false);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let diag = cx
                .background_executor()
                .spawn(async move { crate::adb::inspect_connection() })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.push_log(&format!("Diagnosis: {} — {}", diag.headline, diag.guidance));
                for d in &diag.details {
                    app.push_log(d);
                }
                let msg = format!("{}: {}", diag.headline, diag.guidance);
                app.diagnosis = Some(diag);
                app.finish_task(&msg);
                cx.notify();
            });
        })
        .detach();
    }

    fn run_step0_env_check(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let preferred = self.selected_device.clone();
        self.begin_task("Checking environment (ADB, root, Frida 16.5.9, billing module)...", false);
        let cancel = Arc::clone(&self.cancel_flag);
        let tx = self.stream_tx.clone();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { run_environment_check(preferred.as_deref(), &cancel, &tx) })
                .await;
            let _ = this.update(cx, |app, cx| match result {
                Ok((serial, info)) => {
                    app.selected_device = Some(serial);
                    app.device_info = Some(info);
                    if let Some(acc) = app.effective_account() {
                        let _ = record_history(&app.repo, &acc, 0, "environment_ok");
                        app.history = read_history(&app.repo, &acc);
                    }
                    app.finish_task("Environment check passed — ready to scan offers");
                    cx.notify();
                }
                Err(err) => {
                    app.drain_stream_events();
                    app.push_log(&format!("ERROR: {err}"));
                    app.finish_task(&err);
                    app.modal = ModalState::Notice {
                        title: "Environment check stopped".to_string(),
                        body: format!("{err}\n\nOpen the Activity tab (or logs/toolkit.log) for detailed step logs."),
                    };
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn scan_pro_trials(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(serial) = self.selected_device.clone() else {
            self.modal = ModalState::Notice {
                title: "No Android device selected".to_string(),
                body: "Connect an Android device or emulator and click Refresh first.".to_string(),
            };
            cx.notify();
            return;
        };
        let Some(account) = self.effective_account() else {
            self.modal = ModalState::Notice {
                title: "Play account required".to_string(),
                body: "Click Detect next to Play account to verify the active Google Play account first.".to_string(),
            };
            cx.notify();
            return;
        };

        self.begin_task("Scanning zero-price Google AI Pro trial offers (read-only)...", false);
        let cancel = Arc::clone(&self.cancel_flag);
        let tx = self.stream_tx.clone();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { run_scan_pro_trials(&serial, &account, &cancel, &tx) })
                .await;
            let _ = this.update(cx, |app, cx| match result {
                Ok(res) => {
                    let count = res.trials.len();
                    app.trials = res.trials;
                    app.finish_task(&format!(
                        "Observed {count} zero-price Pro trial offer(s) — tick offers to keep"
                    ));
                    cx.notify();
                }
                Err(err) => {
                    app.drain_stream_events();
                    app.push_log(&format!("ERROR: {err}"));
                    app.finish_task(&err);
                    app.modal = ModalState::Notice {
                        title: "Pro trial scan failed".to_string(),
                        body: format!("{err}\n\nOpen the Activity tab (or logs/toolkit.log) for detailed step logs."),
                    };
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn scan_plan_a_offers(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(serial) = self.selected_device.clone() else {
            self.modal = ModalState::Notice {
                title: "No Android device selected".to_string(),
                body: "Connect an Android device or emulator and click Refresh first.".to_string(),
            };
            cx.notify();
            return;
        };

        self.begin_task("Scanning Plan A monthly offers (read-only)...", false);
        let cancel = Arc::clone(&self.cancel_flag);
        let tx = self.stream_tx.clone();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { run_scan_plan_a_catalog(&serial, &cancel, &tx) })
                .await;
            let _ = this.update(cx, |app, cx| match result {
                Ok(res) => {
                    let count = res.offers.len();
                    app.plan_a_offers = res.offers;
                    if let Some(acc) = app.effective_account() {
                        let _ = record_history(&app.repo, &acc, 1, "listed");
                        app.history = read_history(&app.repo, &acc);
                    }
                    app.finish_task(&format!("Loaded {count} Plan A monthly offer(s) (read-only)"));
                    cx.notify();
                }
                Err(err) => {
                    app.drain_stream_events();
                    app.push_log(&format!("ERROR: {err}"));
                    app.finish_task(&err);
                    app.modal = ModalState::Notice {
                        title: "Plan A offer scan failed".to_string(),
                        body: format!("{err}\n\nOpen the Activity tab (or logs/toolkit.log) for detailed step logs."),
                    };
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn request_pro_checkout(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let selected: Vec<TrialOfferView> =
            self.trials.iter().filter(|t| t.selected).cloned().collect();
        if selected.is_empty() {
            return;
        }
        let Some(serial) = self.selected_device.clone() else {
            self.modal = ModalState::Notice {
                title: "No device selected".to_string(),
                body: "Select a connected Android device first.".to_string(),
            };
            cx.notify();
            return;
        };
        let Some(account) = self.effective_account() else {
            self.modal = ModalState::Notice {
                title: "Play account required".to_string(),
                body: "Verify the Play account with Detect before opening checkout.".to_string(),
            };
            cx.notify();
            return;
        };

        let cat = shared_catalog();
        let has_15m = selected
            .iter()
            .any(|t| t.product == cat.pro_15_month_product);
        let list_lines: String = selected
            .iter()
            .enumerate()
            .map(|(i, t)| format!("  {}. {}  ({})", i + 1, t.product, t.period))
            .collect::<Vec<_>>()
            .join("\n");
        let antigravity_warn = if has_15m {
            "\n\nAntigravity warning: community reports associate the 15-month Pro trial with restricted access to advanced Antigravity models (not confirmed by Google)."
        } else {
            ""
        };
        let body = format!(
            "Expected Play account: {}\n\nSelected offers ({}):\n{}\n\nContinue opens ONE Google Play checkout on Android. The toolkit never taps Subscribe: review due today, renewal prices, and cancel unwanted offers before renewal.{antigravity_warn}",
            mask_email(&account),
            selected.len(),
            list_lines
        );
        let products: Vec<String> = selected.into_iter().map(|t| t.product).collect();
        self.modal = ModalState::Approval {
            title: "Open Google Play checkout for selected Pro trials?".to_string(),
            body,
            action: PendingCheckoutAction::ProTrials {
                serial,
                account,
                products,
            },
        };
        cx.notify();
    }

    fn request_ultra_stage(&mut self, stage: PlanAStage, cx: &mut Context<Self>) {
        if self.busy || stage == PlanAStage::Inspect {
            return;
        }
        let Some(serial) = self.selected_device.clone() else {
            self.modal = ModalState::Notice {
                title: "No device selected".to_string(),
                body: "Select a connected Android device first.".to_string(),
            };
            cx.notify();
            return;
        };
        let Some(account) = self.effective_account() else {
            self.modal = ModalState::Notice {
                title: "Play account required".to_string(),
                body: "Click Detect to verify the active Google Play account before running a paid stage.".to_string(),
            };
            cx.notify();
            return;
        };

        let (title, desc) = match stage {
            PlanAStage::Initial => (
                "Review 30 GB plan and Gmail Add-on?",
                "Check that Google Play lists both items. Confirming in Google Play can charge your payment method.",
            ),
            PlanAStage::AddUltra => (
                "Replace Gmail Add-on with Ultra?",
                "Check that Google Play keeps 30 GB and replaces Gmail Add-on with Ultra. Cancel if an unexpected charge due today appears.",
            ),
            PlanAStage::StripBase => (
                "Remove 30 GB and keep Ultra?",
                "Check that Google Play removes 30 GB and keeps Ultra. Verify renewal price and effective date.",
            ),
            PlanAStage::Inspect => unreachable!(),
        };

        let body = format!(
            "{desc}\n\nExpected Play account: {}\nCheck amount due today, upcoming renewal price, and renewal date directly in Google Play.",
            mask_email(&account)
        );
        self.modal = ModalState::Approval {
            title: title.to_string(),
            body,
            action: PendingCheckoutAction::DirectUltra {
                serial,
                account,
                stage,
                sequence: self.ultra_guided_sequence,
            },
        };
        cx.notify();
    }

    fn execute_approved_action(&mut self, action: PendingCheckoutAction, cx: &mut Context<Self>) {
        match action {
            PendingCheckoutAction::ProTrials {
                serial,
                account,
                products,
            } => {
                self.begin_task("Opening Google Play checkout on Android...", true);
                let cancel = Arc::clone(&self.cancel_flag);
                let tx = self.stream_tx.clone();
                cx.notify();
                cx.spawn(async move |this, cx| {
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            run_launch_pro_checkout(&serial, &account, &products, &cancel, &tx)
                        })
                        .await;
                    let _ = this.update(cx, |app, cx| match res {
                        Ok(_) => {
                            app.finish_task("Checkout opened — finish it in Google Play");
                            cx.notify();
                        }
                        Err(err) => {
                            app.push_log(&format!("ERROR: {err}"));
                            app.finish_task(&format!("Checkout not completed: {err}"));
                            app.modal = ModalState::Notice {
                                title: "Pro checkout stopped".to_string(),
                                body: format!("{err}\n\nOpen the Activity tab (or logs/toolkit.log) for detailed step logs."),
                            };
                            cx.notify();
                        }
                    });
                })
                .detach();
            }
            PendingCheckoutAction::DirectUltra {
                serial,
                account,
                stage,
                sequence,
            } => {
                let step_num = match stage {
                    PlanAStage::Initial => 2,
                    PlanAStage::AddUltra => 3,
                    PlanAStage::StripBase => 4,
                    PlanAStage::Inspect => 1,
                };
                let _ = record_history(&self.repo, &account, step_num, "started");
                self.history = read_history(&self.repo, &account);
                self.ultra_stage = stage;
                self.ultra_review_pending = false;
                self.begin_task(
                    &format!("Running {} (waiting for checkout launch)...", stage.display_title()),
                    true,
                );
                let repo = self.repo.clone();
                let cancel = Arc::clone(&self.cancel_flag);
                let tx = self.stream_tx.clone();
                cx.notify();

                cx.spawn(async move |this, cx| {
                    let res = cx
                        .background_executor()
                        .spawn(async move {
                            run_ultra_stage_launch(&repo, &serial, &account, stage, &cancel, &tx)
                        })
                        .await;
                    let _ = this.update(cx, |app, cx| match res {
                        Ok(outcome) => {
                            if let Some(acc) = app.effective_account() {
                                let _ = record_history(&app.repo, &acc, step_num, "checkout_requested");
                                app.history = read_history(&app.repo, &acc);
                            }
                            app.ultra_review_pending =
                                sequence && outcome.can_verify_next && !app.stop_after_step;
                            app.finish_task(&outcome.message);
                            cx.notify();
                        }
                        Err(err) => {
                            app.push_log(&format!("ERROR: {err}"));
                            app.finish_task(&err);
                            app.modal = ModalState::Notice {
                                title: "Ultra stage stopped".to_string(),
                                body: format!("{err}\n\nOpen the Activity tab (or logs/toolkit.log) for detailed step logs."),
                            };
                            cx.notify();
                        }
                    });
                })
                .detach();
            }
        }
    }

    fn verify_ultra_next(&mut self, cx: &mut Context<Self>) {
        if self.busy || !self.ultra_review_pending {
            return;
        }
        let current = self.ultra_stage;
        let step_num = match current {
            PlanAStage::Initial => 2,
            PlanAStage::AddUltra => 3,
            PlanAStage::StripBase => 4,
            PlanAStage::Inspect => return,
        };
        if let Some(acc) = self.effective_account() {
            let _ = record_history(&self.repo, &acc, step_num, "user_verified");
            self.history = read_history(&self.repo, &acc);
        }
        self.ultra_verified_stages
            .insert(current.as_str().to_string());
        self.ultra_review_pending = false;
        let next_stage = match current {
            PlanAStage::Initial => Some(PlanAStage::AddUltra),
            PlanAStage::AddUltra => Some(PlanAStage::StripBase),
            _ => None,
        };
        if let Some(next) = next_stage {
            self.ultra_stage = next;
            self.request_ultra_stage(next, cx);
        } else {
            self.footer_status = "All Direct Ultra steps verified in Google Play.".to_string();
            cx.notify();
        }
    }

    fn stop_pressed(&mut self, cx: &mut Context<Self>) {
        if !self.busy {
            return;
        }
        if self.busy_is_paid {
            self.stop_after_step = true;
            self.footer_status =
                "Stop queued — finish or cancel current checkout in Google Play".to_string();
            self.push_log("Stop queued for current paid checkout stage.");
        } else {
            self.cancel_flag.store(true, Ordering::Relaxed);
            self.footer_status = "Stopping read-only check...".to_string();
            self.push_log("Cancellation requested for read-only operation.");
        }
        cx.notify();
    }

    fn render_button(
        p: Palette,
        id: impl Into<SharedString>,
        label: impl Into<SharedString>,
        primary: bool,
        disabled: bool,
        on_click: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let (bg, border, fg) = if disabled {
            (p.btn_disabled_bg, p.btn_disabled_border, p.btn_disabled_text)
        } else if primary {
            (p.primary_bg, p.primary_border, p.primary_text)
        } else {
            (p.btn_bg, p.btn_border, p.btn_text)
        };

        let mut el = div()
            .id(id.into())
            .px(px(12.0))
            .py(px(5.0))
            .rounded(px(4.0))
            .border_1()
            .border_color(border)
            .bg(bg)
            .text_color(fg)
            .text_size(px(13.0))
            .font_weight(FontWeight::MEDIUM)
            .flex()
            .items_center()
            .justify_center()
            .child(label.into());

        if !disabled {
            let hover_bg = if primary { p.primary_hover } else { p.btn_hover };
            el = el
                .cursor(CursorStyle::PointingHand)
                .hover(move |s| s.bg(hover_bg))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        on_click(this, window, cx);
                    }),
                );
        }
        el
    }

    fn render_top_bar(&self, p: Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let device_label = self
            .selected_device
            .clone()
            .unwrap_or_else(|| "No device".to_string());
        let account_text = self.account_display_text();
        let connected = self.connection_state == ConnectionState::Connected;
        let busy = self.busy;

        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .px(px(14.0))
            .py(px(10.0))
            .bg(p.window_bg)
            .border_b_1()
            .border_color(p.border)
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(13.0))
                            .text_color(p.text_secondary)
                            .child("Device"),
                    )
                    .child(
                        div()
                            .id("device-selector-btn")
                            .relative()
                            .min_w(px(160.0))
                            .px(px(10.0))
                            .py(px(5.0))
                            .bg(p.input_bg)
                            .border_1()
                            .border_color(p.border)
                            .rounded(px(4.0))
                            .text_size(px(13.0))
                            .text_color(p.text_primary)
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .cursor(if busy {
                                CursorStyle::Arrow
                            } else {
                                CursorStyle::PointingHand
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    if !this.busy {
                                        this.device_dropdown_open = !this.device_dropdown_open;
                                        cx.notify();
                                    }
                                }),
                            )
                            .child(device_label)
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(p.text_muted)
                                    .child("▾"),
                            ),
                    )
                    .child(Self::render_button(
                        p,
                        "refresh-btn",
                        "Refresh",
                        false,
                        busy,
                        |this, _, cx| this.refresh_devices(cx),
                        cx,
                    ))
                    .child(
                        div()
                            .ml(px(6.0))
                            .text_size(px(13.0))
                            .text_color(p.text_secondary)
                            .child("Play account"),
                    )
                    .child(
                        div()
                            .min_w(px(195.0))
                            .px(px(10.0))
                            .py(px(5.0))
                            .bg(p.input_bg)
                            .border_1()
                            .border_color(p.border)
                            .rounded(px(4.0))
                            .text_size(px(13.0))
                            .text_color(p.text_primary)
                            .child(account_text),
                    )
                    .child(Self::render_button(
                        p,
                        "detect-btn",
                        "Detect",
                        false,
                        busy,
                        |this, _, cx| this.detect_account(cx),
                        cx,
                    )),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(10.0))
                    .child(Self::render_button(
                        p,
                        "theme-toggle-btn",
                        if self.dark_mode { "☀" } else { "☾" },
                        false,
                        false,
                        |this, _, cx| {
                            this.dark_mode = !this.dark_mode;
                            cx.notify();
                        },
                        cx,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .w(px(8.0))
                                    .h(px(8.0))
                                    .rounded(px(99.0))
                                    .bg(if connected {
                                        rgb(0x16a34a)
                                    } else {
                                        rgb(0x9ca3af)
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(p.text_muted)
                                    .child(format!("Frida {FRIDA_REQUIRED}")),
                            ),
                    ),
            )
    }

    fn render_tabs(&self, p: Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let tabs = [
            (ActiveTab::Start, "Start"),
            (ActiveTab::Plans, "Plans"),
            (ActiveTab::DirectUltra, "Direct Ultra"),
            (ActiveTab::Activity, "Activity"),
        ];

        div()
            .flex()
            .flex_row()
            .items_end()
            .px(px(14.0))
            .pt(px(8.0))
            .gap(px(2.0))
            .children(tabs.into_iter().map(|(tab, label)| {
                let active = self.active_tab == tab;
                div()
                    .id(SharedString::from(format!("tab-{label}")))
                    .px(px(14.0))
                    .py(px(6.0))
                    .rounded_t(px(4.0))
                    .border_t_1()
                    .border_l_1()
                    .border_r_1()
                    .border_color(p.border)
                    .bg(if active { p.card_bg } else { p.tab_inactive_bg })
                    .text_size(px(13.0))
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if active {
                        p.text_primary
                    } else {
                        p.text_secondary
                    })
                    .cursor(CursorStyle::PointingHand)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            this.active_tab = tab;
                            this.device_dropdown_open = false;
                            cx.notify();
                        }),
                    )
                    .child(label)
            }))
    }

    fn render_plans_tab(&self, p: Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let is_pro = self.plans_mode == PlansMode::ProTrials;
        let selected_count = self.trials.iter().filter(|t| t.selected).count();
        let cat = shared_catalog();
        let has_15m_selected = self
            .trials
            .iter()
            .any(|t| t.selected && t.product == cat.pro_15_month_product);

        div()
            .flex()
            .flex_col()
            .size_full()
            .gap(px(10.0))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(14.0))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.text_primary)
                                    .child("Mode"),
                            )
                            .child(Self::render_radio(
                                p,
                                "mode-paid",
                                "Paid stage",
                                !is_pro,
                                self.busy,
                                |this, _, cx| {
                                    this.plans_mode = PlansMode::PaidStage;
                                    cx.notify();
                                },
                                cx,
                            ))
                            .child(Self::render_radio(
                                p,
                                "mode-pro",
                                "Pro trials",
                                is_pro,
                                self.busy,
                                |this, _, cx| {
                                    this.plans_mode = PlansMode::ProTrials;
                                    cx.notify();
                                },
                                cx,
                            )),
                    )
                    .child(if is_pro {
                        Self::render_button(
                            p,
                            "scan-trials-btn",
                            "Scan trials",
                            false,
                            self.busy,
                            |this, _, cx| this.scan_pro_trials(cx),
                            cx,
                        )
                    } else {
                        Self::render_button(
                            p,
                            "scan-plan-a-btn",
                            "Scan Plan A offers",
                            false,
                            self.busy,
                            |this, _, cx| this.scan_plan_a_offers(cx),
                            cx,
                        )
                    }),
            )
            .child(
                div()
                    .text_size(px(12.5))
                    .text_color(p.text_secondary)
                    .child(if is_pro {
                        "Scan shows only offers whose first billing phase is zero-priced. Tick the offers to keep; one checkout is opened with exactly those offers."
                    } else {
                        "Read-only query of Plan A monthly SKUs (30 GB, Gmail Add-on, Ultra) via BillingClient 9.1.0. No checkout is started from this scan."
                    }),
            )
            .when(is_pro && has_15m_selected, |el| {
                el.child(
                    div()
                        .px(px(10.0))
                        .py(px(6.0))
                        .rounded(px(4.0))
                        .bg(p.warn_bg)
                        .border_1()
                        .border_color(p.warn_border)
                        .text_size(px(12.0))
                        .text_color(p.warn_text)
                        .child("Warning: Community reports associate the 15-month Pro trial (g1.2tb.ai.15months_eft) with restricted access to advanced Antigravity models (unconfirmed by Google)."),
                )
            })
            .child(if is_pro {
                self.render_pro_trials_table(p, cx).into_any_element()
            } else {
                self.render_plan_a_table(p, cx).into_any_element()
            })
            .when(is_pro, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(8.0))
                                .child(Self::render_button(
                                    p,
                                    "select-all-btn",
                                    "Select all",
                                    false,
                                    self.busy || self.trials.is_empty(),
                                    |this, _, cx| {
                                        for t in &mut this.trials {
                                            t.selected = true;
                                        }
                                        cx.notify();
                                    },
                                    cx,
                                ))
                                .child(Self::render_button(
                                    p,
                                    "exclude-15m-btn",
                                    "Exclude 15-month",
                                    false,
                                    self.busy || self.trials.is_empty(),
                                    |this, _, cx| {
                                        let p15 = shared_catalog().pro_15_month_product.clone();
                                        for t in &mut this.trials {
                                            if t.product == p15 {
                                                t.selected = false;
                                            }
                                        }
                                        cx.notify();
                                    },
                                    cx,
                                ))
                                .child(Self::render_button(
                                    p,
                                    "clear-sel-btn",
                                    "Clear",
                                    false,
                                    self.busy || self.trials.is_empty(),
                                    |this, _, cx| {
                                        for t in &mut this.trials {
                                            t.selected = false;
                                        }
                                        cx.notify();
                                    },
                                    cx,
                                )),
                        )
                        .child(Self::render_button(
                            p,
                            "open-checkout-btn",
                            format!("Open checkout ({selected_count} offers)"),
                            selected_count > 0,
                            self.busy || selected_count == 0,
                            |this, _, cx| this.request_pro_checkout(cx),
                            cx,
                        )),
                )
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(p.text_muted)
                        .child("Tick offers, then open one checkout with exactly those offers."),
                )
            })
            .when(!is_pro, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(p.text_muted)
                                .child("Eligibility is verified by Google Play. Switch to Direct Ultra to run Plan A stages."),
                        )
                        .child(Self::render_button(
                            p,
                            "goto-ultra-btn",
                            "Open Direct Ultra →",
                            true,
                            self.busy,
                            |this, _, cx| {
                                this.active_tab = ActiveTab::DirectUltra;
                                cx.notify();
                            },
                            cx,
                        )),
                )
            })
    }

    fn render_radio(
        p: Palette,
        id: impl Into<SharedString>,
        label: impl Into<SharedString>,
        selected: bool,
        disabled: bool,
        on_click: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mut row = div()
            .id(id.into())
            .flex()
            .flex_row()
            .items_center()
            .gap(px(6.0))
            .cursor(if disabled {
                CursorStyle::Arrow
            } else {
                CursorStyle::PointingHand
            })
            .child(
                div()
                    .w(px(14.0))
                    .h(px(14.0))
                    .rounded(px(99.0))
                    .border_1()
                    .border_color(if selected {
                        p.primary_bg
                    } else {
                        p.border_strong
                    })
                    .bg(p.input_bg)
                    .flex()
                    .items_center()
                    .justify_center()
                    .when(selected, |d| {
                        d.child(
                            div()
                                .w(px(8.0))
                                .h(px(8.0))
                                .rounded(px(99.0))
                                .bg(p.text_primary),
                        )
                    }),
            )
            .child(
                div()
                    .text_size(px(13.0))
                    .text_color(p.text_primary)
                    .child(label.into()),
            );

        if !disabled {
            row = row.on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| on_click(this, window, cx)),
            );
        }
        row
    }

    fn render_pro_trials_table(&self, p: Palette, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(220.0))
            .bg(p.card_bg)
            .border_1()
            .border_color(p.border_strong)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .px(px(8.0))
                    .py(px(6.0))
                    .bg(p.table_header_bg)
                    .border_b_1()
                    .border_color(p.border)
                    .text_size(px(12.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(p.text_primary)
                    .child(div().w(px(54.0)).child("Use"))
                    .child(div().flex_1().child("Product"))
                    .child(div().flex_1().child("Offer"))
                    .child(div().w(px(110.0)).child("Free period"))
                    .child(div().w(px(155.0)).child("Intro price")),
            )
            .child(
                div()
                    .id("pro-trials-scroll")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .overflow_y_scroll()
                    .when(self.trials.is_empty(), |d| {
                        d.child(
                            div()
                                .p(px(18.0))
                                .text_size(px(13.0))
                                .text_color(p.text_muted)
                                .child("No scanned Pro trials yet. Verify Play account with Detect, then click Scan trials."),
                        )
                    })
                    .children(self.trials.iter().enumerate().map(|(idx, item)| {
                        let checked = item.selected;
                        let busy = self.busy;
                        div()
                            .id(SharedString::from(format!("trial-row-{idx}")))
                            .flex()
                            .flex_row()
                            .items_center()
                            .px(px(8.0))
                            .py(px(4.5))
                            .border_b_1()
                            .border_color(p.row_divider)
                            .bg(if idx % 2 == 0 {
                                p.card_bg
                            } else {
                                p.row_alt_bg
                            })
                            .hover(move |s| s.bg(p.row_hover_bg))
                            .cursor(if busy {
                                CursorStyle::Arrow
                            } else {
                                CursorStyle::PointingHand
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    if !this.busy {
                                        if let Some(row) = this.trials.get_mut(idx) {
                                            row.selected = !row.selected;
                                        }
                                        cx.notify();
                                    }
                                }),
                            )
                            .child(
                                div().w(px(54.0)).flex().items_center().child(
                                    div()
                                        .w(px(14.0))
                                        .h(px(14.0))
                                        .rounded(px(2.0))
                                        .border_1()
                                        .border_color(if checked {
                                            p.primary_bg
                                        } else {
                                            p.border_strong
                                        })
                                        .bg(if checked {
                                            p.accent_bg
                                        } else {
                                            p.input_bg
                                        })
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(10.0))
                                        .text_color(p.accent_text)
                                        .child(if checked { "✓" } else { "" }),
                                ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(12.5))
                                    .text_color(p.text_primary)
                                    .child(item.product.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .text_size(px(12.5))
                                    .text_color(p.text_secondary)
                                    .child(item.offer.clone()),
                            )
                            .child(
                                div()
                                    .w(px(110.0))
                                    .text_size(px(12.5))
                                    .text_color(p.text_secondary)
                                    .child(item.period.clone()),
                            )
                            .child(
                                div()
                                    .w(px(155.0))
                                    .text_size(px(12.5))
                                    .text_color(p.text_secondary)
                                    .child(item.intro_price.clone()),
                            )
                    })),
            )
    }

    fn render_plan_a_table(&self, p: Palette, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(220.0))
            .bg(p.card_bg)
            .border_1()
            .border_color(p.border_strong)
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .px(px(8.0))
                    .py(px(6.0))
                    .bg(p.table_header_bg)
                    .border_b_1()
                    .border_color(p.border)
                    .text_size(px(12.5))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(p.text_primary)
                    .child(div().flex_1().child("Product"))
                    .child(div().flex_1().child("Base plan"))
                    .child(div().w(px(90.0)).child("Period"))
                    .child(div().w(px(140.0)).child("Price")),
            )
            .child(
                div()
                    .id("plan-a-scroll")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .overflow_y_scroll()
                    .when(self.plan_a_offers.is_empty(), |d| {
                        d.child(
                            div()
                                .p(px(18.0))
                                .text_size(px(13.0))
                                .text_color(p.text_muted)
                                .child("Click \"Scan Plan A offers\" to query g1.30gb, g1.workspace_addon, and g1.ai.pro."),
                        )
                    })
                    .children(self.plan_a_offers.iter().enumerate().map(|(idx, offer)| {
                        let formatted =
                            crate::sku_check::format_micros(&offer.micros, &offer.currency);
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .px(px(8.0))
                            .py(px(5.0))
                            .border_b_1()
                            .border_color(p.row_divider)
                            .bg(if idx % 2 == 0 {
                                p.card_bg
                            } else {
                                p.row_alt_bg
                            })
                            .text_size(px(12.5))
                            .child(
                                div()
                                    .flex_1()
                                    .text_color(p.text_primary)
                                    .child(offer.product.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .text_color(p.text_secondary)
                                    .child(offer.base_plan.clone()),
                            )
                            .child(
                                div()
                                    .w(px(90.0))
                                    .text_color(p.text_secondary)
                                    .child(offer.period.clone()),
                            )
                            .child(
                                div()
                                    .w(px(140.0))
                                    .text_color(p.text_secondary)
                                    .child(formatted),
                            )
                    })),
            )
    }

    fn render_start_tab(&self, p: Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let info_lines = if let Some(info) = &self.device_info {
            vec![
                format!("Android {} (SDK {}) · ABI {}", info.release, info.sdk, info.abi),
                format!("Root status: {}", info.root_status),
                format!(
                    "Google Play Store: {} | Google One: {}",
                    if info.play_installed { "Installed" } else { "Missing" },
                    if info.google_one_installed { "Installed" } else { "Missing" }
                ),
            ]
        } else if let Some(diag) = &self.diagnosis {
            diag.details.clone()
        } else {
            vec!["Run \"Check Environment\" or \"Diagnose Android\" to inspect device prerequisites.".to_string()]
        };

        div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .size_full()
            .child(
                div()
                    .p(px(12.0))
                    .rounded(px(6.0))
                    .bg(p.surface_bg)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(14.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child("Environment & Diagnostics"),
                    )
                    .children(info_lines.into_iter().map(|line| {
                        div()
                            .text_size(px(12.5))
                            .text_color(p.text_secondary)
                            .child(line)
                    }))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .flex_wrap()
                            .gap(px(8.0))
                            .pt(px(4.0))
                            .child(Self::render_button(
                                p,
                                "env-check-btn",
                                "Check Environment (Step 0)",
                                true,
                                self.busy,
                                |this, _, cx| this.run_step0_env_check(cx),
                                cx,
                            ))
                            .child(Self::render_button(
                                p,
                                "diag-btn",
                                "Diagnose Android",
                                false,
                                self.busy,
                                |this, _, cx| this.run_diagnose(cx),
                                cx,
                            ))
                            .child(Self::render_button(
                                p,
                                "open-g1-btn",
                                "Open Google One on Device",
                                false,
                                self.busy || self.selected_device.is_none(),
                                |this, _, cx| {
                                    if let Some(serial) = this.selected_device.clone() {
                                        let res = open_official_url(
                                            &serial,
                                            &format!("https://play.google.com/store/apps/details?id={GOOGLE_ONE_PKG}"),
                                        );
                                        this.footer_status = match res {
                                            Ok(_) => "Opened Google One Play listing on Android".to_string(),
                                            Err(e) => e,
                                        };
                                        cx.notify();
                                    }
                                },
                                cx,
                            ))
                            .child(Self::render_button(
                                p,
                                "open-subs-btn",
                                "Play Subscriptions (Browser)",
                                false,
                                false,
                                |_, _, cx| {
                                    cx.open_url("https://play.google.com/store/account/subscriptions");
                                },
                                cx,
                            )),
                    ),
            )
            .child(
                div()
                    .p(px(12.0))
                    .rounded(px(6.0))
                    .bg(p.warn_bg)
                    .border_1()
                    .border_color(p.warn_border)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.warn_text)
                            .child("Billing Safety & Credits"),
                    )
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(p.warn_text)
                            .child("Dashboard checkout actions open real Google Play billing sheets. Always verify the exact account, today's charge, future renewal price, and renewal date directly in Google Play. Stop/Exit does not reverse a submitted transaction."),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(12.0))
                            .pt(px(2.0))
                            .text_size(px(12.0))
                            .child(Self::render_link(
                                p,
                                "link-gylive",
                                "Original: @gylive/google-ultra",
                                "https://github.com/gylive/google-ultra",
                                cx,
                            ))
                            .child(Self::render_link(
                                p,
                                "link-hoangsvit",
                                "Maintainer: @hoangsvit",
                                "https://github.com/hoangsvit",
                                cx,
                            ))
                            .child(Self::render_link(
                                p,
                                "link-tg",
                                "Support: t.me/eplus_news",
                                "https://t.me/eplus_news",
                                cx,
                            )),
                    ),
            )
    }

    fn render_link(
        p: Palette,
        id: impl Into<SharedString>,
        label: impl Into<SharedString>,
        url: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id(id.into())
            .text_color(p.link_text)
            .cursor(CursorStyle::PointingHand)
            .hover(move |s| s.text_color(p.link_hover))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |_, _, _, cx| {
                    cx.open_url(url);
                }),
            )
            .child(label.into())
    }

    fn render_direct_ultra_tab(&self, p: Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let stages = [
            (PlanAStage::Initial, "1 · Initial (30GB + Gmail)"),
            (PlanAStage::AddUltra, "2 · Add Ultra (Replace Gmail → Ultra)"),
            (PlanAStage::StripBase, "3 · Strip base (Remove 30GB)"),
        ];

        div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .size_full()
            .child(
                div()
                    .text_size(px(13.0))
                    .text_color(p.text_secondary)
                    .child("Plan A 3-stage subscription transition via BillingClient 9.1.0. Each paid stage requires a separate confirmation modal and Google Play verification."),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(8.0))
                    .children(stages.into_iter().map(|(stage, title)| {
                        let active = self.ultra_stage == stage;
                        let verified = self.ultra_verified_stages.contains(stage.as_str());
                        div()
                            .id(SharedString::from(format!("ultra-step-{}", stage.as_str())))
                            .flex_1()
                            .p(px(10.0))
                            .rounded(px(5.0))
                            .border_1()
                            .border_color(if active {
                                p.primary_bg
                            } else if verified {
                                p.ok_border
                            } else {
                                p.border
                            })
                            .bg(if active {
                                p.accent_bg
                            } else if verified {
                                p.ok_bg
                            } else {
                                p.surface_bg
                            })
                            .cursor(if self.busy {
                                CursorStyle::Arrow
                            } else {
                                CursorStyle::PointingHand
                            })
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _, _, cx| {
                                    if !this.busy {
                                        this.ultra_stage = stage;
                                        cx.notify();
                                    }
                                }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.text_primary)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(if verified {
                                        p.ok_text
                                    } else {
                                        p.text_muted
                                    })
                                    .child(if verified {
                                        "✓ Verified in Play"
                                    } else if active {
                                        "● Selected"
                                    } else {
                                        "○ Pending"
                                    }),
                            )
                    })),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .p(px(10.0))
                    .rounded(px(5.0))
                    .bg(p.surface_bg)
                    .border_1()
                    .border_color(p.border)
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(12.0))
                            .child(Self::render_radio(
                                p,
                                "ultra-single",
                                "Single step",
                                !self.ultra_guided_sequence,
                                self.busy,
                                |this, _, cx| {
                                    this.ultra_guided_sequence = false;
                                    cx.notify();
                                },
                                cx,
                            ))
                            .child(Self::render_radio(
                                p,
                                "ultra-seq",
                                "Guided sequence",
                                self.ultra_guided_sequence,
                                self.busy,
                                |this, _, cx| {
                                    this.ultra_guided_sequence = true;
                                    cx.notify();
                                },
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(8.0))
                            .when(self.ultra_review_pending && !self.busy, |d| {
                                d.child(Self::render_button(
                                    p,
                                    "verify-next-btn",
                                    "Verified in Google Play → Next",
                                    true,
                                    false,
                                    |this, _, cx| this.verify_ultra_next(cx),
                                    cx,
                                ))
                            })
                            .child(Self::render_button(
                                p,
                                "run-ultra-btn",
                                if self.ultra_guided_sequence {
                                    "Start sequence"
                                } else {
                                    "Run selected step"
                                },
                                !self.ultra_review_pending,
                                self.busy,
                                |this, _, cx| {
                                    let st = this.ultra_stage;
                                    this.request_ultra_stage(st, cx);
                                },
                                cx,
                            )),
                    ),
            )
            .child(
                div()
                    .p(px(12.0))
                    .rounded(px(5.0))
                    .bg(p.card_bg)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child(self.ultra_stage.display_title()),
                    )
                    .child(
                        div()
                            .text_size(px(12.5))
                            .text_color(p.text_secondary)
                            .child(match self.ultra_stage {
                                PlanAStage::Initial => "Opens checkout for 30 GB + Gmail Professional Add-on. Use when that bundle is neither active nor pending.",
                                PlanAStage::AddUltra => "Keeps 30 GB and replaces Gmail Add-on with Ultra (WITHOUT_PRORATION = 3). Requires an existing 30 GB + Gmail Add-on purchase on the selected account.",
                                PlanAStage::StripBase => "Removes 30 GB and keeps Ultra (KEEP_EXISTING = 6). Requires an existing 30 GB + Ultra purchase on the selected account.",
                                PlanAStage::Inspect => "",
                            }),
                    ),
            )
    }

    fn render_activity_tab(&self, p: Palette, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .size_full()
            .child(
                div()
                    .p(px(10.0))
                    .rounded(px(5.0))
                    .bg(p.surface_bg)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child("Recent Stage History (emails & tokens redacted)"),
                    )
                    .when(self.history.is_empty(), |d| {
                        d.child(
                            div()
                                .text_size(px(12.0))
                                .text_color(p.text_muted)
                                .child("No saved stage runs yet."),
                        )
                    })
                    .children(self.history.iter().rev().take(6).map(|entry| {
                        div()
                            .text_size(px(12.0))
                            .text_color(p.text_secondary)
                            .child(format!(
                                "Step {} · {} · {}",
                                entry.step, entry.status, entry.at
                            ))
                    })),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child(format!(
                                "Live Technical Log ({} lines · also saved to logs/toolkit.log)",
                                self.logs.len()
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .gap(px(8.0))
                            .child(Self::render_button(
                                p,
                                "copy-logs-btn",
                                "Copy log",
                                false,
                                self.logs.is_empty(),
                                |this, _, cx| {
                                    let joined = this.logs.join("\n");
                                    cx.write_to_clipboard(ClipboardItem::new_string(joined));
                                    this.footer_status = "Copied redacted technical log to clipboard".to_string();
                                    cx.notify();
                                },
                                cx,
                            ))
                            .child(Self::render_button(
                                p,
                                "clear-logs-btn",
                                "Clear log",
                                false,
                                false,
                                |this, _, cx| {
                                    this.logs.clear();
                                    cx.notify();
                                },
                                cx,
                            )),
                    ),
            )
            .child(
                div()
                    .id("tech-log-scroll")
                    .flex_1()
                    .min_h(px(150.0))
                    .p(px(8.0))
                    .rounded(px(4.0))
                    .bg(p.log_bg)
                    .border_1()
                    .border_color(p.log_border)
                    .overflow_y_scroll()
                    .track_scroll(&self.log_scroll_handle)
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .children(self.logs.iter().map(|line| {
                        div()
                            .text_size(px(12.0))
                            .text_color(p.log_text)
                            .child(line.clone())
                    })),
            )
    }

    fn render_footer(&self, p: Palette, cx: &mut Context<Self>) -> impl IntoElement {
        let elapsed_badge = if self.busy {
            format!(
                " ({:02}:{:02})",
                self.elapsed_secs / 60,
                self.elapsed_secs % 60
            )
        } else {
            String::new()
        };

        div()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .px(px(14.0))
            .py(px(8.0))
            .bg(p.window_bg)
            .border_t_1()
            .border_color(p.border)
            .gap(px(10.0))
            .child(
                div()
                    .flex_1()
                    .text_size(px(13.0))
                    .text_color(p.text_primary)
                    .child(format!("{}{}", self.footer_status, elapsed_badge)),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.0))
                    .child(Self::render_button(
                        p,
                        "footer-logs-btn",
                        format!("Logs ({})", self.logs.len()),
                        false,
                        false,
                        |this, _, cx| {
                            this.active_tab = ActiveTab::Activity;
                            cx.notify();
                        },
                        cx,
                    ))
                    .child(Self::render_button(
                        p,
                        "stop-btn",
                        if self.busy && self.busy_is_paid {
                            if self.stop_after_step {
                                "Stop queued"
                            } else {
                                "Stop after step"
                            }
                        } else {
                            "Stop"
                        },
                        false,
                        !self.busy || (self.busy_is_paid && self.stop_after_step),
                        |this, _, cx| this.stop_pressed(cx),
                        cx,
                    )),
            )
    }

    fn render_device_dropdown(&self, p: Palette, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        if !self.device_dropdown_open {
            return None;
        }
        let devices = self.devices.clone();
        Some(
            div()
                .absolute()
                .top(px(40.0))
                .left(px(64.0))
                .min_w(px(190.0))
                .bg(p.card_bg)
                .border_1()
                .border_color(p.border_strong)
                .rounded(px(4.0))
                .shadow_md()
                .flex()
                .flex_col()
                .when(devices.is_empty(), |d| {
                    d.child(
                        div()
                            .px(px(10.0))
                            .py(px(6.0))
                            .text_size(px(12.5))
                            .text_color(p.text_muted)
                            .child("No online ADB devices"),
                    )
                })
                .children(devices.into_iter().map(|serial| {
                    let s_clone = serial.clone();
                    let is_cur = self.selected_device.as_deref() == Some(serial.as_str());
                    div()
                        .id(SharedString::from(format!("dev-opt-{serial}")))
                        .px(px(10.0))
                        .py(px(6.0))
                        .bg(if is_cur { p.accent_bg } else { p.card_bg })
                        .hover(move |st| st.bg(p.row_hover_bg))
                        .text_size(px(12.5))
                        .text_color(p.text_primary)
                        .cursor(CursorStyle::PointingHand)
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.selected_device = Some(s_clone.clone());
                                this.active_play_account = None;
                                this.device_dropdown_open = false;
                                cx.notify();
                            }),
                        )
                        .child(serial)
                }))
                .into_any_element(),
        )
    }

    fn render_modal(&self, p: Palette, cx: &mut Context<Self>) -> Option<gpui::AnyElement> {
        match &self.modal {
            ModalState::None => None,
            ModalState::Notice { title, body } => Some(
                div()
                    .absolute()
                    .inset_0()
                    .bg(p.modal_backdrop)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .w(px(500.0))
                            .max_w(px(620.0))
                            .p(px(18.0))
                            .bg(p.card_bg)
                            .border_1()
                            .border_color(p.border_strong)
                            .rounded(px(8.0))
                            .shadow_lg()
                            .flex()
                            .flex_col()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .text_size(px(15.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(p.text_primary)
                                    .child(title.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(p.text_secondary)
                                    .child(body.clone()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .justify_end()
                                    .gap(px(8.0))
                                    .child(Self::render_button(
                                        p,
                                        "modal-logs-btn",
                                        "Open Activity Log",
                                        false,
                                        false,
                                        |this, _, cx| {
                                            this.modal = ModalState::None;
                                            this.active_tab = ActiveTab::Activity;
                                            cx.notify();
                                        },
                                        cx,
                                    ))
                                    .child(Self::render_button(
                                        p,
                                        "modal-ok-btn",
                                        "Got it",
                                        true,
                                        false,
                                        |this, _, cx| {
                                            this.modal = ModalState::None;
                                            cx.notify();
                                        },
                                        cx,
                                    )),
                            ),
                    )
                    .into_any_element(),
            ),
            ModalState::Approval {
                title,
                body,
                action,
            } => {
                let pending = action.clone();
                Some(
                    div()
                        .absolute()
                        .inset_0()
                        .bg(p.modal_backdrop)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            div()
                                .w(px(540.0))
                                .p(px(18.0))
                                .bg(p.card_bg)
                                .border_1()
                                .border_color(p.warn_border)
                                .rounded(px(8.0))
                                .shadow_lg()
                                .flex()
                                .flex_col()
                                .gap(px(12.0))
                                .child(
                                    div()
                                        .text_size(px(15.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(p.warn_text)
                                        .child(title.clone()),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .text_color(p.text_primary)
                                        .child(body.clone()),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .justify_end()
                                        .gap(px(8.0))
                                        .child(Self::render_button(
                                            p,
                                            "approval-cancel",
                                            "Cancel",
                                            false,
                                            false,
                                            |this, _, cx| {
                                                this.modal = ModalState::None;
                                                cx.notify();
                                            },
                                            cx,
                                        ))
                                        .child(Self::render_button(
                                            p,
                                            "approval-continue",
                                            "Continue (Open Google Play)",
                                            true,
                                            false,
                                            move |this, _, cx| {
                                                this.modal = ModalState::None;
                                                this.execute_approved_action(pending.clone(), cx);
                                            },
                                            cx,
                                        )),
                                ),
                        )
                        .into_any_element(),
                )
            }
            ModalState::AccountPicker {
                serial,
                options,
                selected_idx,
                has_hidden,
            } => {
                let opts = options.clone();
                let cur_idx = *selected_idx;
                let serial_str = serial.clone();
                Some(
                    div()
                        .absolute()
                        .inset_0()
                        .bg(p.modal_backdrop)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            div()
                                .w(px(460.0))
                                .p(px(18.0))
                                .bg(p.card_bg)
                                .border_1()
                                .border_color(p.border_strong)
                                .rounded(px(8.0))
                                .shadow_lg()
                                .flex()
                                .flex_col()
                                .gap(px(10.0))
                                .child(
                                    div()
                                        .text_size(px(15.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(p.text_primary)
                                        .child("Google accounts on this device"),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .text_color(p.text_secondary)
                                        .child("Select the matching profile in Google Play Store, then run Detect or Scan."),
                                )
                                .when(*has_hidden, |d| {
                                    d.child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(p.warn_text)
                                            .child("Some indistinguishable account hints were omitted for privacy."),
                                    )
                                })
                                .child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.0))
                                        .children(opts.iter().enumerate().map(|(i, (label, _))| {
                                            let is_sel = i == cur_idx;
                                            div()
                                                .id(SharedString::from(format!("acc-opt-{i}")))
                                                .px(px(10.0))
                                                .py(px(6.0))
                                                .rounded(px(4.0))
                                                .border_1()
                                                .border_color(if is_sel {
                                                    p.primary_bg
                                                } else {
                                                    p.border
                                                })
                                                .bg(if is_sel { p.accent_bg } else { p.card_bg })
                                                .text_size(px(13.0))
                                                .text_color(p.text_primary)
                                                .cursor(CursorStyle::PointingHand)
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, _, cx| {
                                                        if let ModalState::AccountPicker {
                                                            selected_idx,
                                                            ..
                                                        } = &mut this.modal
                                                        {
                                                            *selected_idx = i;
                                                            cx.notify();
                                                        }
                                                    }),
                                                )
                                                .child(label.clone())
                                        })),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .justify_between()
                                        .pt(px(4.0))
                                        .child(Self::render_button(
                                            p,
                                            "acc-settings-btn",
                                            "Android Accounts",
                                            false,
                                            false,
                                            move |this, _, cx| {
                                                let res = open_android_accounts(&serial_str);
                                                this.footer_status = match res {
                                                    Ok(_) => "Opened Android account settings".to_string(),
                                                    Err(e) => e,
                                                };
                                                cx.notify();
                                            },
                                            cx,
                                        ))
                                        .child(
                                            div()
                                                .flex()
                                                .flex_row()
                                                .gap(px(8.0))
                                                .child(Self::render_button(
                                                    p,
                                                    "acc-close-btn",
                                                    "Close",
                                                    false,
                                                    false,
                                                    |this, _, cx| {
                                                        this.modal = ModalState::None;
                                                        cx.notify();
                                                    },
                                                    cx,
                                                ))
                                                .child(Self::render_button(
                                                    p,
                                                    "acc-use-btn",
                                                    "Use selected",
                                                    true,
                                                    opts.is_empty(),
                                                    move |this, _, cx| {
                                                        if let Some((_, email)) = opts.get(cur_idx) {
                                                            this.selected_account =
                                                                Some(email.clone());
                                                            this.history =
                                                                read_history(&this.repo, email);
                                                            this.footer_status = format!(
                                                                "Account selected: {} (verify in Play Store)",
                                                                mask_email(email)
                                                            );
                                                        }
                                                        this.modal = ModalState::None;
                                                        cx.notify();
                                                    },
                                                    cx,
                                                )),
                                        ),
                                ),
                        )
                        .into_any_element(),
                )
            }
        }
    }
}

impl Render for ToolkitApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        div()
            .relative()
            .flex()
            .flex_col()
            .size_full()
            .bg(p.window_bg)
            .text_color(p.text_primary)
            .child(self.render_top_bar(p, cx))
            .child(self.render_tabs(p, cx))
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.0))
                    .mx(px(14.0))
                    .mb(px(8.0))
                    .p(px(14.0))
                    .bg(p.card_bg)
                    .border_1()
                    .border_color(p.border)
                    .rounded_b(px(4.0))
                    .rounded_tr(px(4.0))
                    .child(match self.active_tab {
                        ActiveTab::Start => self.render_start_tab(p, cx).into_any_element(),
                        ActiveTab::Plans => self.render_plans_tab(p, cx).into_any_element(),
                        ActiveTab::DirectUltra => {
                            self.render_direct_ultra_tab(p, cx).into_any_element()
                        }
                        ActiveTab::Activity => self.render_activity_tab(p, cx).into_any_element(),
                    }),
            )
            .child(self.render_footer(p, cx))
            .children(self.render_device_dropdown(p, cx))
            .children(self.render_modal(p, cx))
    }
}
