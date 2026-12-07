use crate::adb::{
    auto_select_device, available_google_accounts, close_blocking_apps,
    connect_common_emulator_ports, current_play_account, ensure_module_apk, ensure_network,
    ensure_root, ensure_vending, inspect_device_info, linux_frida_compatibility_issue,
    locate_adb, online_serials, same_boot_transports, DeviceInfo, MODULE_521_REMOTE,
};
use crate::billing::{
    build_plan_a_launch_message, build_pro_launch_message, load_plan_a_state,
    matching_bundle_tokens, plan_a_state_path, products_for_plan_a, query_library_purchases,
    record_purchase_in_state, select_deferred_strip_purchase, select_free_trials,
    select_stage_purchase, PlanACatalogOffer, PlanAStage, RawOfferRow, TrialOfferView,
};
use crate::catalog::shared_catalog;
use crate::frida_client::{ensure_frida_server, prepare_verified_frida_bridge};
use crate::security::redact_diagnostic;
use chrono::Local;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct AccountDetectResult {
    pub serial: String,
    pub active_play: Option<String>,
    pub candidates: Vec<String>,
    pub device_info: Option<DeviceInfo>,
}

#[derive(Debug, Clone)]
pub struct ProScanResult {
    pub trials: Vec<TrialOfferView>,
}

#[derive(Debug, Clone)]
pub struct PlanACatalogResult {
    pub offers: Vec<PlanACatalogOffer>,
}

#[derive(Debug, Clone)]
pub struct UltraStageOutcome {
    #[allow(dead_code)]
    pub status: String,
    pub message: String,
    pub can_verify_next: bool,
}

#[derive(Debug, Clone)]
pub enum StreamEvent {
    Log(String),
    Status(String),
}

fn send_log(tx: &Sender<StreamEvent>, serial: Option<&str>, msg: &str) {
    let ts = Local::now().format("%H:%M:%S");
    let clean = redact_diagnostic(msg, serial);
    let _ = tx.send(StreamEvent::Log(format!("[{ts}] {clean}")));
    if clean.starts_with('[') {
        let _ = tx.send(StreamEvent::Status(clean));
    }
}

pub fn check_cancelled(cancel: &Arc<AtomicBool>) -> Result<(), String> {
    if cancel.load(Ordering::Relaxed) {
        Err("Operation stopped by user.".to_string())
    } else {
        Ok(())
    }
}

pub fn run_environment_check(
    preferred_serial: Option<&str>,
    cancel: &Arc<AtomicBool>,
    tx: &Sender<StreamEvent>,
) -> Result<(String, DeviceInfo), String> {
    let mut push_log = |msg: &str| send_log(tx, preferred_serial, msg);

    push_log("[Env 1/6] Locating ADB...");
    let adb = locate_adb()
        .ok_or_else(|| "ADB not found. Install Android SDK Platform-Tools.".to_string())?;
    push_log(&format!("[Env 1/6] Using ADB: {adb}"));
    check_cancelled(cancel)?;

    push_log("[Env 2/6] Querying online ADB devices...");
    let online = online_serials(&adb).unwrap_or_default();
    let serial = if let Some(pref) = preferred_serial.filter(|s| !s.is_empty()) {
        if online.iter().any(|s| s == pref) {
            pref.to_string()
        } else {
            return Err("Selected Android device is not online.".to_string());
        }
    } else if online.len() == 1 {
        online[0].clone()
    } else if online.is_empty() {
        push_log("[Env 2/6] Probing common emulator ports...");
        connect_common_emulator_ports(&adb).ok_or_else(|| {
            "No Android device detected. Start emulator or connect USB device.".to_string()
        })?
    } else if let Some(selected) = auto_select_device(&adb, None, &online) {
        if same_boot_transports(&adb, &selected, &online) || online.len() == 1 {
            selected
        } else {
            return Err(
                "Multiple Android devices online; select one from the Device dropdown.".to_string(),
            );
        }
    } else {
        return Err(
            "Multiple Android devices online; select one from the Device dropdown.".to_string(),
        );
    };

    if let Some(issue) = linux_frida_compatibility_issue(&adb, &serial) {
        return Err(issue);
    }

    check_cancelled(cancel)?;
    push_log("[Env 3/6] Verifying root access...");
    ensure_root(&adb, &serial)?;
    push_log("[Env 3/6] Root access verified");

    check_cancelled(cancel)?;
    push_log("[Env 4/6] Checking Android network/proxy...");
    ensure_network(&adb, &serial, &mut push_log);

    check_cancelled(cancel)?;
    push_log("[Env 5/6] Checking/starting frida-server 16.5.9...");
    ensure_frida_server(&adb, &serial, &mut push_log)?;

    check_cancelled(cancel)?;
    push_log("[Env 6/6] Checking billing module and Google Play Store...");
    ensure_module_apk(&adb, &serial, MODULE_521_REMOTE, false, &mut push_log)?;
    let _ = ensure_vending(&adb, &serial, false, &mut push_log);

    let info = inspect_device_info(&adb, &serial);
    push_log("[Env] Preflight passed; ready for diagnostics & scans.");
    Ok((serial, info))
}

pub fn detect_accounts_and_device(
    preferred_serial: Option<&str>,
    close_apps: bool,
    tx: &Sender<StreamEvent>,
) -> Result<AccountDetectResult, String> {
    let push_log = |msg: &str| send_log(tx, preferred_serial, msg);
    push_log("[Detect 1/4] Checking ADB & online devices...");
    let adb = locate_adb().ok_or_else(|| "ADB not found.".to_string())?;
    let online = online_serials(&adb).ok_or_else(|| "ADB did not respond.".to_string())?;
    let serial = if let Some(pref) = preferred_serial.filter(|s| !s.is_empty()) {
        if online.iter().any(|s| s == pref) {
            pref.to_string()
        } else {
            return Err("Selected Android device is offline.".to_string());
        }
    } else if online.len() == 1 {
        online[0].clone()
    } else if online.is_empty() {
        return Err("No online Android device found.".to_string());
    } else {
        return Err("Multiple devices connected; choose a specific device first.".to_string());
    };

    push_log("[Detect 2/4] Inspecting Android build & packages...");
    let info = inspect_device_info(&adb, &serial);

    push_log("[Detect 3/4] Reading Google accounts from dumpsys account...");
    let candidates = available_google_accounts(&adb, &serial);
    push_log(&format!(
        "[Detect 3/4] Found {} candidate account(s) on device",
        candidates.len()
    ));

    if close_apps {
        let closed = close_blocking_apps(&adb, &serial);
        if !closed.is_empty() {
            push_log(&format!("[Detect] Closed blocking apps: {}", closed.join(", ")));
        }
    }

    push_log("[Detect 4/4] Checking active Play Store profile (UI dump)...");
    let active_play = current_play_account(&adb, &serial, true).ok().flatten();
    if active_play.is_some() {
        push_log("[Detect 4/4] Verified active Play Store profile.");
    } else {
        push_log("[Detect 4/4] Active Play profile not auto-resolved; use picker or open Play Store.");
    }

    Ok(AccountDetectResult {
        serial,
        active_play,
        candidates,
        device_info: Some(info),
    })
}

fn parse_raw_offer_rows(rows: &[Value]) -> Vec<RawOfferRow> {
    rows.iter()
        .filter_map(|v| serde_json::from_value::<RawOfferRow>(v.clone()).ok())
        .collect()
}

pub fn run_scan_pro_trials(
    serial: &str,
    account: &str,
    cancel: &Arc<AtomicBool>,
    tx: &Sender<StreamEvent>,
) -> Result<ProScanResult, String> {
    let mut push_log = |msg: &str| send_log(tx, Some(serial), msg);

    push_log("[Pro Scan] Locating ADB & verifying Android compatibility...");
    let adb = locate_adb().ok_or_else(|| "ADB not found.".to_string())?;
    if let Some(issue) = linux_frida_compatibility_issue(&adb, serial) {
        return Err(issue);
    }
    check_cancelled(cancel)?;

    push_log("[Pro Scan] Closing blocking Google One / Google Pay windows if open...");
    let closed = close_blocking_apps(&adb, serial);
    if !closed.is_empty() {
        push_log(&format!("[Pro Scan] Closed: {}", closed.join(", ")));
    }
    check_cancelled(cancel)?;

    let catalog = shared_catalog();
    push_log(&format!(
        "[Pro Scan] Preparing Frida bridge for {} Pro SKU(s)...",
        catalog.pro_trial_products.len()
    ));

    let mut bridge = prepare_verified_frida_bridge(
        &adb,
        serial,
        Some(account),
        false,
        cancel,
        &mut push_log,
    )?;

    let raw_rows = bridge.query_offers(
        &catalog.pro_trial_products,
        Duration::from_secs(90),
        cancel,
        &mut push_log,
    );
    bridge.close();
    let raw_rows = raw_rows?;
    check_cancelled(cancel)?;

    let parsed = parse_raw_offer_rows(&raw_rows);
    let trials = select_free_trials(&parsed);
    push_log(&format!(
        "[Pro Scan] Done: {} zero-price first phase(s) out of {} raw offer row(s).",
        trials.len(),
        raw_rows.len()
    ));
    Ok(ProScanResult { trials })
}

pub fn run_launch_pro_checkout(
    serial: &str,
    account: &str,
    approved_products: &[String],
    cancel: &Arc<AtomicBool>,
    tx: &Sender<StreamEvent>,
) -> Result<usize, String> {
    if approved_products.is_empty() {
        return Err("No offers selected for checkout.".to_string());
    }
    let mut push_log = |msg: &str| send_log(tx, Some(serial), msg);
    let adb = locate_adb().ok_or_else(|| "ADB not found.".to_string())?;
    let closed = close_blocking_apps(&adb, serial);
    if !closed.is_empty() {
        push_log(&format!("[Pro Checkout] Closed: {}", closed.join(", ")));
    }

    let catalog = shared_catalog();
    let mut bridge = prepare_verified_frida_bridge(
        &adb,
        serial,
        Some(account),
        false,
        cancel,
        &mut push_log,
    )?;

    let res = (|| {
        let raw_rows = bridge.query_offers(
            &catalog.pro_trial_products,
            Duration::from_secs(90),
            cancel,
            &mut push_log,
        )?;
        let parsed = parse_raw_offer_rows(&raw_rows);
        let trials = select_free_trials(&parsed);
        let current_set: HashSet<&str> = trials.iter().map(|t| t.product.as_str()).collect();
        let approved_set: HashSet<&str> = approved_products.iter().map(|s| s.as_str()).collect();
        if trials.is_empty() || !approved_set.is_subset(&current_set) {
            return Err("The observed offers changed since you reviewed them. No checkout was opened. Scan again and review the new list.".to_string());
        }
        let selected: Vec<TrialOfferView> = trials
            .into_iter()
            .filter(|t| approved_set.contains(t.product.as_str()))
            .collect();
        let count = selected.len();
        let msg = build_pro_launch_message(&selected);
        let launched = bridge.launch_checkout(&msg, Duration::from_secs(90), cancel, &mut push_log)?;
        let code = launched
            .get("code")
            .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(-1);
        if code != 0 {
            return Err("Google Play did not open the checkout. No checkout was opened.".to_string());
        }
        push_log(&format!(
            "[Pro Checkout] Checkout opened on Android with {count} stacked offer(s)."
        ));
        Ok(count)
    })();
    bridge.close();
    res
}

pub fn run_scan_plan_a_catalog(
    serial: &str,
    cancel: &Arc<AtomicBool>,
    tx: &Sender<StreamEvent>,
) -> Result<PlanACatalogResult, String> {
    let mut push_log = |msg: &str| send_log(tx, Some(serial), msg);

    let adb = locate_adb().ok_or_else(|| "ADB not found.".to_string())?;
    if let Some(issue) = linux_frida_compatibility_issue(&adb, serial) {
        return Err(issue);
    }
    check_cancelled(cancel)?;
    let products = products_for_plan_a(PlanAStage::Inspect);
    push_log("[Plan A Scan] Querying Plan A monthly plans via BillingClient 9.1.0 (read-only)...");

    let mut bridge =
        prepare_verified_frida_bridge(&adb, serial, None, true, cancel, &mut push_log)?;
    let raw_rows = bridge.query_offers(&products, Duration::from_secs(90), cancel, &mut push_log);
    bridge.close();
    let raw_rows = raw_rows?;
    check_cancelled(cancel)?;

    let mut offers = Vec::new();
    for row in raw_rows {
        let product = row.get("product").and_then(|v| v.as_str()).unwrap_or("");
        if !products.iter().any(|p| p == product) {
            continue;
        }
        let period = row.get("period").and_then(|v| v.as_str()).unwrap_or("");
        let micros = row
            .get("micros")
            .and_then(|v| {
                v.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
            })
            .unwrap_or_default();
        let micros_num = micros.parse::<i64>().unwrap_or(0);
        if period == "P1M" && micros_num > 0 {
            offers.push(PlanACatalogOffer {
                product: product.to_string(),
                offer_id: row
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                base_plan: row
                    .get("base_plan")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                period: period.to_string(),
                micros,
                currency: row
                    .get("currency")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            });
        }
    }
    push_log(&format!(
        "[Plan A Scan] Done: {} monthly plan(s) returned.",
        offers.len()
    ));
    Ok(PlanACatalogResult { offers })
}

pub fn run_ultra_stage_launch(
    repo: &Path,
    serial: &str,
    account: &str,
    stage: PlanAStage,
    cancel: &Arc<AtomicBool>,
    tx: &Sender<StreamEvent>,
) -> Result<UltraStageOutcome, String> {
    if stage == PlanAStage::Inspect {
        return Err("Use Scan for read-only inspection.".to_string());
    }
    let mut push_log = |msg: &str| send_log(tx, Some(serial), msg);
    let adb = locate_adb().ok_or_else(|| "ADB not found.".to_string())?;
    let state_path = plan_a_state_path(repo, account);
    let _state = load_plan_a_state(&state_path)?;

    let mut bridge = prepare_verified_frida_bridge(
        &adb,
        serial,
        Some(account),
        false,
        cancel,
        &mut push_log,
    )?;

    let result = (|| -> Result<UltraStageOutcome, String> {
        push_log("[Direct Ultra] Reading Google Play library.db purchases...");
        let purchases = query_library_purchases(&adb, serial, account)?;
        let mut old_token = String::new();
        if let Some((bundle_name, _)) = stage.required_bundle() {
            let matches = matching_bundle_tokens(&purchases, stage);
            if matches.len() != 1 {
                return Err(format!(
                    "Could not verify the existing {bundle_name} purchase on this account."
                ));
            }
            old_token = matches.into_iter().next().unwrap_or_default();
        }

        let products = products_for_plan_a(stage);
        let raw_rows =
            bridge.query_offers(&products, Duration::from_secs(90), cancel, &mut push_log)?;
        let offers = parse_raw_offer_rows(&raw_rows);
        let (launch_msg, offer_tokens, expected_products) =
            build_plan_a_launch_message(stage, &offers, &old_token)?;

        let launched =
            bridge.launch_checkout(&launch_msg, Duration::from_secs(90), cancel, &mut push_log)?;
        let code = launched
            .get("code")
            .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            .unwrap_or(-1);
        if code != 0 {
            let err_msg = launched
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            return Err(format!("Could not open Google Play checkout: {err_msg}"));
        }

        push_log(&format!(
            "[Direct Ultra] Google Play checkout opened for {}. Review and confirm on Android.",
            stage.display_title()
        ));

        let mut prev_tokens: HashSet<String> = purchases
            .iter()
            .filter(|p| !p.purchase_token.is_empty())
            .map(|p| p.purchase_token.clone())
            .collect();
        if !old_token.is_empty() {
            prev_tokens.insert(old_token.clone());
        }
        let fresh_purchases = query_library_purchases(&adb, serial, account).unwrap_or_default();
        let matched = if stage == PlanAStage::StripBase {
            select_deferred_strip_purchase(&fresh_purchases, &old_token)
        } else {
            select_stage_purchase(&fresh_purchases, &expected_products, &prev_tokens)
        };
        if let Some(purchase) = matched {
            let _ = record_purchase_in_state(&state_path, &purchase, &offer_tokens, stage);
        }

        Ok(UltraStageOutcome {
            status: "plan_a_review".to_string(),
            message: "Checkout opened — review charges and renewal date in Google Play, then verify before continuing.".to_string(),
            can_verify_next: true,
        })
    })();
    bridge.close();
    result
}
