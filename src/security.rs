use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub code: String,
    pub title: String,
    pub instruction: String,
    pub can_review: bool,
}

impl Outcome {
    pub fn new(
        code: impl Into<String>,
        title: impl Into<String>,
        instruction: impl Into<String>,
        can_review: bool,
    ) -> Self {
        Self {
            code: code.into(),
            title: title.into(),
            instruction: instruction.into(),
            can_review,
        }
    }
}

pub fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$").unwrap())
}

pub fn serial_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,89}$").unwrap())
}

pub fn is_valid_email(value: &str) -> bool {
    email_regex().is_match(value.trim())
}

pub fn is_valid_serial(value: &str) -> bool {
    serial_regex().is_match(value.trim())
}

/// Mask email local part to avoid exposing full Google Play account identities.
pub fn mask_email(value: &str) -> String {
    let trimmed = value.trim();
    if !is_valid_email(trimmed) {
        return "Not detected".to_string();
    }
    let Some((name, domain)) = trimmed.split_once('@') else {
        return "Not detected".to_string();
    };
    let prefix: String = name.chars().take(2).collect();
    if name.chars().count() > 2 {
        format!("{prefix}***@{domain}")
    } else {
        format!("***@{domain}")
    }
}

pub fn account_picker_label(value: &str, index: usize) -> String {
    let trimmed = value.trim();
    let Some((name, domain)) = trimmed.split_once('@') else {
        return format!("{index}. Not detected");
    };
    let char_count = name.chars().count();
    if char_count >= 4 && !domain.is_empty() {
        let prefix: String = name.chars().take(2).collect();
        let last = name.chars().last().unwrap_or('*');
        format!("{index}. {prefix}***{last}@{domain}")
    } else if !domain.is_empty() {
        format!("{index}. ***@{domain}")
    } else {
        format!("{index}. Not detected")
    }
}

/// Disambiguate Android account candidates with masked positional hints.
/// Omits indistinguishable aliases rather than leaking full local parts.
pub fn account_picker_options(accounts: &[String]) -> Vec<(String, String)> {
    let mut hints: Vec<String> = accounts
        .iter()
        .enumerate()
        .map(|(i, value)| {
            let full = account_picker_label(value, i + 1);
            full.split_once(". ")
                .map(|(_, rest)| rest.to_string())
                .unwrap_or(full)
        })
        .collect();
    let original = hints.clone();
    for (i, value) in accounts.iter().enumerate() {
        if original.iter().filter(|h| **h == original[i]).count() <= 1 {
            continue;
        }
        if let Some((name, domain)) = value.split_once('@') {
            let chars: Vec<char> = name.chars().collect();
            if chars.len() >= 5 {
                let prefix: String = chars.iter().take(2).collect();
                let suffix: String = chars[chars.len() - 2..].iter().collect();
                hints[i] = format!("{prefix}***{suffix}@{domain}");
            }
        }
    }
    accounts
        .iter()
        .enumerate()
        .filter(|(i, _)| hints.iter().filter(|h| **h == hints[*i]).count() == 1)
        .map(|(i, value)| (format!("{}. {}", i + 1, hints[i]), value.clone()))
        .collect()
}

/// Redact account emails and ADB transport serials from diagnostic lines.
pub fn redact_diagnostic(line: &str, serial: Option<&str>) -> String {
    static EMAIL_FINDER: OnceLock<Regex> = OnceLock::new();
    let email_re = EMAIL_FINDER.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap()
    });
    static TRANSPORT_FINDER: OnceLock<Regex> = OnceLock::new();
    let transport_re = TRANSPORT_FINDER.get_or_init(|| {
        Regex::new(r"\b(?:Connected ADB device:|Device)\s+([A-Za-z0-9._:/-]{1,90})\s*$").unwrap()
    });

    let mut visible = email_re.replace_all(line, "[account hidden]").to_string();
    if let Some(caps) = transport_re.captures(line) {
        if let Some(m) = caps.get(1) {
            visible = visible.replace(m.as_str(), "[device hidden]");
        }
    }
    if let Some(s) = serial {
        if !s.is_empty() {
            visible = visible.replace(s, "[device hidden]");
        }
    }
    visible
}

pub fn lookup_message(code: &str) -> Option<(&'static str, &'static str)> {
    match code {
        "plan_a_frida_timeout" => Some((
            "Android billing tools timed out",
            "Check Google One on Android and open Activity logs for the event that timed out.",
        )),
        "plan_a_initial_required" => Some((
            "Could not match the existing 30 GB + Gmail Add-on purchase",
            "Check Google Play on the selected account for the bundle you want to change. If it is already active or pending, do not buy it again.",
        )),
        "plan_a_add_ultra_required" => Some((
            "Could not match the existing 30 GB + Ultra purchase",
            "Check Google Play on the selected account for the bundle you want to change. If a change is already active or pending, review it before retrying.",
        )),
        "checkout_account_mismatch" => Some((
            "Checkout is using a different account",
            "Review the account shown in Google Play checkout. Close checkout, select the intended account in Play Store and Google One, then run Refresh / Detect again.",
        )),
        "checkout_account_unverified" => Some((
            "Checkout account could not be read",
            "Verify the account in Google Play checkout matches the account selected in the toolkit.",
        )),
        "listed" => Some((
            "Offers loaded",
            "Offer metadata is not proof of eligibility.",
        )),
        "checkout_requested" | "plan_a_review" => Some((
            "Review the change in Google Play",
            "Verify the actual subscription, charges and renewal date before continuing.",
        )),
        "checkout_security_blocked" | "payment_security_blocked" => Some((
            "Google Play requires account verification",
            "Review Google Account Security and Google Payments alerts (OR-REH-04). Stop retrying.",
        )),
        "already_subscribed" => Some((
            "This plan is already subscribed",
            "No extra months are verified. Check the renewal date; do not repeat checkout.",
        )),
        "ineligible" => Some((
            "This account is not eligible",
            "Review Google Play's offer terms.",
        )),
        "purchase_unavailable" => Some((
            "Google Play says this item is unavailable",
            "Check the account, Play country and Google One availability. No purchase was confirmed.",
        )),
        "offer_query_failed" | "offers_unavailable" => Some((
            "Could not load offers",
            "Open Google One and Google Play, then retry the read-only offer check.",
        )),
        "offer_not_available" => Some((
            "Offer not available",
            "Review current offers before proceeding. Do not assume eligibility.",
        )),
        "app_not_started" => Some((
            "Google One could not be opened",
            "Restart the Android device or emulator and wait for it to boot, then retry.",
        )),
        "play_store_not_started" => Some((
            "Google Play Store could not be opened",
            "Restart the Android device or emulator and wait for it to boot, then retry.",
        )),
        "device_missing" => Some((
            "Android device is not connected",
            "Start your Android device or emulator and enable ADB debugging, then run Refresh.",
        )),
        "device_mismatch" | "checkout_device_mismatch" => Some((
            "Selected Android device changed or is unavailable",
            "Reconnect the intended Android device and verify before continuing.",
        )),
        "device_ambiguous" => Some((
            "More than one Android device is connected",
            "Disconnect extra devices or select the intended transport from the Device dropdown.",
        )),
        "adb_missing" => Some((
            "ADB is unavailable",
            "Install Android SDK Platform-Tools and ensure adb is on PATH or ADB_PATH is set.",
        )),
        "account_unavailable" | "account_unverified" => Some((
            "Google Play account could not be identified",
            "Open the Play Store profile and verify the intended account.",
        )),
        "account_mismatch" | "wrong_account" => Some((
            "Google Play is using a different account",
            "Switch to the intended Google Play account and retry.",
        )),
        "ui_capture_failed" => Some((
            "Android UI capture failed",
            "Unlock Android, open Google Play and dismiss system dialogs, then retry.",
        )),
        "billing_module_setup_failed" => Some((
            "Billing module setup failed",
            "Check authorized Android root access and /data/local/tmp permissions.",
        )),
        "frida_missing" => Some((
            "Android instrumentation is not ready",
            "Check frida-server 16.5.9 on the device and Android compatibility.",
        )),
        "environment_ok" => Some((
            "Android environment checked",
            "You can now inspect available offers or Pro trials.",
        )),
        _ => None,
    }
}
