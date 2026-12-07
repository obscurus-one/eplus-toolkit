use crate::catalog::shared_catalog;
use crate::security::is_valid_email;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const WITHOUT_PRORATION: i32 = 3;
pub const KEEP_EXISTING: i32 = 6;
pub const MAX_OFFERS: usize = 100;
pub const MAX_PHASES: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanAStage {
    Inspect,
    Initial,
    AddUltra,
    StripBase,
}

impl PlanAStage {
    pub fn as_str(self) -> &'static str {
        match self {
            PlanAStage::Inspect => "inspect",
            PlanAStage::Initial => "initial",
            PlanAStage::AddUltra => "add-ultra",
            PlanAStage::StripBase => "strip-base",
        }
    }

    pub fn display_title(self) -> &'static str {
        match self {
            PlanAStage::Inspect => "Available offers (Plan A)",
            PlanAStage::Initial => "1. Initial: 30GB + Gmail Add-on",
            PlanAStage::AddUltra => "2. Add Ultra: Keep 30GB, replace Gmail -> Ultra",
            PlanAStage::StripBase => "3. Strip base: Remove 30GB, keep only Ultra",
        }
    }

    pub fn required_bundle(self) -> Option<(&'static str, HashSet<String>)> {
        let cat = shared_catalog();
        match self {
            PlanAStage::AddUltra => Some((
                "30 GB + Gmail Add-on",
                [cat.plan_a_base.clone(), cat.plan_a_gmail_addon.clone()]
                    .into_iter()
                    .collect(),
            )),
            PlanAStage::StripBase => Some((
                "30 GB + Ultra",
                [cat.plan_a_base.clone(), cat.plan_a_ultra.clone()]
                    .into_iter()
                    .collect(),
            )),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingPhase {
    pub micros: String,
    pub period: String,
    #[serde(default)]
    pub cycles: Option<i64>,
    #[serde(default)]
    pub formatted: String,
    #[serde(default)]
    pub currency: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawOfferRow {
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub base_plan: String,
    #[serde(default)]
    pub phases: Vec<PricingPhase>,
}

/// Token-free public trial row displayed in the UI table (matching screenshot/ui.jpg).
#[derive(Debug, Clone, PartialEq)]
pub struct TrialOfferView {
    pub product: String,
    pub offer: String,
    pub period: String,
    pub months: f64,
    pub label: String,
    pub intro_price: String,
    pub selected: bool,
    // Kept internal for launch only; never rendered in UI or logs.
    token: String,
}

impl TrialOfferView {
    pub fn token(&self) -> &str {
        &self.token
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanACatalogOffer {
    pub product: String,
    pub offer_id: String,
    pub base_plan: String,
    pub period: String,
    pub micros: String,
    pub currency: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurchaseRecord {
    pub products: Vec<String>,
    #[serde(rename = "purchaseToken")]
    pub purchase_token: String,
    #[serde(rename = "purchaseTime", default)]
    pub purchase_time: i64,
    #[serde(rename = "purchaseState", default)]
    pub purchase_state: i32,
    #[serde(default)]
    pub acknowledged: bool,
    #[serde(rename = "orderId", default)]
    pub order_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateHistoryItem {
    pub stage: String,
    #[serde(rename = "purchaseToken")]
    pub purchase_token: String,
    pub products: Vec<String>,
    #[serde(rename = "purchaseTime")]
    pub purchase_time: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanAState {
    pub version: i32,
    pub latest_token: String,
    pub products: Vec<String>,
    pub offer_tokens: HashMap<String, String>,
    pub last_stage: String,
    pub history: Vec<StateHistoryItem>,
}

impl Default for PlanAState {
    fn default() -> Self {
        Self {
            version: 1,
            latest_token: String::new(),
            products: Vec::new(),
            offer_tokens: HashMap::new(),
            last_stage: String::new(),
            history: Vec::new(),
        }
    }
}

pub fn plan_a_state_path(root: &Path, account: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(account.trim().to_lowercase().as_bytes());
    let digest = hex::encode(hasher.finalize());
    root.join("multiline-ultra-report")
        .join(format!("account-{digest}.json"))
}

pub fn load_plan_a_state(path: &Path) -> Result<PlanAState, String> {
    if !path.exists() {
        return Ok(PlanAState::default());
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("Could not read the saved purchase details: {e}"))?;
    let state: PlanAState = serde_json::from_str(&text)
        .map_err(|_| "The saved purchase details are invalid. Check Google Play subscriptions before retrying.".to_string())?;
    if state.version != 1 {
        return Err("The saved purchase details version is invalid.".to_string());
    }
    Ok(state)
}

pub fn save_plan_a_state(path: &Path, state: &PlanAState) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create state directory: {e}"))?;
    }
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| format!("Failed to encode Plan A state: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| format!("Failed to write state: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("Failed to finalize state: {e}"))?;
    Ok(())
}

pub fn record_purchase_in_state(
    path: &Path,
    purchase: &PurchaseRecord,
    offer_tokens: &HashMap<String, String>,
    stage: PlanAStage,
) -> Result<PlanAState, String> {
    if purchase.purchase_token.is_empty() {
        return Err("The purchase reference is missing. No purchase result was saved.".to_string());
    }
    let mut state = load_plan_a_state(path)?;
    state.latest_token = purchase.purchase_token.clone();
    state.products = purchase.products.clone();
    for (k, v) in offer_tokens {
        if !v.is_empty() {
            state.offer_tokens.insert(k.clone(), v.clone());
        }
    }
    state.last_stage = stage.as_str().to_string();
    state.history.push(StateHistoryItem {
        stage: stage.as_str().to_string(),
        purchase_token: purchase.purchase_token.clone(),
        products: purchase.products.clone(),
        purchase_time: purchase.purchase_time,
    });
    if state.history.len() > 20 {
        let start = state.history.len() - 20;
        state.history = state.history.split_off(start);
    }
    save_plan_a_state(path, &state)?;
    Ok(state)
}

fn period_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)W)?(?:(\d+)D)?$").unwrap())
}

pub fn period_to_months(period: &str) -> f64 {
    let trimmed = period.trim();
    if trimmed.is_empty() {
        return 0.0;
    }
    let Some(caps) = period_re().captures(trimmed) else {
        return 0.0;
    };
    let has_any = (1..=4).any(|i| caps.get(i).is_some());
    if !has_any {
        return 0.0;
    }
    let parse = |idx: usize| -> f64 {
        caps.get(idx)
            .and_then(|m| m.as_str().parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    parse(1) * 12.0 + parse(2) + parse(3) * (7.0 / 30.0) + parse(4) / 30.0
}

pub fn months_label(months: f64) -> String {
    if months <= 0.0 {
        return "unknown".to_string();
    }
    if (months - months.round()).abs() < 0.01 {
        let count = months.round() as i64;
        if count >= 12 && count % 12 == 0 {
            return format!("{count} months ({} years)", count / 12);
        }
        return if count == 1 {
            "1 month".to_string()
        } else {
            format!("{count} months")
        };
    }
    format!("{months:.1} months")
}

/// Filter offers whose FIRST pricing phase is zero-priced, shortest period first.
/// One offer is kept per product, matching `pro_trial_stack.select_free_trials`.
pub fn select_free_trials(rows: &[RawOfferRow]) -> Vec<TrialOfferView> {
    let catalog = shared_catalog();
    let mut trials = Vec::new();
    let mut seen = HashSet::new();

    for row in rows {
        if !catalog.pro_trial_products.contains(&row.product)
            || row.token.is_empty()
            || seen.contains(&row.product)
        {
            continue;
        }
        let Some(first) = row.phases.first() else {
            continue;
        };
        let Ok(micros) = first.micros.trim().parse::<i64>() else {
            continue;
        };
        if micros != 0 {
            continue;
        }
        let months = period_to_months(&first.period);
        if months <= 0.0 {
            continue;
        }
        seen.insert(row.product.clone());
        let offer_name = if row.id.is_empty() || row.id == "null" {
            "(base)".to_string()
        } else {
            row.id.clone()
        };
        trials.push(TrialOfferView {
            product: row.product.clone(),
            offer: offer_name,
            period: first.period.clone(),
            months,
            label: months_label(months),
            intro_price: "zero (first phase)".to_string(),
            selected: true,
            token: row.token.clone(),
        });
    }

    trials.sort_by(|a, b| {
        a.months
            .partial_cmp(&b.months)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.product.cmp(&b.product))
    });
    trials
}

pub fn build_pro_launch_message(selected_trials: &[TrialOfferView]) -> serde_json::Value {
    let items: Vec<serde_json::Value> = selected_trials
        .iter()
        .map(|item| {
            serde_json::json!({
                "product": item.product,
                "offerToken": item.token(),
                "keep": false
            })
        })
        .collect();
    let expected: Vec<&str> = selected_trials.iter().map(|i| i.product.as_str()).collect();
    serde_json::json!({
        "action": "launch",
        "stage": "stack-trials",
        "oldToken": "",
        "items": items,
        "expectedProducts": expected,
    })
}

pub fn select_regular_offer<'a>(
    offers: &'a [RawOfferRow],
    product_id: &str,
) -> Result<&'a RawOfferRow, String> {
    for row in offers {
        if row.product != product_id || row.token.is_empty() {
            continue;
        }
        if row.phases.len() != 1 {
            continue;
        }
        let recurring = &row.phases[0];
        let micros = recurring.micros.trim().parse::<i64>().unwrap_or(0);
        if recurring.period == "P1M" && micros > 0 {
            return Ok(row);
        }
    }
    Err(format!(
        "No regular one-phase monthly (P1M) offer is available for {product_id}."
    ))
}

pub fn products_for_plan_a(stage: PlanAStage) -> Vec<String> {
    let cat = shared_catalog();
    match stage {
        PlanAStage::Initial => vec![cat.plan_a_base.clone(), cat.plan_a_gmail_addon.clone()],
        PlanAStage::AddUltra => vec![cat.plan_a_base.clone(), cat.plan_a_ultra.clone()],
        PlanAStage::StripBase => vec![cat.plan_a_ultra.clone()],
        PlanAStage::Inspect => vec![
            cat.plan_a_base.clone(),
            cat.plan_a_gmail_addon.clone(),
            cat.plan_a_ultra.clone(),
        ],
    }
}

pub fn build_plan_a_launch_message(
    stage: PlanAStage,
    offers: &[RawOfferRow],
    old_token: &str,
) -> Result<(serde_json::Value, HashMap<String, String>, Vec<String>), String> {
    let cat = shared_catalog();
    if stage != PlanAStage::Initial && old_token.is_empty() {
        return Err("The existing purchase reference is missing.".to_string());
    }

    let mut offer_tokens = HashMap::new();
    let (items, expected_products) = match stage {
        PlanAStage::Initial => {
            let base = select_regular_offer(offers, &cat.plan_a_base)?;
            let gmail = select_regular_offer(offers, &cat.plan_a_gmail_addon)?;
            offer_tokens.insert(cat.plan_a_base.clone(), base.token.clone());
            offer_tokens.insert(cat.plan_a_gmail_addon.clone(), gmail.token.clone());
            (
                vec![
                    serde_json::json!({
                        "product": cat.plan_a_base,
                        "offerToken": base.token,
                        "keep": false
                    }),
                    serde_json::json!({
                        "product": cat.plan_a_gmail_addon,
                        "offerToken": gmail.token,
                        "keep": false
                    }),
                ],
                vec![cat.plan_a_base.clone(), cat.plan_a_gmail_addon.clone()],
            )
        }
        PlanAStage::AddUltra => {
            let ultra = select_regular_offer(offers, &cat.plan_a_ultra)?;
            offer_tokens.insert(cat.plan_a_ultra.clone(), ultra.token.clone());
            (
                vec![
                    serde_json::json!({
                        "product": cat.plan_a_base,
                        "keep": true
                    }),
                    serde_json::json!({
                        "product": cat.plan_a_ultra,
                        "offerToken": ultra.token,
                        "keep": false,
                        "replaceFrom": cat.plan_a_gmail_addon,
                        "replacementMode": WITHOUT_PRORATION
                    }),
                ],
                vec![cat.plan_a_base.clone(), cat.plan_a_ultra.clone()],
            )
        }
        PlanAStage::StripBase => (
            vec![serde_json::json!({
                "product": cat.plan_a_ultra,
                "keep": true
            })],
            vec![cat.plan_a_ultra.clone()],
        ),
        PlanAStage::Inspect => return Err("Cannot build launch message for inspect stage".to_string()),
    };

    let msg = serde_json::json!({
        "action": "launch",
        "stage": stage.as_str(),
        "oldToken": old_token,
        "items": items,
        "expectedProducts": expected_products,
    });
    Ok((msg, offer_tokens, expected_products))
}

pub fn matching_bundle_tokens(purchases: &[PurchaseRecord], stage: PlanAStage) -> HashSet<String> {
    let Some((_, required)) = stage.required_bundle() else {
        return HashSet::new();
    };
    purchases
        .iter()
        .filter(|row| {
            !row.purchase_token.is_empty()
                && row.purchase_state == 1
                && row.products.iter().cloned().collect::<HashSet<String>>() == required
        })
        .map(|row| row.purchase_token.clone())
        .collect()
}

pub fn select_stage_purchase(
    purchases: &[PurchaseRecord],
    expected_products: &[String],
    previous_tokens: &HashSet<String>,
) -> Option<PurchaseRecord> {
    let expected: HashSet<String> = expected_products.iter().cloned().collect();
    purchases
        .iter()
        .filter(|row| {
            row.purchase_state == 1
                && !row.purchase_token.is_empty()
                && !previous_tokens.contains(&row.purchase_token)
                && row.products.iter().cloned().collect::<HashSet<String>>() == expected
        })
        .max_by_key(|row| row.purchase_time)
        .cloned()
}

pub fn select_deferred_strip_purchase(
    purchases: &[PurchaseRecord],
    previous_token: &str,
) -> Option<PurchaseRecord> {
    let cat = shared_catalog();
    let mut prev = HashSet::new();
    if !previous_token.is_empty() {
        prev.insert(previous_token.to_string());
    }
    if let Some(immediate) = select_stage_purchase(purchases, &[cat.plan_a_ultra.clone()], &prev) {
        return Some(immediate);
    }
    let bundle: HashSet<String> = [cat.plan_a_base.clone(), cat.plan_a_ultra.clone()]
        .into_iter()
        .collect();
    purchases
        .iter()
        .find(|row| {
            row.purchase_state == 1
                && row.purchase_token == previous_token
                && row.products.iter().cloned().collect::<HashSet<String>>() == bundle
        })
        .cloned()
}

#[derive(Debug, Deserialize)]
struct LibraryRowJson {
    #[serde(rename = "purchaseToken", default)]
    purchase_token: String,
    #[serde(rename = "productIds", default)]
    product_ids: Vec<String>,
    #[serde(rename = "purchaseTime", default)]
    purchase_time: i64,
    #[serde(rename = "purchaseState", default)]
    purchase_state: i32,
    #[serde(rename = "orderId", default)]
    order_id: String,
}

pub fn library_row_to_purchase(raw: &str) -> Option<PurchaseRecord> {
    let parsed: LibraryRowJson = serde_json::from_str(raw).ok()?;
    if parsed.purchase_token.is_empty() || parsed.product_ids.is_empty() {
        return None;
    }
    Some(PurchaseRecord {
        products: parsed.product_ids,
        purchase_token: parsed.purchase_token,
        purchase_time: parsed.purchase_time,
        purchase_state: if parsed.purchase_state == 0 { 1 } else { 0 },
        acknowledged: false,
        order_id: parsed.order_id,
    })
}

pub fn query_library_purchases(
    adb: &str,
    serial: &str,
    expected_account: &str,
) -> Result<Vec<PurchaseRecord>, String> {
    if !expected_account.is_empty() && !is_valid_email(expected_account) {
        return Err("Invalid Google Play account.".to_string());
    }
    let nonce = format!(
        "{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let remote = format!("/data/local/tmp/eplus-plan-a-{nonce}.db");
    let copy_cmd = format!(
        "umask 077; cp /data/data/com.android.vending/databases/library.db {remote}"
    );
    let result = (|| -> Result<Vec<PurchaseRecord>, String> {
        let (code, _) = crate::adb::shell_root(
            adb,
            serial,
            &copy_cmd,
            std::time::Duration::from_secs(15),
        )
        .ok_or_else(|| "Could not read Plan A subscription records from Google Play.".to_string())?;
        if code != 0 {
            return Err("Could not read Plan A subscription records from Google Play.".to_string());
        }
        let dir = tempfile::Builder::new()
            .prefix("eplus-plan-a-play-")
            .tempdir()
            .map_err(|_| "Could not create temporary directory for Play database.".to_string())?;
        let local_db = dir.path().join("library.db");
        let local_str = local_db.to_string_lossy().to_string();
        let (pull_code, _, _) = crate::adb::run_adb_raw(
            adb,
            &["-s", serial, "pull", &remote, &local_str],
            std::time::Duration::from_secs(20),
        )
        .ok_or_else(|| "Could not pull Play subscription database.".to_string())?;
        if pull_code != 0 {
            return Err("Could not read Plan A subscription records from Google Play.".to_string());
        }
        let conn = rusqlite::Connection::open_with_flags(
            &local_db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|_| "Could not read Plan A subscription records from Google Play.".to_string())?;
        let mut records = Vec::new();
        if expected_account.is_empty() {
            let mut stmt = conn
                .prepare("SELECT inapp_purchase_data FROM ownership WHERE doc_id LIKE ?1")
                .map_err(|_| "Could not query Play ownership table.".to_string())?;
            let rows = stmt
                .query_map(["%g1.%"], |row| row.get::<_, String>(0))
                .map_err(|_| "Could not read Play ownership rows.".to_string())?;
            for r in rows.flatten() {
                if let Some(p) = library_row_to_purchase(&r) {
                    records.push(p);
                }
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT inapp_purchase_data FROM ownership WHERE doc_id LIKE ?1 AND lower(account) = ?2",
                )
                .map_err(|_| "Could not query Play ownership table.".to_string())?;
            let lower = expected_account.trim().to_lowercase();
            let rows = stmt
                .query_map(["%g1.%", lower.as_str()], |row| row.get::<_, String>(0))
                .map_err(|_| "Could not read Play ownership rows.".to_string())?;
            for r in rows.flatten() {
                if let Some(p) = library_row_to_purchase(&r) {
                    records.push(p);
                }
            }
        }
        Ok(records)
    })();
    let rm_cmd = format!("rm -f {remote}");
    let _ = crate::adb::shell_root(adb, serial, &rm_cmd, std::time::Duration::from_secs(8));
    result
}
