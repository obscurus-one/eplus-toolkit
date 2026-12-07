use crate::catalog::sku_regex;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

pub const MAX_SKUS: usize = 10;
pub const MAX_OFFERS: usize = 100;
pub const MAX_PHASES: usize = 12;

fn id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z0-9._-]{1,128}$").unwrap())
}

fn period_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^P(?:\d+[YMWD]){1,4}$").unwrap())
}

fn currency_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Z]{3}$").unwrap())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SanitizedPhase {
    pub price_amount_micros: String,
    pub currency: String,
    pub billing_period: String,
    pub billing_cycle_count: Option<u32>,
    pub recurrence_mode: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SanitizedOffer {
    pub sku: String,
    pub offer_id: String,
    pub base_plan_id: String,
    pub phases: Vec<SanitizedPhase>,
    pub eligibility_verified: bool,
    pub subscription_active_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkuCheckResult {
    pub status: String,
    pub items: Vec<SanitizedOffer>,
    pub requested_skus: Vec<String>,
    pub missing_skus: Vec<String>,
    pub no_offer_skus: Vec<String>,
    pub unusable_skus: Vec<String>,
    pub truncated: bool,
    pub account_binding_verified: bool,
    pub eligibility_verified: bool,
    pub subscription_active_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraOffer {
    pub product: String,
    pub offer_id: String,
    pub base_plan: String,
    pub period: String,
    pub price_micros: String,
    pub currency: String,
    pub source: &'static str,
}

pub fn validate_skus(values: &[String]) -> Result<Vec<String>, String> {
    if values.is_empty() || values.len() > MAX_SKUS {
        return Err("Select between 1 and 10 explicit product IDs".to_string());
    }
    let mut checked = Vec::with_capacity(values.len());
    for v in values {
        if !sku_regex().is_match(v) {
            return Err("Invalid product ID: use g1. followed by letters, digits, dots, _ or -".to_string());
        }
        if !checked.contains(v) {
            checked.push(v.clone());
        }
    }
    Ok(checked)
}

pub fn parse_raw_price(val: &serde_json::Value) -> Option<String> {
    if val.is_boolean() {
        return None;
    }
    let s = match val {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => return None,
    };
    if !s.is_ascii() || s.is_empty() || s.len() > 18 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().map(|v| v.to_string())
}

pub fn parse_raw_u32(val: &serde_json::Value) -> Option<u32> {
    if val.is_boolean() {
        return None;
    }
    let s = match val {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => return None,
    };
    if !s.is_ascii() || s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

pub fn sanitize_offers(
    raw: &[serde_json::Value],
    requested: &[String],
    returned_skus: &HashSet<String>,
    no_offer_skus: &HashSet<String>,
    truncated_input: bool,
) -> Result<SkuCheckResult, String> {
    let requested = validate_skus(requested)?;
    let mut offers = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut observed_products: HashSet<String> = requested
        .iter()
        .filter(|s| returned_skus.contains(*s) || no_offer_skus.contains(*s))
        .cloned()
        .collect();
    let mut products_without_offers: HashSet<String> = requested
        .iter()
        .filter(|s| no_offer_skus.contains(*s))
        .cloned()
        .collect();
    let mut rejected_products: HashSet<String> = HashSet::new();

    for row in raw.iter().take(MAX_OFFERS) {
        let Some(obj) = row.as_object() else {
            continue;
        };
        let Some(product) = obj.get("sku").and_then(|v| v.as_str()) else {
            continue;
        };
        if !requested.iter().any(|r| r == product) {
            continue;
        }
        observed_products.insert(product.to_string());
        if obj.get("no_offers").and_then(|v| v.as_bool()) == Some(true) {
            products_without_offers.insert(product.to_string());
            continue;
        }
        let offer_val = obj.get("offer_id").and_then(|v| v.as_str());
        let offer = offer_val
            .filter(|s| id_re().is_match(s))
            .unwrap_or("")
            .to_string();
        let base_plan = obj
            .get("base_plan_id")
            .and_then(|v| v.as_str())
            .filter(|s| id_re().is_match(s))
            .unwrap_or("")
            .to_string();

        let raw_offer_non_empty = matches!(offer_val, Some(s) if !s.is_empty());
        if base_plan.is_empty() || (raw_offer_non_empty && offer.is_empty()) {
            rejected_products.insert(product.to_string());
            continue;
        }

        let Some(supplied) = obj.get("phases").and_then(|v| v.as_array()) else {
            rejected_products.insert(product.to_string());
            continue;
        };
        if supplied.is_empty() || supplied.len() > MAX_PHASES {
            rejected_products.insert(product.to_string());
            continue;
        }

        let mut phases = Vec::with_capacity(supplied.len());
        for ph in supplied {
            let Some(ph_obj) = ph.as_object() else {
                continue;
            };
            let Some(micros) = ph_obj.get("price_amount_micros").and_then(parse_raw_price) else {
                continue;
            };
            let Some(currency) = ph_obj
                .get("currency")
                .and_then(|v| v.as_str())
                .filter(|s| currency_re().is_match(s))
            else {
                continue;
            };
            let Some(period) = ph_obj
                .get("billing_period")
                .and_then(|v| v.as_str())
                .filter(|s| period_re().is_match(s))
            else {
                continue;
            };
            phases.push(SanitizedPhase {
                price_amount_micros: micros,
                currency: currency.to_string(),
                billing_period: period.to_string(),
                billing_cycle_count: ph_obj.get("billing_cycle_count").and_then(parse_raw_u32),
                recurrence_mode: ph_obj.get("recurrence_mode").and_then(parse_raw_u32),
            });
        }
        if phases.len() != supplied.len() {
            rejected_products.insert(product.to_string());
            continue;
        }

        let key = (product.to_string(), base_plan.clone(), offer.clone());
        if !seen.insert(key) {
            continue;
        }
        offers.push(SanitizedOffer {
            sku: product.to_string(),
            offer_id: offer,
            base_plan_id: base_plan,
            phases,
            eligibility_verified: false,
            subscription_active_verified: false,
        });
    }

    let valid_products: HashSet<String> = offers.iter().map(|o| o.sku.clone()).collect();
    let mut unusable = rejected_products;
    for p in &observed_products {
        if !valid_products.contains(p) && !products_without_offers.contains(p) {
            unusable.insert(p.clone());
        }
    }

    let status = if !offers.is_empty() {
        "observed"
    } else if !unusable.is_empty() {
        "unusable_metadata"
    } else if !products_without_offers.is_empty() {
        "no_offers"
    } else {
        "not_returned"
    };

    Ok(SkuCheckResult {
        status: status.to_string(),
        items: offers,
        missing_skus: requested
            .iter()
            .filter(|s| !observed_products.contains(*s))
            .cloned()
            .collect(),
        no_offer_skus: requested
            .iter()
            .filter(|s| products_without_offers.contains(*s))
            .cloned()
            .collect(),
        unusable_skus: requested
            .iter()
            .filter(|s| unusable.contains(*s))
            .cloned()
            .collect(),
        requested_skus: requested,
        truncated: truncated_input || raw.len() > MAX_OFFERS,
        account_binding_verified: false,
        eligibility_verified: false,
        subscription_active_verified: false,
    })
}

pub fn format_micros(micros: &str, currency: &str) -> String {
    let Ok(val) = micros.parse::<u64>() else {
        return format!("{micros} {currency}");
    };
    let whole = val / 1_000_000;
    let frac = val % 1_000_000;
    if frac == 0 {
        format!("{whole}.00 {currency}")
    } else {
        let mut frac_str = format!("{frac:06}");
        while frac_str.len() > 2 && frac_str.ends_with('0') {
            frac_str.pop();
        }
        format!("{whole}.{frac_str} {currency}")
    }
}
