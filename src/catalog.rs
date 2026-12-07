use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

pub const SCHEMA_VERSION: i64 = 1;
pub const MAX_SCAN_PRODUCTS: usize = 30;
pub const LEGACY_QUERY_PLANS: [&str; 3] = ["auto", "20x", "5x"];
pub const EMBEDDED_CATALOG_JSON: &str = include_str!("../assets/catalog/sku_catalog.json");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogError(pub String);

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CatalogError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkuCatalog {
    pub pro_trial_products: Vec<String>,
    pub pro_reference_product: String,
    pub plan_a_base: String,
    pub plan_a_gmail_addon: String,
    pub plan_a_ultra: String,
    pub legacy_queries: HashMap<String, Vec<String>>,
    pub ultra_product_markers: Vec<String>,
    pub pro_15_month_product: String,
}

#[derive(Debug, Deserialize)]
struct RawCatalog {
    schema_version: Option<serde_json::Value>,
    pro_checkout: Option<serde_json::Value>,
    pro_trials: Option<RawProTrials>,
    plan_a: Option<RawPlanA>,
    legacy_queries: Option<HashMap<String, serde_json::Value>>,
    display: Option<RawDisplay>,
}

#[derive(Debug, Deserialize)]
struct RawProTrials {
    products: Option<Vec<String>>,
    reference_product: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawPlanA {
    base: Option<String>,
    gmail_addon: Option<String>,
    ultra: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawDisplay {
    ultra_product_markers: Option<Vec<String>>,
    pro_15_month_product: Option<String>,
}

pub fn sku_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^g1\.[a-z0-9][a-z0-9._-]{2,127}$").unwrap())
}

fn marker_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9._-]{1,16}$").unwrap())
}

fn validate_sku(value: Option<&str>, where_field: &str) -> Result<String, CatalogError> {
    let s = value.ok_or_else(|| CatalogError(format!("{where_field}: missing product ID")))?;
    if !sku_regex().is_match(s) {
        return Err(CatalogError(format!(
            "{where_field}: invalid product ID '{s}' (expected g1.<letters/digits/._->)"
        )));
    }
    Ok(s.to_string())
}

fn validate_sku_list(
    value: Option<&Vec<String>>,
    where_field: &str,
    limit: usize,
) -> Result<Vec<String>, CatalogError> {
    let list = value.ok_or_else(|| CatalogError(format!("{where_field}: missing list")))?;
    if list.is_empty() || list.len() > limit {
        return Err(CatalogError(format!(
            "{where_field}: must be a list of 1 to {limit} product IDs"
        )));
    }
    let mut items = Vec::with_capacity(list.len());
    let mut seen = HashSet::with_capacity(list.len());
    for item in list {
        let sku = validate_sku(Some(item.as_str()), where_field)?;
        if !seen.insert(sku.clone()) {
            return Err(CatalogError(format!("{where_field}: duplicate product ID")));
        }
        items.push(sku);
    }
    Ok(items)
}

pub fn parse_catalog_str(text: &str) -> Result<SkuCatalog, CatalogError> {
    let raw: RawCatalog = serde_json::from_str(text)
        .map_err(|e| CatalogError(format!("SKU catalog is not valid JSON: {e}")))?;

    match raw.schema_version.as_ref().and_then(|v| v.as_i64()) {
        Some(v) if v == SCHEMA_VERSION => {}
        _ => {
            return Err(CatalogError(format!(
                "Unsupported schema_version; expected {SCHEMA_VERSION}"
            )));
        }
    }

    if raw.pro_checkout.is_some() {
        return Err(CatalogError(
            "Legacy pro_checkout configuration has been retired".to_string(),
        ));
    }

    let pro_trials = raw
        .pro_trials
        .ok_or_else(|| CatalogError("'pro_trials' must be an object".to_string()))?;
    let plan_a = raw
        .plan_a
        .ok_or_else(|| CatalogError("'plan_a' must be an object".to_string()))?;
    let legacy = raw
        .legacy_queries
        .ok_or_else(|| CatalogError("'legacy_queries' must be an object".to_string()))?;
    let display = raw
        .display
        .ok_or_else(|| CatalogError("'display' must be an object".to_string()))?;

    let plan_a_base = validate_sku(plan_a.base.as_deref(), "plan_a.base")?;
    let plan_a_gmail_addon = validate_sku(plan_a.gmail_addon.as_deref(), "plan_a.gmail_addon")?;
    let plan_a_ultra = validate_sku(plan_a.ultra.as_deref(), "plan_a.ultra")?;
    let unique_plan_a: HashSet<&str> = [
        plan_a_base.as_str(),
        plan_a_gmail_addon.as_str(),
        plan_a_ultra.as_str(),
    ]
    .into_iter()
    .collect();
    if unique_plan_a.len() != 3 {
        return Err(CatalogError(
            "plan_a: base, gmail_addon and ultra must differ".to_string(),
        ));
    }

    let markers = display
        .ultra_product_markers
        .ok_or_else(|| CatalogError("display.ultra_product_markers missing".to_string()))?;
    if markers.is_empty() || !markers.iter().all(|m| marker_regex().is_match(m)) {
        return Err(CatalogError(
            "display.ultra_product_markers must be a list of short lowercase strings".to_string(),
        ));
    }

    let products = validate_sku_list(
        pro_trials.products.as_ref(),
        "pro_trials.products",
        MAX_SCAN_PRODUCTS,
    )?;
    let reference = validate_sku(
        pro_trials.reference_product.as_deref(),
        "pro_trials.reference_product",
    )?;
    let warning_product = validate_sku(
        display.pro_15_month_product.as_deref(),
        "display.pro_15_month_product",
    )?;

    if !products.contains(&reference) || !products.contains(&warning_product) {
        return Err(CatalogError(
            "Pro reference and warning products must belong to pro_trials.products".to_string(),
        ));
    }

    let mut legacy_map = HashMap::new();
    for plan in LEGACY_QUERY_PLANS {
        let arr: Option<Vec<String>> = legacy
            .get(plan)
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
        let skus = validate_sku_list(
            arr.as_ref(),
            &format!("legacy_queries.{plan}"),
            10,
        )?;
        legacy_map.insert(plan.to_string(), skus);
    }

    Ok(SkuCatalog {
        pro_trial_products: products,
        pro_reference_product: reference,
        plan_a_base,
        plan_a_gmail_addon,
        plan_a_ultra,
        legacy_queries: legacy_map,
        ultra_product_markers: markers,
        pro_15_month_product: warning_product,
    })
}

pub fn load_catalog(root: Option<&Path>) -> Result<SkuCatalog, CatalogError> {
    if let Some(dir) = root {
        let candidate = dir.join("assets").join("catalog").join("sku_catalog.json");
        if candidate.is_file() {
            let text = std::fs::read_to_string(&candidate).map_err(|e| {
                CatalogError(format!("Cannot read SKU catalog {}: {e}", candidate.display()))
            })?;
            return parse_catalog_str(&text);
        }
    }
    parse_catalog_str(EMBEDDED_CATALOG_JSON)
}

pub fn shared_catalog() -> &'static SkuCatalog {
    static CATALOG: OnceLock<SkuCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        load_catalog(std::env::current_dir().ok().as_deref())
            .expect("embedded SKU catalog must be valid")
    })
}
