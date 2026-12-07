use chrono::Local;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryEntry {
    pub step: i32,
    pub status: String,
    pub at: String,
}

pub fn account_digest(account: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(account.trim().to_lowercase().as_bytes());
    hex::encode(hasher.finalize())
}

pub fn history_path(root: &Path, account: &str) -> PathBuf {
    root.join("logs")
        .join("stage-history")
        .join(format!("{}.json", account_digest(account)))
}

pub fn read_history(root: &Path, account: &str) -> Vec<HistoryEntry> {
    let path = history_path(root, account);
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<HistoryEntry>>(&text).unwrap_or_default()
}

pub fn latest_history(root: &Path) -> Vec<HistoryEntry> {
    let dir = root.join("logs").join("stage-history");
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .filter_map(|p| {
            let modified = std::fs::metadata(&p).ok()?.modified().ok()?;
            Some((modified, p))
        })
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in files {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<Vec<HistoryEntry>>(&text) {
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
    }
    Vec::new()
}

pub fn record_history(
    root: &Path,
    account: &str,
    step: i32,
    status: &str,
) -> std::io::Result<()> {
    let path = history_path(root, account);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut entries = read_history(root, account);
    if entries.len() >= 100 {
        let start = entries.len() - 99;
        entries = entries.split_off(start);
    }
    entries.push(HistoryEntry {
        step,
        status: status.to_string(),
        at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    });
    let json = serde_json::to_string(&entries)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}
