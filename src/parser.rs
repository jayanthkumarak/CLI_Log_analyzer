//! CSV parsing module - streams CSV data efficiently

use crate::types::LogEntry;
use anyhow::{Context, Result};
use std::path::Path;

/// Parse a CSV file into log entries
pub fn parse_csv(path: &Path) -> Result<Vec<LogEntry>> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_path(path)
        .with_context(|| format!("Failed to open CSV file: {}", path.display()))?;

    let mut entries = Vec::new();
    let mut errors = 0;

    for result in reader.deserialize() {
        match result {
            Ok(entry) => entries.push(entry),
            Err(e) => {
                errors += 1;
                if errors <= 3 {
                    eprintln!("   ⚠ Parse warning: {}", e);
                }
            }
        }
    }

    if errors > 3 {
        eprintln!("   ⚠ ... and {} more parse warnings", errors - 3);
    }

    Ok(entries)
}
