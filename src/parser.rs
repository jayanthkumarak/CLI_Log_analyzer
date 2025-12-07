//! CSV parsing module - modular detection engine efficient streaming
//! Supports Azure AD Sign-in, Audit Logs, and Microsoft Defender for Endpoint

use crate::types::{AuditLogEntry, LogDataSet, SignInEntry, DefenderEntry};
use anyhow::{Context, Result};
use std::fs::File;
use std::path::Path;

/// Parse multiple CSV files into a unified dataset using modular detectors
pub fn parse_log_files(paths: &[std::path::PathBuf]) -> Result<LogDataSet> {
    let mut dataset = LogDataSet::default();
    let detectors = get_detectors();

    for path in paths {
        eprintln!("Analyzing file: {}", path.display());
        
        match identify_and_parse(path, &detectors, &mut dataset) {
            Ok(log_type) => {
                eprintln!("   -> Identified as {}", log_type);
            }
            Err(e) => {
                eprintln!("   ⚠ Failed to parse {}: {}", path.display(), e);
            }
        }
    }

    Ok(dataset)
}

/// A detector for a specific log type
trait LogDetector {
    /// Name of the log type (for display)
    fn name(&self) -> &str;
    
    /// Check if headers match this log type
    fn matches(&self, header_str: &str) -> bool;
    
    /// Parse file and add to dataset
    fn parse(&self, path: &Path, dataset: &mut LogDataSet) -> Result<()>;
}

struct SignInDetector;
impl LogDetector for SignInDetector {
    fn name(&self) -> &str { "Sign-in Logs" }
    
    fn matches(&self, header_str: &str) -> bool {
        // API exports: UserPrincipalName, RiskLevelAggregated, TimeGenerated
        // Portal exports: Username, IP address, Sign-in error code
        header_str.contains("UserPrincipalName") 
            || header_str.contains("RiskLevelAggregated")
            || header_str.contains("Sign-in error code")
            || (header_str.contains("Username") && header_str.contains("IP address") && !header_str.contains("Activity"))
    }
    
    fn parse(&self, path: &Path, dataset: &mut LogDataSet) -> Result<()> {
        let entries = parse_records::<SignInEntry>(path)?;
        eprintln!("      Parsed {} entries", entries.len());
        dataset.sign_ins.extend(entries);
        Ok(())
    }
}

struct AuditDetector;
impl LogDetector for AuditDetector {
    fn name(&self) -> &str { "Audit Logs" }
    
    fn matches(&self, header_str: &str) -> bool {
        // API (Unified Audit): CreationTime, Operation, UserId
        // Azure AD Portal: Activity, Service, Category, ActorUserPrincipalName
        (header_str.contains("CreationTime") && header_str.contains("Operation"))
            || (header_str.contains("Activity") && header_str.contains("Service") && header_str.contains("Category"))
    }
    
    fn parse(&self, path: &Path, dataset: &mut LogDataSet) -> Result<()> {
        let entries = parse_records::<AuditLogEntry>(path)?;
        eprintln!("      Parsed {} entries", entries.len());
        dataset.audit_logs.extend(entries);
        Ok(())
    }
}

struct DefenderDetector;
impl LogDetector for DefenderDetector {
    fn name(&self) -> &str { "Defender Endpoint Logs" }
    
    fn matches(&self, header_str: &str) -> bool {
        // Defender for Endpoint: Event Time, Machine Id, Device Name, Action Type
        header_str.contains("Machine Id") 
            && (header_str.contains("Action Type") || header_str.contains("Event Time"))
            && header_str.contains("Device Name")
            || (header_str.contains("Alert Ids") && header_str.contains("Categories"))
    }
    
    fn parse(&self, path: &Path, dataset: &mut LogDataSet) -> Result<()> {
        let entries = parse_records::<DefenderEntry>(path)?;
        eprintln!("      Parsed {} entries", entries.len());
        dataset.defender_logs.extend(entries);
        Ok(())
    }
}

fn get_detectors() -> Vec<Box<dyn LogDetector>> {
    vec![
        Box::new(AuditDetector),    // Check Audit first (specific headers)
        Box::new(DefenderDetector), // Check Defender
        Box::new(SignInDetector),   // Check Sign-in last (generic headers like Username)
    ]
}

fn identify_and_parse(path: &Path, detectors: &[Box<dyn LogDetector>], dataset: &mut LogDataSet) -> Result<String> {
    // Peek at headers
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(file);

    let headers = reader.headers()?.clone();
    let header_str = format!("{:?}", headers);

    for detector in detectors {
        if detector.matches(&header_str) {
            detector.parse(path, dataset)?;
            return Ok(detector.name().to_string());
        }
    }

    anyhow::bail!("Unknown log format - could not identify headers: {}", header_str.chars().take(100).collect::<String>());
}

fn parse_records<T: for<'de> serde::Deserialize<'de>>(path: &Path) -> Result<Vec<T>> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_path(path)?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_identify_signin_api() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "UserPrincipalName,RiskLevelAggregated,TimeGenerated").unwrap();
        
        let mut dataset = LogDataSet::default();
        let detectors = get_detectors();
        let result = identify_and_parse(file.path(), &detectors, &mut dataset).unwrap();
        assert_eq!(result, "Sign-in Logs");
    }

    #[test]
    fn test_identify_audit_portal() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "Date (UTC),Activity,Service,Category,ActorUserPrincipalName").unwrap();
        
        let mut dataset = LogDataSet::default();
        let detectors = get_detectors();
        let result = identify_and_parse(file.path(), &detectors, &mut dataset).unwrap();
        assert_eq!(result, "Audit Logs");
    }
    
    #[test]
    fn test_identify_defender() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "Event Time,Machine Id,Computer Name,Action Type,Alert Ids,Categories").unwrap();
        
        let mut dataset = LogDataSet::default();
        let detectors = get_detectors();
        // Adjust logic if needed based on exact matching, but here checking key fields
        // Our matcher requires: Machine Id AND (Action Type OR Event Time) AND (Device Name OR (Alert Ids AND Categories))
        // So let's provide a header set that definitely matches
        writeln!(file, "Event Time,Machine Id,Computer Name,Action Type,Alert Ids,Categories").unwrap();
        
        let result = identify_and_parse(file.path(), &detectors, &mut dataset).unwrap();
        assert_eq!(result, "Defender Endpoint Logs");
    }
}
