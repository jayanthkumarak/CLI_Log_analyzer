//! Type definitions for M365 log entries and analysis results

use chrono::{DateTime, Utc};
use serde::Deserialize;

/// A single log entry from M365 CSV export
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LogEntry {
    #[serde(alias = "timeGenerated")]
    pub time_generated: Option<String>,

    #[serde(alias = "userPrincipalName")]
    pub user_principal_name: Option<String>,

    #[serde(alias = "userId")]
    pub user_id: Option<String>,

    #[serde(alias = "clientAppUsed")]
    pub client_app_used: Option<String>,

    #[serde(alias = "userAgent")]
    pub user_agent: Option<String>,

    #[serde(alias = "iPAddress", alias = "ipAddress")]
    #[serde(rename = "IPAddress")]
    pub ip_address: Option<String>,

    #[serde(alias = "location")]
    pub location: Option<String>,

    #[serde(alias = "deviceDetail")]
    pub device_detail: Option<String>,

    #[serde(alias = "riskDetail")]
    pub risk_detail: Option<String>,

    #[serde(alias = "riskLevelAggregated")]
    pub risk_level_aggregated: Option<String>,

    #[serde(alias = "riskLevelDuringSignIn")]
    pub risk_level_during_sign_in: Option<String>,

    #[serde(alias = "riskState")]
    pub risk_state: Option<String>,

    #[serde(alias = "conditionalAccessStatus")]
    pub conditional_access_status: Option<String>,

    #[serde(alias = "appDisplayName")]
    pub app_display_name: Option<String>,

    #[serde(alias = "resourceDisplayName")]
    pub resource_display_name: Option<String>,

    #[serde(alias = "resultType")]
    pub result_type: Option<String>,

    #[serde(alias = "resultDescription")]
    pub result_description: Option<String>,

    #[serde(alias = "category")]
    pub category: Option<String>,
}

impl LogEntry {
    /// Get the user identifier (principal name or user ID)
    pub fn user(&self) -> &str {
        self.user_principal_name
            .as_deref()
            .or(self.user_id.as_deref())
            .unwrap_or("Unknown")
    }

    /// Get IP address or empty string
    pub fn ip(&self) -> &str {
        self.ip_address.as_deref().unwrap_or("")
    }

    /// Get location or empty string
    pub fn loc(&self) -> &str {
        self.location.as_deref().unwrap_or("")
    }

    /// Parse timestamp
    pub fn timestamp(&self) -> Option<DateTime<Utc>> {
        self.time_generated
            .as_ref()
            .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
            .map(|dt| dt.with_timezone(&Utc))
    }

    /// Check if this is a high-risk event
    pub fn is_high_risk(&self) -> bool {
        matches!(
            self.risk_level_aggregated.as_deref(),
            Some("High") | Some("high")
        ) || matches!(
            self.risk_level_during_sign_in.as_deref(),
            Some("High") | Some("high")
        )
    }

    /// Check if this is a medium-risk event
    pub fn is_medium_risk(&self) -> bool {
        matches!(
            self.risk_level_aggregated.as_deref(),
            Some("Medium") | Some("medium")
        ) || matches!(
            self.risk_level_during_sign_in.as_deref(),
            Some("Medium") | Some("medium")
        )
    }

    /// Check if this is a failed login
    pub fn is_failed(&self) -> bool {
        self.result_type
            .as_ref()
            .map(|r| r.to_lowercase().contains("fail"))
            .unwrap_or(false)
    }

    /// Check if blocked by conditional access
    pub fn is_ca_blocked(&self) -> bool {
        self.conditional_access_status
            .as_ref()
            .map(|s| s.to_lowercase().contains("block"))
            .unwrap_or(false)
    }
}

/// Severity levels for anomalies and insights
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }

    pub fn css_class(&self) -> &'static str {
        match self {
            Severity::Low => "severity-low",
            Severity::Medium => "severity-medium",
            Severity::High => "severity-high",
            Severity::Critical => "severity-critical",
        }
    }
}

/// A detected anomaly
#[derive(Debug, Clone)]
pub struct Anomaly {
    pub anomaly_type: String,
    pub severity: Severity,
    pub description: String,
    pub affected_count: usize,
    pub confidence: f64,
    pub recommendation: String,
}

/// A security insight
#[derive(Debug, Clone)]
pub struct SecurityInsight {
    pub category: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub affected_users: Vec<String>,
    pub recommendations: Vec<String>,
}

/// Statistics summary
#[derive(Debug, Clone, Default)]
pub struct Statistics {
    pub total_entries: usize,
    pub unique_users: usize,
    pub unique_ips: usize,
    pub unique_locations: usize,
    pub failed_logins: usize,
    pub successful_logins: usize,
    pub high_risk_events: usize,
    pub medium_risk_events: usize,
    pub ca_blocks: usize,
}

/// Top item with count
#[derive(Debug, Clone)]
pub struct TopItem {
    pub name: String,
    pub count: usize,
    pub extra: Option<String>,
}

/// Complete analysis results
#[derive(Debug, Clone)]
pub struct AnalysisResults {
    pub statistics: Statistics,
    pub anomalies: Vec<Anomaly>,
    pub insights: Vec<SecurityInsight>,
    pub top_users: Vec<TopItem>,
    pub top_ips: Vec<TopItem>,
    pub top_locations: Vec<TopItem>,
    pub time_range: (String, String),
    pub risk_distribution: Vec<(String, usize)>,
}
