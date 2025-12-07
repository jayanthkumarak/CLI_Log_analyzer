//! Type definitions for M365 log entries and analysis results

use chrono::{DateTime, Utc};
use serde::Deserialize;

/// A single log entry from M365 Sign-in Logs (CSV export)
/// Supports both API exports and Azure Portal exports
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SignInEntry {
    // Time field - API: TimeGenerated, Portal: Date (UTC)
    #[serde(alias = "timeGenerated", alias = "Date (UTC)")]
    pub time_generated: Option<String>,

    // User field - API: UserPrincipalName, Portal: Username (User is a different column)
    #[serde(alias = "userPrincipalName", alias = "Username")]
    pub user_principal_name: Option<String>,

    // User ID
    #[serde(alias = "userId", alias = "User ID")]
    pub user_id: Option<String>,

    // Client app
    #[serde(alias = "clientAppUsed", alias = "Client app")]
    pub client_app_used: Option<String>,

    // User agent
    #[serde(alias = "userAgent", alias = "User agent")]
    pub user_agent: Option<String>,

    // IP Address - API: IPAddress, Portal: IP address
    #[serde(alias = "iPAddress", alias = "ipAddress", alias = "IP address")]
    #[serde(rename = "IPAddress")]
    pub ip_address: Option<String>,

    // Location
    #[serde(alias = "location")]
    pub location: Option<String>,

    // Device detail
    #[serde(alias = "deviceDetail", alias = "Device ID")]
    pub device_detail: Option<String>,

    // Risk fields (not in portal exports usually)
    #[serde(alias = "riskDetail")]
    pub risk_detail: Option<String>,

    #[serde(alias = "riskLevelAggregated")]
    pub risk_level_aggregated: Option<String>,

    #[serde(alias = "riskLevelDuringSignIn")]
    pub risk_level_during_sign_in: Option<String>,

    #[serde(alias = "riskState")]
    pub risk_state: Option<String>,

    // Conditional access
    #[serde(alias = "conditionalAccessStatus", alias = "Conditional Access")]
    pub conditional_access_status: Option<String>,

    // App display name - API: AppDisplayName, Portal: Application
    #[serde(alias = "appDisplayName", alias = "Application")]
    pub app_display_name: Option<String>,

    // Resource - API: ResourceDisplayName, Portal: Resource  
    #[serde(alias = "resourceDisplayName", alias = "Resource")]
    pub resource_display_name: Option<String>,

    // Result type - API: ResultType, Portal: Sign-in error code or Status
    #[serde(alias = "resultType", alias = "Sign-in error code")]
    pub result_type: Option<String>,

    // Result description - API: ResultDescription, Portal: Failure reason (Status is separate)
    #[serde(alias = "resultDescription", alias = "Failure reason")]
    pub result_description: Option<String>,

    #[serde(alias = "category")]
    pub category: Option<String>,
}

impl SignInEntry {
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

    /// Check if this sign-in was successful (result_type == "0")
    /// Azure AD uses "0" for success, any other code indicates failure
    pub fn is_success(&self) -> bool {
        self.result_type.as_deref() == Some("0")
    }

    /// Check if this is a failed login (any result that is NOT "0")
    /// Azure AD uses "0" for success, any other code indicates failure
    pub fn is_failed(&self) -> bool {
        self.result_type.as_ref()
            .map(|r| r != "0")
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

/// A single log entry from M365 Unified Audit Logs (CSV export)
/// Supports both Unified Audit Log API and Azure AD Audit portal exports
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AuditLogEntry {
    // Timestamp - API: CreationTime, Portal: Date (UTC)
    #[serde(alias = "CreationTime", alias = "Date (UTC)")]
    pub creation_time: Option<String>,

    // Operation - API: Operation, Portal: Activity
    #[serde(alias = "Operation", alias = "Activity")]
    pub operation: Option<String>,

    // Workload/Service - API: Workload, Portal: Service
    #[serde(alias = "Workload", alias = "Service")]
    pub workload: Option<String>,

    #[serde(alias = "ObjectId")]
    pub object_id: Option<String>,

    // User - API: UserId, Portal: ActorUserPrincipalName
    #[serde(alias = "UserId", alias = "ActorUserPrincipalName")]
    pub user_id: Option<String>,

    // IP - API: ClientIP, Portal: IPAddress
    #[serde(alias = "ClientIP", alias = "IPAddress")]
    pub client_ip: Option<String>,

    // Result - API: ResultStatus, Portal: Result
    #[serde(alias = "ResultStatus", alias = "Result")]
    pub result_status: Option<String>,

    #[serde(alias = "Parameters")]
    pub parameters: Option<String>, // Often JSON array in string format

    #[serde(alias = "ExtendedProperties")]
    pub extended_properties: Option<String>,

    // User Agent
    #[serde(alias = "UserAgent", alias = "User Agent")]
    pub user_agent: Option<String>,
    
    // Category (Portal only)
    #[serde(alias = "Category")]
    pub category: Option<String>,
}

impl AuditLogEntry {
    pub fn timestamp(&self) -> Option<DateTime<Utc>> {
        self.creation_time
            .as_ref()
            .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
            .map(|dt| dt.with_timezone(&Utc))
    }

    pub fn user(&self) -> &str {
        self.user_id.as_deref().unwrap_or("Unknown")
    }

    pub fn ip(&self) -> &str {
        self.client_ip.as_deref().unwrap_or("")
    }
}

/// A single log entry from Microsoft Defender for Endpoint (MDE)
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DefenderEntry {
    #[serde(alias = "Event Time")]
    pub event_time: Option<String>,

    #[serde(alias = "Machine Id")]
    pub machine_id: Option<String>,

    #[serde(alias = "Computer Name")]
    pub computer_name: Option<String>,

    #[serde(alias = "Action Type")]
    pub action_type: Option<String>,

    #[serde(alias = "Alert Ids")]
    pub alert_ids: Option<String>,

    #[serde(alias = "Categories")]
    pub categories: Option<String>,

    #[serde(alias = "Severities")]
    pub severities: Option<String>,
    
    #[serde(alias = "Remote IP")]
    pub remote_ip: Option<String>,
}

impl DefenderEntry {
    pub fn timestamp(&self) -> Option<DateTime<Utc>> {
        self.event_time
            .as_ref()
            .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
            .map(|dt| dt.with_timezone(&Utc))
    }
}

/// Container for all log data
#[derive(Debug, Default)]
pub struct LogDataSet {
    pub sign_ins: Vec<SignInEntry>,
    pub audit_logs: Vec<AuditLogEntry>,
    pub defender_logs: Vec<DefenderEntry>,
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
    pub affected_user: String,
    pub affected_ip: String,
    pub location: String,
    pub detail: String,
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
#[derive(Debug, Default, Clone)]
pub struct Statistics {
    pub total_signins: usize,
    pub total_audit_logs: usize,
    pub total_defender_logs: usize,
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

/// A reconstructed user session
#[derive(Debug, Clone)]
pub struct UserSession {
    pub user: String,
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub sign_in: SignInEntry,
    pub activities: Vec<AuditLogEntry>,
    pub risk_score: f64,
    pub anomalies: Vec<Anomaly>,
}

/// Behavioral profile for a user
#[derive(Debug, Clone, Default)]
pub struct BehavioralProfile {
    pub user: String,
    pub risk_score: f64,
    pub rare_events: Vec<String>,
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
    pub sessions: Vec<UserSession>,
    pub user_profiles: Vec<BehavioralProfile>,
}
