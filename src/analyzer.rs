//! Analysis engine - anomaly detection and security insights

use crate::types::*;
use anyhow::Result;
use std::collections::{HashMap, HashSet};

/// Run full analysis on log entries
pub fn analyze(entries: &[LogEntry], threshold: f64) -> Result<AnalysisResults> {
    let statistics = calculate_statistics(entries);
    let anomalies = detect_anomalies(entries, threshold);
    let insights = generate_insights(entries);
    let top_users = get_top_users(entries, 10);
    let top_ips = get_top_ips(entries, 10);
    let top_locations = get_top_locations(entries, 10);
    let time_range = get_time_range(entries);
    let risk_distribution = get_risk_distribution(entries);

    Ok(AnalysisResults {
        statistics,
        anomalies,
        insights,
        top_users,
        top_ips,
        top_locations,
        time_range,
        risk_distribution,
    })
}

fn calculate_statistics(entries: &[LogEntry]) -> Statistics {
    let mut users = HashSet::new();
    let mut ips = HashSet::new();
    let mut locations = HashSet::new();
    let mut failed = 0;
    let mut success = 0;
    let mut high_risk = 0;
    let mut medium_risk = 0;
    let mut ca_blocks = 0;

    for e in entries {
        if !e.user().is_empty() {
            users.insert(e.user().to_string());
        }
        if !e.ip().is_empty() {
            ips.insert(e.ip().to_string());
        }
        if !e.loc().is_empty() {
            locations.insert(e.loc().to_string());
        }
        if e.is_failed() {
            failed += 1;
        } else {
            success += 1;
        }
        if e.is_high_risk() {
            high_risk += 1;
        }
        if e.is_medium_risk() {
            medium_risk += 1;
        }
        if e.is_ca_blocked() {
            ca_blocks += 1;
        }
    }

    Statistics {
        total_entries: entries.len(),
        unique_users: users.len(),
        unique_ips: ips.len(),
        unique_locations: locations.len(),
        failed_logins: failed,
        successful_logins: success,
        high_risk_events: high_risk,
        medium_risk_events: medium_risk,
        ca_blocks,
    }
}

fn detect_anomalies(entries: &[LogEntry], threshold: f64) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();

    // Detect suspicious IPs (high activity)
    anomalies.extend(detect_suspicious_ips(entries, threshold));

    // Detect failed login patterns
    anomalies.extend(detect_failed_logins(entries));

    // Detect unusual locations
    anomalies.extend(detect_unusual_locations(entries));

    anomalies
}

fn detect_suspicious_ips(entries: &[LogEntry], threshold: f64) -> Vec<Anomaly> {
    let mut ip_counts: HashMap<&str, usize> = HashMap::new();

    for e in entries {
        let ip = e.ip();
        if !ip.is_empty() {
            *ip_counts.entry(ip).or_default() += 1;
        }
    }

    let total = entries.len();
    let threshold_count = (total as f64 * threshold) as usize;

    ip_counts
        .into_iter()
        .filter(|(_, count)| *count > threshold_count)
        .map(|(ip, count)| Anomaly {
            anomaly_type: "Suspicious IP".to_string(),
            severity: if count > total / 4 {
                Severity::High
            } else {
                Severity::Medium
            },
            description: format!(
                "IP {} shows unusually high activity with {} events ({:.1}% of total)",
                ip,
                count,
                (count as f64 / total as f64) * 100.0
            ),
            affected_count: count,
            confidence: (count as f64 / total as f64).min(0.95),
            recommendation: "Investigate this IP address for potential security threats".to_string(),
        })
        .collect()
}

fn detect_failed_logins(entries: &[LogEntry]) -> Vec<Anomaly> {
    let mut user_failures: HashMap<&str, usize> = HashMap::new();

    for e in entries {
        if e.is_failed() {
            *user_failures.entry(e.user()).or_default() += 1;
        }
    }

    user_failures
        .into_iter()
        .filter(|(_, count)| *count >= 5)
        .map(|(user, count)| Anomaly {
            anomaly_type: "Failed Login Pattern".to_string(),
            severity: if count >= 20 {
                Severity::Critical
            } else if count >= 10 {
                Severity::High
            } else {
                Severity::Medium
            },
            description: format!("User {} has {} failed login attempts", user, count),
            affected_count: count,
            confidence: (count as f64 / 50.0).min(0.9),
            recommendation: "Investigate potential account compromise or credential issues".to_string(),
        })
        .collect()
}

fn detect_unusual_locations(entries: &[LogEntry]) -> Vec<Anomaly> {
    // Find users with multiple locations
    let mut user_locations: HashMap<&str, HashSet<&str>> = HashMap::new();

    for e in entries {
        let user = e.user();
        let loc = e.loc();
        if !user.is_empty() && !loc.is_empty() {
            user_locations.entry(user).or_default().insert(loc);
        }
    }

    user_locations
        .into_iter()
        .filter(|(_, locs)| locs.len() >= 3)
        .map(|(user, locs)| Anomaly {
            anomaly_type: "Multiple Locations".to_string(),
            severity: if locs.len() >= 5 {
                Severity::High
            } else {
                Severity::Medium
            },
            description: format!(
                "User {} accessed from {} different locations",
                user,
                locs.len()
            ),
            affected_count: locs.len(),
            confidence: 0.7,
            recommendation: "Verify if this user legitimately travels or if account is compromised"
                .to_string(),
        })
        .collect()
}

fn generate_insights(entries: &[LogEntry]) -> Vec<SecurityInsight> {
    let mut insights = Vec::new();

    // High-risk users insight
    let high_risk_users: HashSet<_> = entries
        .iter()
        .filter(|e| e.is_high_risk())
        .map(|e| e.user().to_string())
        .collect();

    if !high_risk_users.is_empty() {
        insights.push(SecurityInsight {
            category: "Threat Detection".to_string(),
            title: "High-Risk User Activity Detected".to_string(),
            description: format!(
                "{} users flagged with high risk level during sign-in",
                high_risk_users.len()
            ),
            severity: Severity::High,
            affected_users: high_risk_users.into_iter().take(10).collect(),
            recommendations: vec![
                "Review risk-based conditional access policies".to_string(),
                "Consider additional MFA requirements".to_string(),
                "Investigate specific risk factors for each user".to_string(),
            ],
        });
    }

    // CA blocks insight
    let blocked_users: HashSet<_> = entries
        .iter()
        .filter(|e| e.is_ca_blocked())
        .map(|e| e.user().to_string())
        .collect();

    if !blocked_users.is_empty() {
        insights.push(SecurityInsight {
            category: "Conditional Access".to_string(),
            title: "Users Blocked by Conditional Access".to_string(),
            description: format!(
                "{} users were blocked by conditional access policies",
                blocked_users.len()
            ),
            severity: Severity::Medium,
            affected_users: blocked_users.into_iter().take(10).collect(),
            recommendations: vec![
                "Review CA policy effectiveness".to_string(),
                "Consider if blocked users need exceptions".to_string(),
                "Monitor for repeated violations".to_string(),
            ],
        });
    }

    // Risk detail analysis
    let mut risk_details: HashMap<&str, usize> = HashMap::new();
    for e in entries {
        if let Some(detail) = e.risk_detail.as_deref() {
            if detail != "None" && !detail.is_empty() {
                *risk_details.entry(detail).or_default() += 1;
            }
        }
    }

    for (detail, count) in risk_details {
        if count >= 3 {
            insights.push(SecurityInsight {
                category: "Risk Analysis".to_string(),
                title: format!("Risk Factor: {}", detail),
                description: format!("{} events with '{}' risk indicator", count, detail),
                severity: if detail.to_lowercase().contains("malware") {
                    Severity::Critical
                } else if detail.to_lowercase().contains("anonymous") {
                    Severity::High
                } else {
                    Severity::Medium
                },
                affected_users: vec![],
                recommendations: vec![format!("Investigate {} risk events", detail)],
            });
        }
    }

    insights
}

fn get_top_users(entries: &[LogEntry], limit: usize) -> Vec<TopItem> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for e in entries {
        *counts.entry(e.user()).or_default() += 1;
    }

    let mut items: Vec<_> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1));

    items
        .into_iter()
        .take(limit)
        .map(|(name, count)| TopItem {
            name: name.to_string(),
            count,
            extra: None,
        })
        .collect()
}

fn get_top_ips(entries: &[LogEntry], limit: usize) -> Vec<TopItem> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let mut ip_locations: HashMap<&str, &str> = HashMap::new();

    for e in entries {
        let ip = e.ip();
        if !ip.is_empty() {
            *counts.entry(ip).or_default() += 1;
            if !e.loc().is_empty() {
                ip_locations.insert(ip, e.loc());
            }
        }
    }

    let mut items: Vec<_> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1));

    items
        .into_iter()
        .take(limit)
        .map(|(ip, count)| TopItem {
            name: ip.to_string(),
            count,
            extra: ip_locations.get(ip).map(|s| s.to_string()),
        })
        .collect()
}

fn get_top_locations(entries: &[LogEntry], limit: usize) -> Vec<TopItem> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for e in entries {
        let loc = e.loc();
        if !loc.is_empty() {
            *counts.entry(loc).or_default() += 1;
        }
    }

    let mut items: Vec<_> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1));

    items
        .into_iter()
        .take(limit)
        .map(|(name, count)| TopItem {
            name: name.to_string(),
            count,
            extra: None,
        })
        .collect()
}

fn get_time_range(entries: &[LogEntry]) -> (String, String) {
    let mut times: Vec<_> = entries.iter().filter_map(|e| e.timestamp()).collect();

    if times.is_empty() {
        return ("N/A".to_string(), "N/A".to_string());
    }

    times.sort();
    (
        times.first().unwrap().format("%Y-%m-%d %H:%M").to_string(),
        times.last().unwrap().format("%Y-%m-%d %H:%M").to_string(),
    )
}

fn get_risk_distribution(entries: &[LogEntry]) -> Vec<(String, usize)> {
    let mut dist: HashMap<String, usize> = HashMap::new();

    for e in entries {
        let level = e
            .risk_level_aggregated
            .as_deref()
            .or(e.risk_level_during_sign_in.as_deref())
            .unwrap_or("None");
        *dist.entry(level.to_string()).or_default() += 1;
    }

    let mut items: Vec<_> = dist.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1));
    items
}
