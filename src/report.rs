//! HTML report generation - embeds CSS for self-contained output

use crate::types::*;
use anyhow::Result;
use std::fs::File;
use std::io::Write;
use std::path::Path;

const CSS: &str = r#"
:root {
    --bg-dark: #0f172a;
    --bg-card: #1e293b;
    --text-primary: #f8fafc;
    --text-secondary: #94a3b8;
    --accent: #3b82f6;
    --success: #22c55e;
    --warning: #f59e0b;
    --danger: #ef4444;
    --critical: #dc2626;
}

* { box-sizing: border-box; margin: 0; padding: 0; }

body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg-dark);
    color: var(--text-primary);
    line-height: 1.6;
    padding: 2rem;
}

.container { max-width: 1200px; margin: 0 auto; }

h1 { font-size: 2rem; margin-bottom: 0.5rem; }
h2 { font-size: 1.5rem; margin-bottom: 1rem; color: var(--accent); }
h3 { font-size: 1.1rem; margin-bottom: 0.5rem; }

.subtitle { color: var(--text-secondary); margin-bottom: 2rem; }

.card {
    background: var(--bg-card);
    border-radius: 12px;
    padding: 1.5rem;
    margin-bottom: 1.5rem;
}

.grid { display: grid; gap: 1rem; }
.grid-4 { grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); }
.grid-2 { grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); }

.stat-card {
    background: var(--bg-card);
    border-radius: 12px;
    padding: 1.25rem;
    text-align: center;
}
.stat-value { font-size: 2rem; font-weight: 700; }
.stat-label { color: var(--text-secondary); font-size: 0.875rem; }

.stat-users .stat-value { color: var(--accent); }
.stat-ips .stat-value { color: var(--success); }
.stat-locations .stat-value { color: #a855f7; }
.stat-failed .stat-value { color: var(--danger); }
.stat-risk .stat-value { color: var(--warning); }

.badge {
    display: inline-block;
    padding: 0.25rem 0.75rem;
    border-radius: 9999px;
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
}

.severity-low { background: #166534; color: #bbf7d0; }
.severity-medium { background: #854d0e; color: #fef08a; }
.severity-high { background: #991b1b; color: #fecaca; }
.severity-critical { background: #7f1d1d; color: #fca5a5; }

.anomaly, .insight {
    border-left: 4px solid var(--accent);
    padding: 1rem;
    margin-bottom: 1rem;
    background: rgba(59, 130, 246, 0.1);
    border-radius: 0 8px 8px 0;
}

.anomaly.severity-high, .insight.severity-high { border-color: var(--danger); background: rgba(239, 68, 68, 0.1); }
.anomaly.severity-critical, .insight.severity-critical { border-color: var(--critical); background: rgba(220, 38, 38, 0.1); }
.anomaly.severity-medium, .insight.severity-medium { border-color: var(--warning); background: rgba(245, 158, 11, 0.1); }

.top-list { list-style: none; }
.top-list li {
    display: flex;
    justify-content: space-between;
    padding: 0.5rem 0;
    border-bottom: 1px solid rgba(148, 163, 184, 0.1);
}
.top-list li:last-child { border-bottom: none; }
.top-list .count { color: var(--text-secondary); }

.recommendations { margin-top: 0.75rem; padding-left: 1.5rem; }
.recommendations li { color: var(--text-secondary); margin: 0.25rem 0; }

.section-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 1rem;
}

.count-badge {
    background: var(--accent);
    color: white;
    padding: 0.25rem 0.75rem;
    border-radius: 9999px;
    font-size: 0.875rem;
}

.empty-state {
    text-align: center;
    padding: 2rem;
    color: var(--text-secondary);
}

.risk-bar {
    display: flex;
    gap: 0.5rem;
    margin-top: 1rem;
}
.risk-segment {
    padding: 0.5rem 1rem;
    border-radius: 8px;
    text-align: center;
    font-size: 0.875rem;
}

footer {
    text-align: center;
    margin-top: 3rem;
    color: var(--text-secondary);
    font-size: 0.875rem;
}

@media print {
    body { background: white; color: black; }
    .card { border: 1px solid #ddd; }
}
"#;

/// Generate an HTML report from analysis results
pub fn generate_html(results: &AnalysisResults, output_path: &Path, case_id: &str, source_files: &[String]) -> Result<()> {
    let mut file = File::create(output_path)?;

    write!(file, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")?;
    write!(file, "<meta charset=\"UTF-8\">\n")?;
    write!(file, "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")?;
    write!(file, "<title>M365 Security Report</title>\n")?;
    write!(file, "<style>{}</style>\n", CSS)?;
    write!(file, "</head>\n<body>\n<div class=\"container\">\n")?;

    // Header
    write!(file, "<h1>🛡️ M365 Security Report</h1>\n")?;
    write!(file, "<p style=\"color:var(--accent);font-weight:600;margin-bottom:0.5rem\">Case: {}</p>\n", case_id)?;
    write!(file, "<p style=\"color:var(--text-secondary);font-size:0.9rem;margin-bottom:0.5rem\">Source Files: {}</p>\n", source_files.join(", "))?;
    write!(
        file,
        "<p class=\"subtitle\">{} Sign-ins • {} Audit Logs • {} Endpoint Logs • {} to {}</p>\n",
        results.statistics.total_signins, 
        results.statistics.total_audit_logs, 
        results.statistics.total_defender_logs,
        results.time_range.0, 
        results.time_range.1
    )?;

    // Statistics Grid
    write!(file, "<div class=\"grid grid-4\">\n")?;
    write_stat(&mut file, "Unique Users", results.statistics.unique_users, "stat-users")?;
    write_stat(&mut file, "Unique IPs", results.statistics.unique_ips, "stat-ips")?;
    write_stat(&mut file, "Locations", results.statistics.unique_locations, "stat-locations")?;
    write_stat(&mut file, "Failed Logins", results.statistics.failed_logins, "stat-failed")?;
    write_stat(&mut file, "High Risk", results.statistics.high_risk_events, "stat-risk")?;
    write_stat(&mut file, "Medium Risk", results.statistics.medium_risk_events, "stat-risk")?;
    write_stat(&mut file, "CA Blocks", results.statistics.ca_blocks, "stat-failed")?;
    write_stat(&mut file, "Successful Sign-ins", results.statistics.successful_logins, "stat-ips")?;
    write!(file, "</div>\n")?;

    // === EXECUTIVE SUMMARY - THE STORY ===
    write!(file, "<div class=\"card\" style=\"border-left:4px solid var(--accent);\">\n")?;
    write!(file, "<h2>📋 Executive Summary</h2>\n")?;
    
    // Count anomalies by severity
    let critical_count = results.anomalies.iter().filter(|a| matches!(a.severity, Severity::Critical)).count();
    let high_count = results.anomalies.iter().filter(|a| matches!(a.severity, Severity::High)).count();
    let medium_count = results.anomalies.iter().filter(|a| matches!(a.severity, Severity::Medium)).count();
    
    // Generate threat assessment
    let threat_level = if critical_count > 0 {
        ("🔴 CRITICAL", "var(--critical)", "Immediate action required. Active compromise indicators detected.")
    } else if high_count > 0 {
        ("🟠 HIGH", "var(--danger)", "Significant security events detected requiring urgent investigation.")
    } else if medium_count > 0 {
        ("🟡 MEDIUM", "var(--warning)", "Security anomalies detected. Review recommended.")
    } else {
        ("🟢 LOW", "var(--success)", "No significant security threats detected in this dataset.")
    };
    
    write!(file, "<div style=\"background:{}22;border:1px solid {};border-radius:8px;padding:1rem;margin-bottom:1rem;\">\n", threat_level.1, threat_level.1)?;
    write!(file, "<span style=\"font-size:1.25rem;font-weight:700;color:{}\">{}</span>\n", threat_level.1, threat_level.0)?;
    write!(file, "<p style=\"margin-top:0.5rem;color:var(--text-secondary)\">{}</p>\n", threat_level.2)?;
    write!(file, "</div>\n")?;
    
    // The Narrative Story
    write!(file, "<h3 style=\"margin-top:1rem;margin-bottom:0.5rem\">🔍 What We Found</h3>\n")?;
    write!(file, "<div style=\"line-height:1.8;color:var(--text-primary)\">\n")?;
    
    if results.anomalies.is_empty() {
        write!(file, "<p>Analysis of {} sign-in events and {} audit logs revealed no significant security anomalies. \
            The environment appears to be operating within normal parameters.</p>\n",
            results.statistics.total_signins, results.statistics.total_audit_logs)?;
    } else {
        // Group anomalies by type for narrative
        let mut attack_types: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        let mut threat_ips: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        let mut affected_users: std::collections::HashSet<&str> = std::collections::HashSet::new();
        
        for a in &results.anomalies {
            // Categorize attack types
            let category = if a.anomaly_type.contains("Password Spray") { "Password Spray Attacks" }
                else if a.anomaly_type.contains("Credential Stuffing") { "Credential Stuffing" }
                else if a.anomaly_type.contains("Legacy Auth") || a.anomaly_type.contains("ROPC") { "Legacy Auth Abuse" }
                else if a.anomaly_type.contains("Impossible Travel") { "Impossible Travel" }
                else if a.anomaly_type.contains("MFA") { "MFA Attacks" }
                else if a.anomaly_type.contains("Token Theft") || a.anomaly_type.contains("AiTM") { "Token Theft / AiTM" }
                else if a.anomaly_type.contains("BEC") || a.anomaly_type.contains("Inbox") { "Business Email Compromise" }
                else if a.anomaly_type.contains("OAuth") || a.anomaly_type.contains("Consent") { "OAuth Abuse" }
                else if a.anomaly_type.contains("Privilege") || a.anomaly_type.contains("Role") { "Privilege Escalation" }
                else { "Other Suspicious Activity" };
            *attack_types.entry(category).or_insert(0) += 1;
            
            if !a.affected_ip.is_empty() {
                *threat_ips.entry(a.affected_ip.as_str()).or_insert(0) += 1;
            }
            if !a.affected_user.is_empty() && a.affected_user != "Unknown" {
                affected_users.insert(a.affected_user.as_str());
            }
        }
        
        // Build narrative
        write!(file, "<p>Analysis of <strong>{} sign-in events</strong> and <strong>{} audit logs</strong> \
            revealed <strong style=\"color:var(--danger)\">{} security anomalies</strong> \
            ({} critical, {} high, {} medium).</p>\n",
            results.statistics.total_signins, results.statistics.total_audit_logs,
            results.anomalies.len(), critical_count, high_count, medium_count)?;
        
        // Attack types detected
        if !attack_types.is_empty() {
            let mut sorted_attacks: Vec<_> = attack_types.iter().collect();
            sorted_attacks.sort_by(|a, b| b.1.cmp(a.1));
            
            write!(file, "<p style=\"margin-top:0.75rem\"><strong>Attack Patterns Detected:</strong></p>\n")?;
            write!(file, "<ul style=\"margin-left:1.5rem;margin-top:0.25rem\">\n")?;
            for (attack_type, count) in sorted_attacks.iter().take(5) {
                write!(file, "<li><strong>{}</strong> — {} incident(s)</li>\n", attack_type, count)?;
            }
            write!(file, "</ul>\n")?;
        }
        
        // Top threat IPs
        if !threat_ips.is_empty() {
            let mut sorted_ips: Vec<_> = threat_ips.iter().collect();
            sorted_ips.sort_by(|a, b| b.1.cmp(a.1));
            
            write!(file, "<p style=\"margin-top:0.75rem\"><strong>Top Threat Sources:</strong></p>\n")?;
            write!(file, "<ul style=\"margin-left:1.5rem;margin-top:0.25rem\">\n")?;
            for (ip, count) in sorted_ips.iter().take(3) {
                if !ip.is_empty() {
                    write!(file, "<li><code>{}</code> — {} alert(s)</li>\n", ip, count)?;
                }
            }
            write!(file, "</ul>\n")?;
        }
        
        // Affected users summary
        if !affected_users.is_empty() {
            write!(file, "<p style=\"margin-top:0.75rem\"><strong>{} user(s) potentially affected</strong>", affected_users.len())?;
            if affected_users.len() <= 5 {
                let users: Vec<_> = affected_users.iter().take(5).collect();
                write!(file, ": {}", users.iter().map(|u| format!("<code>{}</code>", u)).collect::<Vec<_>>().join(", "))?;
            }
            write!(file, "</p>\n")?;
        }
    }
    write!(file, "</div>\n")?;
    
    // Prioritized Actions
    if !results.anomalies.is_empty() {
        write!(file, "<h3 style=\"margin-top:1.25rem;margin-bottom:0.5rem\">🚨 Priority Actions</h3>\n")?;
        write!(file, "<ol style=\"margin-left:1.5rem;line-height:1.8\">\n")?;
        
        // Generate prioritized recommendations based on what was found
        let mut actions_added = std::collections::HashSet::new();
        for a in results.anomalies.iter().filter(|a| matches!(a.severity, Severity::Critical | Severity::High)).take(5) {
            let action = &a.recommendation;
            if !actions_added.contains(action) && !action.is_empty() {
                write!(file, "<li>{}</li>\n", action)?;
                actions_added.insert(action.clone());
            }
        }
        if actions_added.is_empty() {
            write!(file, "<li>Review the anomalies below and investigate suspicious activity.</li>\n")?;
        }
        write!(file, "</ol>\n")?;
    }
    
    write!(file, "</div>\n")?;

    // Anomalies Section - GROUPED BY THEME
    write!(file, "<div class=\"card\">\n")?;
    write!(file, "<div class=\"section-header\">\n")?;
    write!(file, "<h2>⚠️ Detected Anomalies</h2>\n")?;
    write!(file, "<span class=\"count-badge\">{}</span>\n", results.anomalies.len())?;
    write!(file, "</div>\n")?;

    if results.anomalies.is_empty() {
        write!(file, "<div class=\"empty-state\">✅ No anomalies detected</div>\n")?;
    } else {
        // Group anomalies by attack type/theme
        let mut grouped: std::collections::HashMap<String, Vec<&Anomaly>> = std::collections::HashMap::new();
        
        for a in &results.anomalies {
            let category = if a.anomaly_type.contains("Password Spray") { "🔓 Password Spray Attacks" }
                else if a.anomaly_type.contains("Credential Stuffing") { "🔑 Credential Stuffing" }
                else if a.anomaly_type.contains("Legacy Auth") || a.anomaly_type.contains("ROPC") { "📟 Legacy Authentication Abuse" }
                else if a.anomaly_type.contains("Impossible Travel") { "✈️ Impossible Travel" }
                else if a.anomaly_type.contains("MFA") { "📱 MFA Attacks" }
                else if a.anomaly_type.contains("Token Theft") || a.anomaly_type.contains("AiTM") { "🎭 Token Theft / AiTM" }
                else if a.anomaly_type.contains("BEC") || a.anomaly_type.contains("Inbox") { "📧 Business Email Compromise" }
                else if a.anomaly_type.contains("OAuth") || a.anomaly_type.contains("Consent") { "🔗 OAuth / Consent Abuse" }
                else if a.anomaly_type.contains("Privilege") || a.anomaly_type.contains("Role") { "👑 Privilege Escalation" }
                else if a.anomaly_type.contains("Ransomware") || a.anomaly_type.contains("Deletion") { "💀 Ransomware / Destructive" }
                else if a.anomaly_type.contains("Dormant") { "👻 Dormant Account Activation" }
                else if a.anomaly_type.contains("MDE") || a.anomaly_type.contains("Defender") { "🛡️ Endpoint Threats (Defender)" }
                else if a.anomaly_type.contains("Suspicious") { "🔍 Suspicious Activity" }
                else { "⚡ Other Detections" };
            grouped.entry(category.to_string()).or_default().push(a);
        }
        
        // Sort groups by highest severity first, then by count
        let mut sorted_groups: Vec<_> = grouped.into_iter().collect();
        sorted_groups.sort_by(|a, b| {
            // First by highest severity in group
            let max_sev = |items: &[&Anomaly]| items.iter().map(|a| match a.severity {
                Severity::Critical => 0, Severity::High => 1, Severity::Medium => 2, Severity::Low => 3
            }).min().unwrap_or(4);
            let sev_cmp = max_sev(&a.1).cmp(&max_sev(&b.1));
            if sev_cmp != std::cmp::Ordering::Equal { return sev_cmp; }
            // Then by count
            b.1.len().cmp(&a.1.len())
        });
        
        // Render grouped anomalies
        for (category, anomalies) in sorted_groups {
            let critical_count = anomalies.iter().filter(|a| matches!(a.severity, Severity::Critical)).count();
            let high_count = anomalies.iter().filter(|a| matches!(a.severity, Severity::High)).count();
            let medium_count = anomalies.iter().filter(|a| matches!(a.severity, Severity::Medium)).count();
            
            // Determine group severity color
            let group_color = if critical_count > 0 { "var(--critical)" }
                else if high_count > 0 { "var(--danger)" }
                else if medium_count > 0 { "var(--warning)" }
                else { "var(--text-secondary)" };
            
            write!(file, "<div style=\"margin-bottom:1.5rem;border-left:4px solid {};padding-left:1rem;\">\n", group_color)?;
            
            // Category header with count
            write!(file, "<div style=\"display:flex;justify-content:space-between;align-items:center;margin-bottom:0.75rem;\">\n")?;
            write!(file, "<h3 style=\"margin:0;font-size:1.1rem;\">{}</h3>\n", category)?;
            write!(file, "<div style=\"display:flex;gap:0.5rem;\">\n")?;
            if critical_count > 0 { write!(file, "<span class=\"badge severity-critical\">{} Critical</span>\n", critical_count)?; }
            if high_count > 0 { write!(file, "<span class=\"badge severity-high\">{} High</span>\n", high_count)?; }
            if medium_count > 0 { write!(file, "<span class=\"badge severity-medium\">{} Medium</span>\n", medium_count)?; }
            write!(file, "</div>\n")?;
            write!(file, "</div>\n")?;
            
            // Summary line
            let total_affected: usize = anomalies.iter().map(|a| a.affected_count).sum();
            let unique_ips: std::collections::HashSet<_> = anomalies.iter()
                .filter(|a| !a.affected_ip.is_empty())
                .map(|a| a.affected_ip.as_str())
                .collect();
            let unique_users: std::collections::HashSet<_> = anomalies.iter()
                .filter(|a| !a.affected_user.is_empty() && a.affected_user != "Unknown")
                .map(|a| a.affected_user.as_str())
                .collect();
            
            write!(file, "<p style=\"color:var(--text-secondary);font-size:0.9rem;margin-bottom:0.75rem;\">")?;
            write!(file, "<strong>{}</strong> incident(s)", anomalies.len())?;
            if total_affected > anomalies.len() { write!(file, " • {} total events", total_affected)?; }
            if !unique_ips.is_empty() { write!(file, " • {} source IP(s)", unique_ips.len())?; }
            if !unique_users.is_empty() { write!(file, " • {} user(s) affected", unique_users.len())?; }
            write!(file, "</p>\n")?;
            
            // Show top IPs for this category
            if !unique_ips.is_empty() && unique_ips.len() <= 5 {
                let ips: Vec<_> = unique_ips.iter().take(5).collect();
                write!(file, "<p style=\"font-size:0.85rem;margin-bottom:0.5rem;\">IPs: {}</p>\n", 
                    ips.iter().map(|ip| format!("<code>{}</code>", ip)).collect::<Vec<_>>().join(", "))?;
            }
            
            // Recommendation (from first high-severity item)
            if let Some(top_rec) = anomalies.iter()
                .filter(|a| matches!(a.severity, Severity::Critical | Severity::High))
                .next()
                .or_else(|| anomalies.first()) {
                write!(file, "<p style=\"color:var(--text-secondary);font-size:0.875rem;\">💡 {}</p>\n", top_rec.recommendation)?;
            }
            
            // Collapsible details - only show if there are individual items worth showing
            let show_details = anomalies.iter().any(|a| matches!(a.severity, Severity::Critical | Severity::High));
            if show_details && anomalies.len() > 0 {
                write!(file, "<details style=\"margin-top:0.75rem;\">\n")?;
                write!(file, "<summary style=\"cursor:pointer;color:var(--accent);font-size:0.9rem;\">View {} detailed alert(s)</summary>\n", 
                    anomalies.iter().filter(|a| matches!(a.severity, Severity::Critical | Severity::High)).count().max(anomalies.len().min(3)))?;
                write!(file, "<div style=\"margin-top:0.5rem;padding-left:0.5rem;border-left:2px solid var(--bg-card);\">\n")?;
                
                // Show only critical/high alerts, or top 3 if none
                let critical_high: Vec<_> = anomalies.iter()
                    .filter(|a| matches!(a.severity, Severity::Critical | Severity::High))
                    .take(5)
                    .collect();
                let items_to_show: Vec<_> = if critical_high.is_empty() { 
                    anomalies.iter().take(3).collect() 
                } else { critical_high };
                let items_count = items_to_show.len();
                
                for a in &items_to_show {
                    write!(file, "<div style=\"margin-bottom:0.75rem;padding:0.5rem;background:var(--bg-dark);border-radius:4px;\">\n")?;
                    write!(file, "<div style=\"display:flex;justify-content:space-between;align-items:center;\">\n")?;
                    write!(file, "<span style=\"font-weight:600;font-size:0.9rem;\">{}</span>\n", a.anomaly_type)?;
                    write!(file, "<span class=\"badge {}\">{}</span>\n", a.severity.css_class(), a.severity.as_str())?;
                    write!(file, "</div>\n")?;
                    write!(file, "<p style=\"font-size:0.85rem;color:var(--text-secondary);margin-top:0.25rem;\">{}</p>\n", a.description)?;
                    if !a.affected_user.is_empty() && a.affected_user != "Unknown" {
                        write!(file, "<p style=\"font-size:0.8rem;color:var(--text-secondary);\">User: <code>{}</code></p>\n", a.affected_user)?;
                    }
                    write!(file, "</div>\n")?;
                }
                
                if anomalies.len() > items_count {
                    write!(file, "<p style=\"font-size:0.85rem;color:var(--text-secondary);font-style:italic;\">...and {} more similar alert(s)</p>\n", 
                        anomalies.len() - items_count)?;
                }
                write!(file, "</div>\n")?;
                write!(file, "</details>\n")?;
            }
            
            write!(file, "</div>\n")?;
        }
    }
    write!(file, "</div>\n")?;

    // --- NEW: Endpoint Security (Defender) ---
    if results.statistics.total_defender_logs > 0 {
        write!(file, "<div class=\"card\">\n")?;
        write!(file, "<div class=\"section-header\">\n")?;
        write!(file, "<h2>🛡️ Endpoint Security (Defender)</h2>\n")?;
        write!(file, "</div>\n")?;
        
        let mde_anomalies: Vec<_> = results.anomalies.iter().filter(|a| a.anomaly_type.starts_with("MDE:")).collect();
        let high_sev_mde = mde_anomalies.iter().filter(|a| matches!(a.severity, Severity::High | Severity::Critical)).count();
        
        write!(file, "<div class=\"grid grid-4\">\n")?;
        write_stat(&mut file, "Analyzed Events", results.statistics.total_defender_logs, "stat-ips")?;
        write_stat(&mut file, "Detected Threats", mde_anomalies.len(), "stat-failed")?;
        write_stat(&mut file, "Critical/High Alerts", high_sev_mde, "stat-risk")?;
        write!(file, "</div>\n")?;
        
        write!(file, "</div>\n")?;
    }

    // --- NEW: High Risk Entities Table ---
    write!(file, "<div class=\"card\">\n")?;
    write!(file, "<div class=\"section-header\">\n")?;
    write!(file, "<h2>🎯 Priority Targets (Entity Risk)</h2>\n")?;
    write!(file, "</div>\n")?;
    
    write!(file, "<table style=\"width:100%;border-collapse:collapse;text-align:left;font-size:0.9rem;\">\n")?;
    write!(file, "<thead><tr style=\"border-bottom:1px solid #334155;color:var(--text-secondary)\"><th style=\"padding:0.5rem\">User</th><th style=\"padding:0.5rem\">Risk Score</th><th style=\"padding:0.5rem\">Rare Events / Anomalies</th></tr></thead>\n")?;
    write!(file, "<tbody>\n")?;
    
    for profile in &results.user_profiles {
        if profile.risk_score > 0.0 {
            let score_color = if profile.risk_score > 50.0 { "#ef4444" } else if profile.risk_score > 20.0 { "#f59e0b" } else { "#22c55e" };
            write!(file, "<tr style=\"border-bottom:1px solid #334155;\">\n")?;
            write!(file, "<td style=\"padding:0.5rem;font-weight:600\">{}</td>\n", profile.user)?;
            write!(file, "<td style=\"padding:0.5rem;color:{}\">{:.1}</td>\n", score_color, profile.risk_score)?;
            write!(file, "<td style=\"padding:0.5rem;color:var(--text-secondary)\">{}</td>\n", profile.rare_events.join(", "))?;
            write!(file, "</tr>\n")?;
        }
    }
    write!(file, "</tbody></table>\n")?;
    write!(file, "</div>\n")?;


    // --- NEW: High Risk Session Timeline ---
    write!(file, "<div class=\"card\">\n")?;
    write!(file, "<div class=\"section-header\">\n")?;
    write!(file, "<h2>🎞️ Attack Story (Session Timeline)</h2>\n")?;
    write!(file, "</div>\n")?;
    
    for session in &results.sessions {
        if session.risk_score > 30.0 { // Only show interesting sessions
            write!(file, "<div style=\"margin-bottom:1.5rem;padding:1rem;background:rgba(15, 23, 42, 0.5);border-radius:8px;border-left:4px solid #ef4444\">\n")?;
            write!(file, "<div style=\"display:flex;justify-content:space-between;margin-bottom:0.5rem\">\n")?;
            write!(file, "<span style=\"font-weight:bold;color:var(--accent)\">{}</span>\n", session.user)?;
            write!(file, "<span style=\"color:#94a3b8;font-size:0.85rem\">{} - {} (Risk: {:.0})</span>\n", session.start_time.format("%H:%M:%S"), session.end_time.format("%H:%M:%S"), session.risk_score)?;
            write!(file, "</div>\n")?;
            
            // Sign-in Event
            write!(file, "<div style=\"font-size:0.9rem;margin-bottom:0.5rem\">🔑 <span style=\"color:#fff\">Sign-in</span> from <span style=\"color:#dadada\">{} ({})</span> using <span style=\"color:#dadada\">{}</span></div>\n", 
                session.sign_in.ip().to_string(), 
                session.sign_in.loc().to_string(), 
                session.sign_in.user_agent.as_deref().unwrap_or("Unknown"))?;
            
            // Activities
            if !session.activities.is_empty() {
                write!(file, "<div style=\"margin-left:1rem;padding-left:1rem;border-left:1px dashed #334155\">\n")?;
                for activity in &session.activities {
                    let op = activity.operation.as_deref().unwrap_or("Unknown");
                    let icon = match op {
                        o if o.contains("InboxRule") => "📨",
                        o if o.contains("File") => "📂",
                        o if o.contains("Consent") => "⚠️",
                        o if o.contains("Role") => "👑",
                        _ => "🔹"
                    };
                    write!(file, "<div style=\"font-size:0.85rem;margin-bottom:0.25rem;color:#94a3b8\">{} <span style=\"color:#e2e8f0\">{}</span> <span style=\"font-size:0.8rem\">{}</span></div>\n", icon, op, activity.parameters.as_deref().unwrap_or(""))?;
                }
                write!(file, "</div>\n")?;
            }
             write!(file, "</div>\n")?;
        }
    }
    write!(file, "</div>\n")?;

    // Security Insights Section
    write!(file, "<div class=\"card\">\n")?;
    write!(file, "<div class=\"section-header\">\n")?;
    write!(file, "<h2>🔍 Security Insights</h2>\n")?;
    write!(file, "<span class=\"count-badge\">{}</span>\n", results.insights.len())?;
    write!(file, "</div>\n")?;

    if results.insights.is_empty() {
        write!(file, "<div class=\"empty-state\">✅ No security issues found</div>\n")?;
    } else {
        for insight in &results.insights {
            write!(
                file,
                "<div class=\"insight {}\">\n",
                insight.severity.css_class()
            )?;
            write!(
                file,
                "<div style=\"display:flex;justify-content:space-between;align-items:center\">\n"
            )?;
            write!(file, "<h3>{}</h3>\n", insight.title)?;
            write!(
                file,
                "<span class=\"badge {}\">{}</span>\n",
                insight.severity.css_class(),
                insight.severity.as_str()
            )?;
            write!(file, "</div>\n")?;
            write!(file, "<p>{}</p>\n", insight.description)?;

            if !insight.affected_users.is_empty() {
                write!(
                    file,
                    "<p style=\"margin-top:0.5rem;font-size:0.875rem\"><strong>Affected:</strong> {}</p>\n",
                    insight.affected_users.join(", ")
                )?;
            }

            if !insight.recommendations.is_empty() {
                write!(file, "<ul class=\"recommendations\">\n")?;
                for rec in &insight.recommendations {
                    write!(file, "<li>{}</li>\n", rec)?;
                }
                write!(file, "</ul>\n")?;
            }
            write!(file, "</div>\n")?;
        }
    }
    write!(file, "</div>\n")?;

    // Top Users and IPs
    write!(file, "<div class=\"grid grid-2\">\n")?;

    // Top Users
    write!(file, "<div class=\"card\">\n<h2>👤 Top Users</h2>\n<ul class=\"top-list\">\n")?;
    for item in &results.top_users {
        write!(
            file,
            "<li><span>{}</span><span class=\"count\">{} events</span></li>\n",
            item.name, item.count
        )?;
    }
    write!(file, "</ul>\n</div>\n")?;

    // Top IPs
    write!(file, "<div class=\"card\">\n<h2>🌐 Top IPs</h2>\n<ul class=\"top-list\">\n")?;
    for item in &results.top_ips {
        let extra = item.extra.as_deref().unwrap_or("");
        write!(
            file,
            "<li><span><code>{}</code> <small style=\"color:var(--text-secondary)\">{}</small></span><span class=\"count\">{}</span></li>\n",
            item.name, extra, item.count
        )?;
    }
    write!(file, "</ul>\n</div>\n")?;

    write!(file, "</div>\n")?;

    // Top Locations
    write!(file, "<div class=\"card\">\n<h2>📍 Top Locations</h2>\n<ul class=\"top-list\">\n")?;
    for item in &results.top_locations {
        write!(
            file,
            "<li><span>{}</span><span class=\"count\">{} events</span></li>\n",
            item.name, item.count
        )?;
    }
    write!(file, "</ul>\n</div>\n")?;

    // Risk Distribution
    if !results.risk_distribution.is_empty() {
        write!(file, "<div class=\"card\">\n<h2>📊 Risk Distribution</h2>\n<div class=\"risk-bar\">\n")?;
        for (level, count) in &results.risk_distribution {
            let color = match level.as_str() {
                "High" => "var(--danger)",
                "Medium" => "var(--warning)",
                "Low" => "var(--success)",
                _ => "var(--text-secondary)",
            };
            write!(
                file,
                "<div class=\"risk-segment\" style=\"background:{}33;border:1px solid {}\">{}: {}</div>\n",
                color, color, level, count
            )?;
        }
        write!(file, "</div>\n</div>\n")?;
    }

    // Footer
    write!(
        file,
        "<footer>Generated by M365 Security Analyzer • {}</footer>\n",
        chrono::Utc::now().format("%Y-%m-%d %H:%M UTC")
    )?;

    write!(file, "</div>\n</body>\n</html>\n")?;

    Ok(())
}

fn write_stat(file: &mut File, label: &str, value: usize, class: &str) -> Result<()> {
    write!(
        file,
        "<div class=\"stat-card {}\">\n<div class=\"stat-value\">{}</div>\n<div class=\"stat-label\">{}</div>\n</div>\n",
        class, value, label
    )?;
    Ok(())
}
