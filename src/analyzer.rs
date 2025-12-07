use crate::types::{
    AnalysisResults, Anomaly, AuditLogEntry, LogDataSet, SecurityInsight, Severity, SignInEntry, Statistics, TopItem, BehavioralProfile, DefenderEntry
};
use crate::session;
use crate::behavior;
use crate::detections;
use std::collections::{HashMap, HashSet};

pub fn analyze(dataset: &LogDataSet, threshold: f64) -> Result<AnalysisResults, anyhow::Error> {
    // 1. Statistics
    let unique_users: HashSet<_> = dataset.sign_ins.iter().map(|e| e.user())
        .chain(dataset.audit_logs.iter().map(|e| e.user()))
        .collect();
        
    let unique_ips: HashSet<_> = dataset.sign_ins.iter().map(|e| e.ip())
        .chain(dataset.audit_logs.iter().map(|e| e.ip()))
        .collect();

    let unique_locations: HashSet<_> = dataset.sign_ins.iter().map(|e| e.loc()).collect();
    
    let is_failed = |e: &SignInEntry| e.result_type.as_deref() != Some("0");
    let failed_logins = dataset.sign_ins.iter().filter(|e| is_failed(e)).count();
    let successful_logins = dataset.sign_ins.iter().filter(|e| !is_failed(e)).count();
    
    let high_risk = dataset.sign_ins.iter().filter(|e| e.risk_level_aggregated.as_deref() == Some("High")).count();
    let medium_risk = dataset.sign_ins.iter().filter(|e| e.risk_level_aggregated.as_deref() == Some("Medium")).count();
    let ca_blocks = dataset.sign_ins.iter().filter(|e| e.conditional_access_status.as_deref() == Some("Failure")).count();

    let stats = Statistics {
        total_signins: dataset.sign_ins.len(),
        total_audit_logs: dataset.audit_logs.len(),
        total_defender_logs: dataset.defender_logs.len(),
        unique_users: unique_users.len(),
        unique_ips: unique_ips.len(),
        unique_locations: unique_locations.len(),
        failed_logins,
        successful_logins,
        high_risk_events: high_risk,
        medium_risk_events: medium_risk,
        ca_blocks,
    };

    // 2. Advanced Analysis - Investigation Assistant
    // A. Session Reconstruction
    let reconstructed_sessions = session::reconstruct_sessions(&dataset.sign_ins, &dataset.audit_logs);
    
    // B. Behavioral Analysis (UEBA) & Entity Scoring
    let user_profiles = behavior::analyze_behavior(dataset, &reconstructed_sessions);

    // 3. Anomaly Detection (Signatures)
    let mut anomalies = Vec::new();
    
    // Existing: Suspicious IPs (volume based)
    anomalies.extend(detect_suspicious_ips(dataset, threshold));
    
    // Existing: Legacy Auth / BAV2ROPC
    anomalies.extend(detect_legacy_auth_and_ropc(&dataset.sign_ins));

    // Existing: Token Theft (AiTM Correlation)
    anomalies.extend(detect_token_theft_indicators(dataset));
    
    // NEW: Defender for Endpoint Detections
    anomalies.extend(detect_defender_threats(&dataset.defender_logs));

    // NEW: Detections from modular detections.rs
    anomalies.extend(detections::detect_impossible_travel(&dataset.sign_ins));

    // Existing: BEC
    anomalies.extend(detect_bec_attempts(&dataset.audit_logs));

    // Existing: Ransomware
    anomalies.extend(detect_ransomware_activity(&dataset.audit_logs));
    
    // NEW: Password Spray Detection (T1110.003)
    anomalies.extend(detections::detect_password_spray(&dataset.sign_ins));
    
    // NEW: Credential Stuffing Detection (T1110.004)
    anomalies.extend(detections::detect_credential_stuffing(&dataset.sign_ins));
    
    // NEW: Impossible Travel Detection (T1078)
    anomalies.extend(detections::detect_impossible_travel(&dataset.sign_ins));
    
    // NEW: MFA Fatigue Detection (T1621)
    anomalies.extend(detections::detect_mfa_fatigue(&dataset.sign_ins));
    
    // NEW: Email Hiding Rules Detection (T1114.003)
    anomalies.extend(detections::detect_email_hiding_rules(&dataset.audit_logs));
    
    // NEW: OAuth Consent Phishing Detection (T1528)
    anomalies.extend(detections::detect_suspicious_oauth_consent(dataset));
    
    // NEW: Privilege Escalation Detection (T1098.003)
    anomalies.extend(detections::detect_privilege_escalation(&dataset.audit_logs));
    
    // NEW: Dormant Account Activation Detection
    anomalies.extend(detections::detect_dormant_account_activation(dataset));
    
    // 4. Insights
    let insights = generate_insights(&stats, &anomalies, &user_profiles);
    
    // 5. Top Lists
    let top_users = get_top_users(dataset, 10);
    let top_ips = get_top_ips(dataset, 10);
    let top_locations = get_top_locations(dataset, 10);
    let time_range = get_time_range(dataset);
    let risk_dist = get_risk_distribution(dataset);

    // 6. Sort anomalies by severity (Critical first, then High, Medium, Low)
    let mut sorted_anomalies = anomalies;
    sorted_anomalies.sort_by(|a, b| {
        let severity_order = |s: &Severity| match s {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
        };
        severity_order(&a.severity).cmp(&severity_order(&b.severity))
    });

    Ok(AnalysisResults {
        statistics: stats,
        anomalies: sorted_anomalies,
        insights,
        top_users,
        top_ips,
        top_locations,
        time_range,
        risk_distribution: risk_dist,
        sessions: reconstructed_sessions,
        user_profiles,
    })
}

// --- Metrics Helpers ---

fn get_top_users(dataset: &LogDataSet, limit: usize) -> Vec<TopItem> {
    let mut counts = HashMap::new();
    for e in &dataset.sign_ins { *counts.entry(e.user().to_string()).or_insert(0) += 1; }
    for e in &dataset.audit_logs { *counts.entry(e.user().to_string()).or_insert(0) += 1; }
    
    let mut items: Vec<_> = counts.into_iter().map(|(value, count)| TopItem { name: value, count, extra: None }).collect();
    items.sort_by(|a, b| b.count.cmp(&a.count));
    items.truncate(limit);
    items
}

fn get_top_ips(dataset: &LogDataSet, limit: usize) -> Vec<TopItem> {
     let mut counts = HashMap::new();
    for e in &dataset.sign_ins { *counts.entry(e.ip().to_string()).or_insert(0) += 1; }
    for e in &dataset.audit_logs { *counts.entry(e.ip().to_string()).or_insert(0) += 1; }
    let mut items: Vec<_> = counts.into_iter().map(|(value, count)| TopItem { name: value, count, extra: None }).collect();
    items.sort_by(|a, b| b.count.cmp(&a.count));
    items.truncate(limit);
    items
}

fn get_top_locations(dataset: &LogDataSet, limit: usize) -> Vec<TopItem> {
    let mut counts = HashMap::new();
    for e in &dataset.sign_ins { *counts.entry(e.loc().to_string()).or_insert(0) += 1; }
    let mut items: Vec<_> = counts.into_iter().map(|(value, count)| TopItem { name: value, count, extra: None }).collect();
    items.sort_by(|a, b| b.count.cmp(&a.count));
    items.truncate(limit);
    items
}

fn get_time_range(dataset: &LogDataSet) -> (String, String) {
    let mut times = Vec::new();
    // Only collect valid times
    for e in &dataset.sign_ins { if let Some(t) = e.timestamp() { times.push(t); } }
    for e in &dataset.audit_logs { if let Some(t) = e.timestamp() { times.push(t); } }
    
    if times.is_empty() { return ("N/A".to_string(), "N/A".to_string()); }
    times.sort();
    (times.first().unwrap().format("%Y-%m-%d %H:%M:%S").to_string(), times.last().unwrap().format("%Y-%m-%d %H:%M:%S").to_string())
}

fn get_risk_distribution(dataset: &LogDataSet) -> Vec<(String, usize)> {
    let mut counts = HashMap::new();
    for e in &dataset.sign_ins { 
        if let Some(level) = &e.risk_level_aggregated {
            *counts.entry(level.clone()).or_insert(0) += 1; 
        }
    }
    counts.into_iter().collect()
}

// --- Detection Modules ---

fn detect_suspicious_ips(dataset: &LogDataSet, _threshold: f64) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    let mut ip_counts = HashMap::new();
    for e in &dataset.sign_ins {
        *ip_counts.entry(e.ip().to_string()).or_insert(0) += 1;
    }
    
    for (ip, count) in ip_counts {
        if count > 100 { 
             anomalies.push(Anomaly {
                anomaly_type: "Suspicious High Volume IP".to_string(),
                severity: Severity::Medium,
                description: format!("IP {} has generated {} events.", ip, count),
                affected_count: count,
                confidence: 0.6,
                recommendation: "Investigate traffic from this IP.".to_string(),
                affected_user: "".to_string(),
                affected_ip: ip.clone(),
                location: "".to_string(),
                detail: format!("IP {} had {} events.", ip, count),
            });
        }
    }
    anomalies
}

fn detect_defender_threats(entries: &[DefenderEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();

    // 1. Alert Aggregation
    for entry in entries {
        if let Some(alert_ids) = &entry.alert_ids {
            if !alert_ids.is_empty() {
                // Determine severity from log or default to High
                let severity = match entry.severities.as_deref() {
                    Some(s) if s.contains("High") || s.contains("Critical") => Severity::Critical,
                    Some(s) if s.contains("Medium") => Severity::High,
                    _ => Severity::Medium, // Default for alerts
                };

                let detection_name = entry.action_type.as_deref().unwrap_or("Defender Alert");
                let device = entry.computer_name.as_deref().unwrap_or("Unknown Device");
                let categories = entry.categories.as_deref().unwrap_or("");

                anomalies.push(Anomaly {
                    anomaly_type: format!("MDE: {}", detection_name),
                    severity,
                    description: format!("Defender Endpoint Alert on device {}: {} ({})", device, categories, alert_ids),
                    affected_count: 1, // Each alert is one affected count
                    confidence: 0.8, // Default confidence for MDE alerts
                    recommendation: "Investigate the Defender alert in MDE portal.".to_string(),
                    affected_user: entry.machine_id.clone().unwrap_or_default(),
                    affected_ip: entry.remote_ip.clone().unwrap_or_default(),
                    location: "Endpoint".to_string(),
                    detail: format!("Alert ID: {} | Category: {}", alert_ids, categories),
                });
            }
        }
    }
    
    anomalies
}

fn detect_legacy_auth_and_ropc(entries: &[SignInEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    let mut successful_keys = HashSet::new();
    
    // Track failed attempts for consolidation
    let mut failed_attempts: HashMap<String, Vec<&SignInEntry>> = HashMap::new();
    
    for e in entries {
        if let Some(ua) = &e.user_agent {
            if ua.contains("BAV2ROPC") || ua.contains("CBAinTAR") || ua.contains("CBAinPROD") {
                let success = e.result_type.as_deref() == Some("0");
                
                if success {
                    // Successful BAV2ROPC - this is HIGH priority, report individually
                    let user = e.user();
                    let key = format!("{}-{}", user, e.ip());
                    
                    if !successful_keys.contains(&key) {
                        let device = e.device_detail.as_deref().unwrap_or("Unknown");
                        let app = e.app_display_name.as_deref().unwrap_or("Unknown");
                        let resource = e.resource_display_name.as_deref().unwrap_or("Unknown");
                        
                        let detail = format!(
                            "Status: SUCCESS | User Agent: {} | Device: {} | App: {} | Resource: {}",
                            ua, device, app, resource
                        );
                        
                        anomalies.push(Anomaly {
                            anomaly_type: "Legacy Auth / ROPC - SUCCESSFUL".to_string(),
                            severity: Severity::High,
                            description: format!(
                                "User {} SUCCESSFULLY authenticated via BAV2ROPC/Legacy Auth from IP {} ({}). This bypassed MFA!",
                                user, e.ip(), e.loc()
                            ),
                            affected_count: 1,
                            confidence: 0.95,
                            recommendation: "URGENT: This user authenticated without MFA. Check for unauthorized access immediately. Block legacy auth in Conditional Access policies.".to_string(),
                            affected_user: user.to_string(),
                            affected_ip: e.ip().to_string(),
                            location: e.loc().to_string(),
                            detail,
                        });
                        
                        successful_keys.insert(key);
                    }
                } else {
                    // Failed BAV2ROPC - consolidate by IP
                    failed_attempts.entry(e.ip().to_string()).or_default().push(e);
                }
            }
        }
    }
    
    // Consolidate failed attempts into summary alerts (grouped by IP)
    for (ip, attempts) in failed_attempts {
        let unique_users: HashSet<_> = attempts.iter().map(|e| e.user()).collect();
        let locations: HashSet<_> = attempts.iter().map(|e| e.loc()).collect();
        let location_str = locations.into_iter().collect::<Vec<_>>().join(", ");
        
        // Single consolidated alert for all failed attempts from this IP
        anomalies.push(Anomaly {
            anomaly_type: "Legacy Auth / ROPC - Failed Attempts (Consolidated)".to_string(),
            severity: Severity::Medium,
            description: format!(
                "IP {} had {} failed BAV2ROPC/Legacy Auth attempts targeting {} unique users. These attempts were BLOCKED.",
                ip, attempts.len(), unique_users.len()
            ),
            affected_count: attempts.len(),
            confidence: 0.7,
            recommendation: "Legacy auth attempts were blocked by policy. This may indicate password spray or credential stuffing. Verify Conditional Access is blocking legacy auth.".to_string(),
            affected_user: unique_users.into_iter().take(5).collect::<Vec<_>>().join(", "),
            affected_ip: ip,
            location: location_str,
            detail: format!("{} total blocked attempts", attempts.len()),
        });
    }
    
    anomalies
}

fn detect_token_theft_indicators(dataset: &LogDataSet) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    let mut high_risk_signins: HashMap<&str, Vec<&SignInEntry>> = HashMap::new();
    
    for s in &dataset.sign_ins {
        if s.risk_level_aggregated.as_deref() == Some("High") { 
            high_risk_signins.entry(s.user()).or_default().push(s);
        }
    }
    
    for audit in &dataset.audit_logs {
        let user = audit.user();
        if let Some(signins) = high_risk_signins.get(user) {
            for signin in signins {
                if let (Some(t_audit), Some(t_signin)) = (audit.timestamp(), signin.timestamp()) {
                    let delta = t_audit - t_signin;
                    if delta.num_minutes() >= 0 && delta.num_minutes() <= 15 {
                        match audit.operation.as_deref().unwrap_or("") {
                            "New-InboxRule" | "Set-InboxRule" | "Update-InboxRule" | "Set-Mailbox" => {
                                anomalies.push(Anomaly {
                                    anomaly_type: "Suspected Token Theft (AiTM Correlation)".to_string(),
                                    severity: Severity::Critical,
                                    description: format!("User {} performed '{}' immediately after a High Risk sign-in.", user, audit.operation.as_deref().unwrap_or("Action")),
                                    affected_count: 1,
                                    confidence: 0.9,
                                    recommendation: "Revoke sessions immediately. Confirm if user performed this action.".to_string(),
                                    affected_user: user.to_string(),
                                    affected_ip: audit.ip().to_string(),
                                    location: "".to_string(),
                                    detail: format!("Operation: {}", audit.operation.as_deref().unwrap_or("Action")),
                                });
                            },
                            "Consent to application" | "Add service principal" => {
                                anomalies.push(Anomaly {
                                    anomaly_type: "Suspected Token Theft (Illicit Consent)".to_string(),
                                    severity: Severity::Critical,
                                    description: format!("User {} consented to an app immediately after a High Risk sign-in.", user),
                                    affected_count: 1,
                                    confidence: 0.9,
                                    recommendation: "Review app permissions and revoke consent.".to_string(),
                                    affected_user: user.to_string(),
                                    affected_ip: audit.ip().to_string(),
                                    location: "".to_string(),
                                    detail: "Illicit Consent grant detected.".to_string(),
                                });
                            },
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    anomalies.dedup_by(|a, b| a.description == b.description);
    anomalies
}

fn detect_bec_attempts(entries: &[AuditLogEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    for e in entries {
        if let Some(op) = &e.operation {
            if op == "New-InboxRule" || op == "Set-InboxRule" {
                if let Some(params) = &e.parameters {
                    if params.contains("ForwardTo") || params.contains("DeleteMessage") || params.contains("RedirectTo") {
                         anomalies.push(Anomaly {
                            anomaly_type: "Potential BEC - Suspicious Inbox Rule".to_string(),
                            severity: Severity::Critical,
                            description: format!("User {} created a suspicious inbox rule (Forward/Delete/Hide). Params: {}", e.user(), params),
                            affected_count: 1,
                            confidence: 0.85,
                            recommendation: "Verify inbox rules with user. Look for data exfiltration.".to_string(),
                            affected_user: e.user().to_string(),
                            affected_ip: e.ip().to_string(),
                            location: "".to_string(),
                            detail: format!("Params: {}", params),
                        });
                    }
                }
            }
        }
    }
    anomalies
}

fn detect_ransomware_activity(entries: &[AuditLogEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    let mut deletion_counts: HashMap<&str, usize> = HashMap::new();
    for e in entries {
        if e.operation.as_deref().unwrap_or("").contains("FileDeleted") {
            *deletion_counts.entry(e.user()).or_default() += 1;
        }
    }
    for (user, count) in deletion_counts {
        if count > 50 { 
            anomalies.push(Anomaly {
                anomaly_type: "Potential Ransomware / Mass Deletion".to_string(),
                severity: Severity::Critical,
                description: format!("User {} deleted {} files. This may indicate ransomware or malicious insider.", user, count),
                affected_count: count,
                confidence: 0.75,
                recommendation: "Immediate check with user. Restore from backup if confirmed malicious.".to_string(),
                affected_user: user.to_string(),
                affected_ip: "".to_string(), // Often unknown in audit logs for mass operations unless correlated
                location: "".to_string(),
                detail: format!("{} files deleted.", count),
            });
        }
    }
    anomalies
}

fn generate_insights(stats: &Statistics, _anomalies: &[Anomaly], profiles: &[BehavioralProfile]) -> Vec<SecurityInsight> {
    let mut insights = Vec::new();
    
    // 1. High Risk Entities
    let high_risk_users: Vec<&str> = profiles.iter()
        .filter(|p| p.risk_score > 50.0)
        .map(|p| p.user.as_str())
        .collect();

    if !high_risk_users.is_empty() {
        insights.push(SecurityInsight {
            category: "Identity".to_string(),
            title: "High Risk Entities Detected".to_string(),
            severity: Severity::High,
            description: format!("{} users have a Risk Score > 50. This indicates multiple anomalies or rare behaviors.", high_risk_users.len()),
            affected_users: high_risk_users.into_iter().map(|s| s.to_string()).collect(),
            recommendations: vec![
                "Prioritize investigation of the top risky users".to_string(),
                "Review the 'Session Timeline' for these users".to_string(),
            ],
        });
    }
    
    insights
}
