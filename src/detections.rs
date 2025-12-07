//! New detection modules based on threat intelligence research
//! Sources: Microsoft MDDR 2024, Red Canary 2024, MITRE ATT&CK

use crate::config::*;
use crate::types::{Anomaly, AuditLogEntry, LogDataSet, Severity, SignInEntry};
use std::collections::{HashMap, HashSet};

/// Detect password spray attacks (T1110.003)
/// Pattern: Many failed logins to DIFFERENT users from same IP in short window
pub fn detect_password_spray(entries: &[SignInEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    
    // Group failed logins by IP
    let mut ip_failed_users: HashMap<&str, HashSet<&str>> = HashMap::new();
    let mut ip_timestamps: HashMap<&str, Vec<chrono::DateTime<chrono::Utc>>> = HashMap::new();
    
    for e in entries {
        // Check if failed login (result_type != "0")
        if e.result_type.as_deref() != Some("0") {
            let ip = e.ip();
            if !ip.is_empty() {
                ip_failed_users.entry(ip).or_default().insert(e.user());
                if let Some(ts) = e.timestamp() {
                    ip_timestamps.entry(ip).or_default().push(ts);
                }
            }
        }
    }
    
    // Check for password spray pattern
    for (ip, users) in ip_failed_users {
        if users.len() >= PASSWORD_SPRAY_THRESHOLD {
            // Verify they're within time window
            if let Some(timestamps) = ip_timestamps.get(ip) {
                if !timestamps.is_empty() {
                    let mut sorted_ts = timestamps.clone();
                    sorted_ts.sort();
                    let first = sorted_ts.first().unwrap();
                    let last = sorted_ts.last().unwrap();
                    let duration = *last - *first;
                    
                    if duration.num_minutes() <= PASSWORD_SPRAY_WINDOW_MINS {
                        anomalies.push(Anomaly {
                            anomaly_type: "Password Spray Attack (T1110.003)".to_string(),
                            severity: Severity::Critical,
                            description: format!(
                                "IP {} attempted failed logins to {} unique users within {} minutes. Classic password spray pattern.",
                                ip, users.len(), duration.num_minutes()
                            ),
                            affected_count: users.len(),
                            confidence: 0.90,
                            recommendation: "Block IP immediately. Review all affected accounts for compromise. Check if any succeeded.".to_string(),
                            affected_user: "".to_string(),
                            affected_ip: ip.to_string(),
                            location: "".to_string(),
                            detail: format!("Failed logins to {} users.", users.len()),
                        });
                    }
                }
            }
        }
    }
    
    anomalies
}

/// Detect credential stuffing attacks (T1110.004)
/// Pattern: Many failed logins followed by success from same IP to same user
pub fn detect_credential_stuffing(entries: &[SignInEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    let mut reported_pairs: HashSet<(String, String)> = HashSet::new();
    
    // Group by (user, ip) pair
    let mut login_attempts: HashMap<(&str, &str), Vec<(&SignInEntry, bool)>> = HashMap::new();
    
    for e in entries {
        let user = e.user();
        let ip = e.ip();
        if !ip.is_empty() && user != "Unknown" {
            let success = e.result_type.as_deref() == Some("0");
            login_attempts.entry((user, ip)).or_default().push((e, success));
        }
    }
    
    for ((user, ip), attempts) in login_attempts {
        // Sort by timestamp
        let mut sorted: Vec<_> = attempts.into_iter()
            .filter_map(|(e, s)| e.timestamp().map(|t| (t, s)))
            .collect();
        sorted.sort_by_key(|(t, _)| *t);
        
        // Count failures before success
        let mut failures = 0;
        for (_, success) in &sorted {
            if !success {
                failures += 1;
            } else if failures >= CREDENTIAL_STUFFING_FAILURES {
                // Found pattern: many failures then success
                let pair = (user.to_string(), ip.to_string());
                if !reported_pairs.contains(&pair) {
                    reported_pairs.insert(pair);
                    anomalies.push(Anomaly {
                        anomaly_type: "Credential Stuffing Attack (T1110.004)".to_string(),
                        severity: Severity::Critical,
                        description: format!(
                            "User {} had {} failed logins from IP {} before successful login. Indicates credential stuffing.",
                            user, failures, ip
                        ),
                        affected_count: failures,
                        confidence: 0.85,
                        recommendation: "Force password reset for user. Review account for unauthorized activity.".to_string(),
                        affected_user: user.to_string(),
                        affected_ip: ip.to_string(),
                        location: "".to_string(),
                        detail: format!("{} failed logins before success.", failures),
                    });
                }
                break;
            }
        }
    }
    
    anomalies
}

/// Detect impossible travel (T1078 - AN1546)
/// Pattern: Same user logs in from different countries in impossibly short time
pub fn detect_impossible_travel(entries: &[SignInEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    let mut reported_users: HashSet<String> = HashSet::new();
    
    // Group sign-ins by user with timestamp and location
    let mut user_signins: HashMap<&str, Vec<(&SignInEntry, chrono::DateTime<chrono::Utc>)>> = HashMap::new();
    
    for e in entries {
        let user = e.user();
        if user != "Unknown" {
            if let Some(ts) = e.timestamp() {
                user_signins.entry(user).or_default().push((e, ts));
            }
        }
    }
    
    for (user, mut signins) in user_signins {
        // Sort by timestamp
        signins.sort_by_key(|(_, t)| *t);
        
        // Compare sequential logins
        for window in signins.windows(2) {
            let (e1, t1) = &window[0];
            let (e2, t2) = &window[1];
            
            let loc1 = e1.loc();
            let loc2 = e2.loc();
            let ip1 = e1.ip();
            let ip2 = e2.ip();
            
            // Skip if same location or missing location data
            if loc1.is_empty() || loc2.is_empty() || loc1 == loc2 {
                continue;
            }
            
            // Skip if same IP (could be VPN/proxy with wrong location)
            if ip1 == ip2 {
                continue;
            }
            
            let time_diff = *t2 - *t1;
            
            // Different country within impossible travel window
            if time_diff.num_minutes() <= IMPOSSIBLE_TRAVEL_WINDOW_MINS && time_diff.num_minutes() >= 0 {
                if !reported_users.contains(user) {
                    reported_users.insert(user.to_string());
                    anomalies.push(Anomaly {
                        anomaly_type: "Impossible Travel Detected (T1078)".to_string(),
                        severity: Severity::High,
                        description: format!(
                            "User {} signed in from {} (IP: {}) and {} (IP: {}) within {} minutes. Physically impossible travel.",
                            user, loc1, ip1, loc2, ip2, time_diff.num_minutes()
                        ),
                        affected_count: 1,
                        confidence: 0.85,
                        recommendation: "Verify with user. One of these logins is likely from an attacker.".to_string(),
                        affected_user: user.to_string(),
                        affected_ip: ip2.to_string(), // Treat the second login as the suspicious one
                        location: loc2.to_string(),
                        detail: format!("Travel from {} to {} in {} mins.", loc1, loc2, time_diff.num_minutes()),
                    });
                }
            }
        }
    }
    
    anomalies
}

/// Detect MFA fatigue attacks (T1621)
/// Pattern: Many MFA failures followed by success - indicates push spam
pub fn detect_mfa_fatigue(entries: &[SignInEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    let mut reported_users: HashSet<String> = HashSet::new();
    
    // Group by user
    let mut user_attempts: HashMap<&str, Vec<(&SignInEntry, chrono::DateTime<chrono::Utc>)>> = HashMap::new();
    
    for e in entries {
        let user = e.user();
        if user != "Unknown" {
            if let Some(ts) = e.timestamp() {
                user_attempts.entry(user).or_default().push((e, ts));
            }
        }
    }
    
    for (user, mut attempts) in user_attempts {
        attempts.sort_by_key(|(_, t)| *t);
        
        // Look for MFA failure pattern
        let mut mfa_failures = 0;
        let mut window_start: Option<chrono::DateTime<chrono::Utc>> = None;
        
        for (e, ts) in &attempts {
            let result_desc = e.result_description.as_deref().unwrap_or("");
            let result_type = e.result_type.as_deref().unwrap_or("");
            
            // Check for MFA-related failures
            let is_mfa_failure = result_desc.to_lowercase().contains("mfa") 
                || result_desc.to_lowercase().contains("verification")
                || result_desc.to_lowercase().contains("authenticator")
                || result_type == "50074"  // MFA required
                || result_type == "50076"  // MFA required
                || result_type == "53003"; // Blocked by CA
            
            let is_success = result_type == "0";
            
            if is_mfa_failure {
                if window_start.is_none() {
                    window_start = Some(*ts);
                }
                mfa_failures += 1;
            } else if is_success && mfa_failures >= MFA_FATIGUE_THRESHOLD {
                // Check if within time window
                if let Some(start) = window_start {
                    let duration = *ts - start;
                    if duration.num_minutes() <= MFA_FATIGUE_WINDOW_MINS {
                        if !reported_users.contains(user) {
                            reported_users.insert(user.to_string());
                            anomalies.push(Anomaly {
                                anomaly_type: "MFA Fatigue Attack Suspected (T1621)".to_string(),
                                severity: Severity::Critical,
                                description: format!(
                                    "User {} had {} MFA failures in {} minutes before successful login. Possible MFA push fatigue attack.",
                                    user, mfa_failures, duration.num_minutes()
                                ),
                                affected_count: mfa_failures,
                                confidence: 0.85,
                                recommendation: "Revoke all sessions immediately. Confirm with user they approved the MFA prompt.".to_string(),
                                affected_user: user.to_string(),
                                affected_ip: "".to_string(),
                                location: "".to_string(),
                                detail: format!("{} MFA failures.", mfa_failures),
                            });
                        }
                    }
                }
                // Reset counters
                mfa_failures = 0;
                window_start = None;
            }
        }
    }
    
    anomalies
}

/// Detect email hiding rules (T1114.003 - Red Canary Top 10)
/// Pattern: Inbox rules that hide emails (mark read, move to obscure folders)
pub fn detect_email_hiding_rules(entries: &[AuditLogEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    
    for e in entries {
        if let Some(op) = &e.operation {
            if op == "New-InboxRule" || op == "Set-InboxRule" || op == "UpdateInboxRules" {
                if let Some(params) = &e.parameters {
                    // Check for hiding patterns
                    let params_lower = params.to_lowercase();
                    
                    // MarkAsRead without other actions is suspicious
                    if params_lower.contains("markasread") && params_lower.contains("true") {
                        // Already detected by BEC detection for forward/delete
                        // This catches the hiding-only rules
                        if !params_lower.contains("forwardto") && !params_lower.contains("deletemessage") {
                            anomalies.push(Anomaly {
                                anomaly_type: "Email Hiding Rule Detected (T1114.003)".to_string(),
                                severity: Severity::High,
                                description: format!(
                                    "User {} created inbox rule that auto-marks emails as read. Used to hide attacker activity. Params: {}",
                                    e.user(), params
                                ),
                                affected_count: 1,
                                confidence: 0.80,
                                recommendation: "Review all inbox rules for this user. Delete suspicious rules.".to_string(),
                                affected_user: e.user().to_string(),
                                affected_ip: e.ip().to_string(),
                                location: "".to_string(),
                                detail: format!("Params: {}", params),
                            });
                        }
                    }
                    
                    // Move to obscure folders
                    if params_lower.contains("movetofolder") {
                        let suspicious_folders = ["rss", "junk", "deleted", "archive", "sync issues"];
                        for folder in suspicious_folders {
                            if params_lower.contains(folder) {
                                anomalies.push(Anomaly {
                                    anomaly_type: "Email Hiding Rule - Suspicious Folder (T1114.003)".to_string(),
                                    severity: Severity::High,
                                    description: format!(
                                        "User {} created inbox rule moving emails to '{}' folder to hide them. Params: {}",
                                        e.user(), folder, params
                                    ),
                                    affected_count: 1,
                                    confidence: 0.80,
                                    recommendation: "Review inbox rules and restore hidden emails.".to_string(),
                                    affected_user: e.user().to_string(),
                                    affected_ip: e.ip().to_string(),
                                    location: "".to_string(),
                                    detail: format!("Folder: {}", folder),
                                });
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    
    anomalies.dedup_by(|a, b| a.description == b.description);
    anomalies
}

/// Detect suspicious OAuth consent grants (T1528)
/// Pattern: Application consent grants, especially after risky sign-ins
pub fn detect_suspicious_oauth_consent(dataset: &LogDataSet) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    
    // Build map of high-risk sign-ins
    let mut high_risk_signins: HashMap<&str, Vec<chrono::DateTime<chrono::Utc>>> = HashMap::new();
    for s in &dataset.sign_ins {
        if s.risk_level_aggregated.as_deref() == Some("High") 
           || s.risk_level_during_sign_in.as_deref() == Some("High") {
            if let Some(ts) = s.timestamp() {
                high_risk_signins.entry(s.user()).or_default().push(ts);
            }
        }
    }
    
    // Check audit logs for OAuth consent operations
    for e in &dataset.audit_logs {
        if let Some(op) = &e.operation {
            let is_consent_op = OAUTH_CONSENT_OPS.iter().any(|o| op.contains(o));
            
            if is_consent_op {
                let user = e.user();
                let mut risk_context = false;
                
                // Check if user had high-risk sign-in within 30 mins before consent
                if let Some(risky_times) = high_risk_signins.get(user) {
                    if let Some(consent_time) = e.timestamp() {
                        for risky_time in risky_times {
                            let delta = consent_time - *risky_time;
                            if delta.num_minutes() >= 0 && delta.num_minutes() <= 30 {
                                risk_context = true;
                                break;
                            }
                        }
                    }
                }
                
                // Check for sensitive scopes in parameters
                let params = e.parameters.as_deref().unwrap_or("");
                let sensitive_scopes = ["Mail.Read", "Mail.Send", "Files.ReadWrite", "User.ReadWrite"];
                let has_sensitive_scope = sensitive_scopes.iter().any(|s| params.contains(s));
                
                if risk_context {
                    anomalies.push(Anomaly {
                        anomaly_type: "OAuth Consent After High-Risk Sign-in (T1528)".to_string(),
                        severity: Severity::Critical,
                        description: format!(
                            "User {} granted app consent within 30 mins of high-risk sign-in. Likely illicit consent attack. Operation: {}",
                            user, op
                        ),
                        affected_count: 1,
                        confidence: 0.85,
                        recommendation: "Revoke app consent immediately. Review app permissions.".to_string(),
                        affected_user: user.to_string(),
                        affected_ip: "".to_string(),
                        location: "".to_string(),
                        detail: format!("Operation: {}", op),
                    });
                } else if has_sensitive_scope {
                    anomalies.push(Anomaly {
                        anomaly_type: "OAuth Consent with Sensitive Scopes (T1528)".to_string(),
                        severity: Severity::Medium,
                        description: format!(
                            "User {} granted app consent with sensitive permissions (Mail/Files access). Verify legitimacy. Params: {}",
                            user, params
                        ),
                        affected_count: 1,
                        confidence: 0.60,
                        recommendation: "Verify with user if they intended to grant these permissions.".to_string(),
                        affected_user: user.to_string(),
                        affected_ip: "".to_string(),
                        location: "".to_string(),
                        detail: format!("Params: {}", params),
                    });
                }
            }
        }
    }
    
    anomalies.dedup_by(|a, b| a.description == b.description);
    anomalies
}

/// Detect privilege escalation via role assignments (T1098.003)
/// Pattern: Adding users to sensitive admin roles
pub fn detect_privilege_escalation(entries: &[AuditLogEntry]) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    
    for e in entries {
        if let Some(op) = &e.operation {
            let is_role_op = PRIVILEGE_ESCALATION_OPS.iter().any(|o| op.contains(o));
            
            if is_role_op {
                let params = e.parameters.as_deref().unwrap_or("");
                let extended = e.extended_properties.as_deref().unwrap_or("");
                let combined = format!("{} {}", params, extended);
                
                // Check if adding to sensitive role
                for role in SENSITIVE_ROLES {
                    if combined.contains(role) {
                        anomalies.push(Anomaly {
                            anomaly_type: "Privilege Escalation - Admin Role Assignment (T1098.003)".to_string(),
                            severity: Severity::High,
                            description: format!(
                                "User {} performed '{}' adding someone to '{}' role. Verify this is authorized.",
                                e.user(), op, role
                            ),
                            affected_count: 1,
                            confidence: 0.75,
                            recommendation: "Verify role assignment is legitimate. Check if actor account is compromised.".to_string(),
                            affected_user: e.user().to_string(),
                            affected_ip: e.ip().to_string(),
                            location: "".to_string(),
                            detail: format!("Role: {}", role),
                        });
                        break;
                    }
                }
            }
        }
    }
    
    anomalies
}

/// Detect dormant account activation (MSFT MDDR)
/// Pattern: Accounts with no prior activity suddenly becoming active
/// Note: This is approximate - we only see activity within the log timeframe
pub fn detect_dormant_account_activation(dataset: &LogDataSet) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    
    // Count activities per user
    let mut user_activity_count: HashMap<&str, usize> = HashMap::new();
    let mut user_first_seen: HashMap<&str, chrono::DateTime<chrono::Utc>> = HashMap::new();
    
    for e in &dataset.sign_ins {
        let user = e.user();
        *user_activity_count.entry(user).or_default() += 1;
        if let Some(ts) = e.timestamp() {
            user_first_seen.entry(user)
                .and_modify(|existing| if ts < *existing { *existing = ts })
                .or_insert(ts);
        }
    }
    
    for e in &dataset.audit_logs {
        let user = e.user();
        *user_activity_count.entry(user).or_default() += 1;
    }
    
    // Get time range
    let mut all_times: Vec<chrono::DateTime<chrono::Utc>> = Vec::new();
    for e in &dataset.sign_ins {
        if let Some(ts) = e.timestamp() { all_times.push(ts); }
    }
    for e in &dataset.audit_logs {
        if let Some(ts) = e.timestamp() { all_times.push(ts); }
    }
    
    if all_times.len() < 2 {
        return anomalies;
    }
    
    all_times.sort();
    let earliest = all_times.first().unwrap();
    let latest = all_times.last().unwrap();
    let total_window = *latest - *earliest;
    
    // Only flag if we have a reasonable time window
    if total_window.num_hours() < 24 {
        return anomalies;
    }
    
    // Find users who appear late in the window with little activity
    for (user, first_seen) in user_first_seen {
        if user == "Unknown" { continue; }
        
        let time_into_window = first_seen - *earliest;
        let activity_count = *user_activity_count.get(user).unwrap_or(&0);
        
        // If user first appears after 80% of the window and has few activities
        let window_position = time_into_window.num_minutes() as f64 / total_window.num_minutes() as f64;
        if window_position > 0.8 && activity_count <= 3 {
            anomalies.push(Anomaly {
                anomaly_type: "Dormant/New Account Activity".to_string(),
                severity: Severity::Medium,
                description: format!(
                    "User {} first appeared late in the analysis window with only {} activities. Could be newly compromised account.",
                    user, activity_count
                ),
                affected_count: 1,
                confidence: 0.60,
                recommendation: "Verify if this is a legitimate new user or reactivated dormant account.".to_string(),
                affected_user: user.to_string(),
                affected_ip: "".to_string(),
                location: "".to_string(),
                detail: format!("First seen {} mins into window.", time_into_window.num_minutes()),
            });
        }
    }
    
    anomalies
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_signin(user: &str, ip: &str, location: &str, result: &str, time: &str) -> SignInEntry {
        SignInEntry {
            time_generated: Some(time.to_string()),
            user_principal_name: Some(user.to_string()),
            user_id: None,
            client_app_used: None,
            user_agent: None,
            ip_address: Some(ip.to_string()),
            location: Some(location.to_string()),
            device_detail: None,
            risk_detail: None,
            risk_level_aggregated: None,
            risk_level_during_sign_in: None,
            risk_state: None,
            conditional_access_status: None,
            app_display_name: None,
            resource_display_name: None,
            result_type: Some(result.to_string()),
            result_description: None,
            category: None,
        }
    }

    #[test]
    fn test_detect_password_spray() {
        let mut entries = Vec::new();
        // 15 failed logins to different users from same IP
        for i in 0..15 {
            entries.push(mock_signin(
                &format!("user{}@company.com", i),
                "1.2.3.4",
                "US",
                "50126", // Invalid username/password
                &format!("2023-10-26T10:{:02}:00Z", i),
            ));
        }
        
        let anomalies = detect_password_spray(&entries);
        assert_eq!(anomalies.len(), 1);
        assert!(anomalies[0].anomaly_type.contains("Password Spray"));
    }

    #[test]
    fn test_detect_impossible_travel() {
        let entries = vec![
            mock_signin("alice@company.com", "1.1.1.1", "US", "0", "2023-10-26T10:00:00Z"),
            mock_signin("alice@company.com", "2.2.2.2", "RU", "0", "2023-10-26T10:30:00Z"),
        ];
        
        let anomalies = detect_impossible_travel(&entries);
        assert_eq!(anomalies.len(), 1);
        assert!(anomalies[0].anomaly_type.contains("Impossible Travel"));
    }

    #[test]
    fn test_no_impossible_travel_same_location() {
        let entries = vec![
            mock_signin("alice@company.com", "1.1.1.1", "US", "0", "2023-10-26T10:00:00Z"),
            mock_signin("alice@company.com", "2.2.2.2", "US", "0", "2023-10-26T10:30:00Z"),
        ];
        
        let anomalies = detect_impossible_travel(&entries);
        assert_eq!(anomalies.len(), 0); // Same country, no alert
    }
}
