use crate::types::{AuditLogEntry, SignInEntry, UserSession};
use chrono::Duration;
use std::collections::HashMap;

/// Reconstructs user sessions by stitching Sign-in logs with Audit logs.
///
/// A "Session" is defined as:
/// 1. A Sign-in event (Anchor).
/// 2. Any Audit Log activity by the same user within a time window (e.g., 60 mins) following the sign-in.
/// 3. Activities are grouped into the most recent valid session.
pub fn reconstruct_sessions(
    sign_ins: &[SignInEntry],
    audit_logs: &[AuditLogEntry],
) -> Vec<UserSession> {
    let mut sessions: Vec<UserSession> = Vec::new();

    // 1. Group items by User
    let mut sign_ins_by_user: HashMap<String, Vec<&SignInEntry>> = HashMap::new();
    for s in sign_ins {
        let user = s.user().to_string(); // Helper method handles Option
        sign_ins_by_user.entry(user).or_default().push(s);
    }

    let mut audit_logs_by_user: HashMap<String, Vec<&AuditLogEntry>> = HashMap::new();
    for a in audit_logs {
        audit_logs_by_user.entry(a.user().to_string()).or_default().push(a);
    }

    // 2. Iterate each user
    for (user, user_sign_ins) in sign_ins_by_user {
        // Sort sign-ins by time (filter out invalid timestamps)
        let mut sorted_sign_ins: Vec<_> = user_sign_ins.into_iter()
            .filter_map(|s| s.timestamp().map(|t| (s, t)))
            .collect();
        sorted_sign_ins.sort_by_key(|(_, t)| *t);

        // Get user's audit logs, sorted by time
        let mut user_audit_logs: Vec<_> = audit_logs_by_user.get(&user).cloned().unwrap_or_default()
            .into_iter()
            .filter_map(|a| a.timestamp().map(|t| (a, t)))
            .collect();
        user_audit_logs.sort_by_key(|(_, t)| *t);

        // 3. Create Sessions from Sign-ins
        for (sign_in, session_start) in sorted_sign_ins {
            let session_end = session_start + Duration::minutes(60);

            // Find audit logs in this window
            let mut session_activities = Vec::new();
            
            for (audit, audit_time) in &user_audit_logs {
                if *audit_time >= session_start && *audit_time <= session_end {
                    session_activities.push((*audit).clone());
                }
            }

            // Create the session
            let mut session = UserSession {
                user: user.clone(),
                start_time: session_start,
                end_time: if session_activities.is_empty() { 
                    session_start 
                } else { 
                    // Safe because we pushed valid audit logs (with timestamps)
                    session_activities.last().and_then(|a| a.timestamp()).unwrap_or(session_start)
                },
                sign_in: (*sign_in).clone(),
                activities: session_activities,
                risk_score: 0.0,
                anomalies: Vec::new(),
            };

            // Calculate basic session risk
            session.risk_score = calculate_session_risk(&session);

            sessions.push(session);
        }
    }

    // Sort all sessions by start time
    sessions.sort_by(|a, b| b.start_time.cmp(&a.start_time));
    sessions
}

fn calculate_session_risk(session: &UserSession) -> f64 {
    let mut score = 0.0;

    // 1. Sign-in Risk
    match session.sign_in.risk_level_aggregated.as_deref() {
        Some("High") => score += 50.0,
        Some("Medium") => score += 20.0,
        Some("Low") => score += 5.0,
        _ => {}
    }

    // 2. Activity Risk
    for activity in &session.activities {
        if let Some(op) = &activity.operation {
             match op.as_str() {
                "New-InboxRule" | "Set-InboxRule" => score += 30.0,
                "Add-MsolRoleMember" | "Add-RoleGroupMember" => score += 40.0,
                "Consent to application" => score += 25.0,
                "FileDeleted" => score += 1.0, // Cumulative risk
                _ => {}
             }
        }
    }

    score
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper to create dummy SignInEntry
    fn mock_signin(user: &str, time: &str) -> SignInEntry {
        // Need to deserialize from JSON or construct manually. 
        // Manually constructing struct with Option fields is verbose but clear.
        // Simplified via serde_json for brevity in test if possible, or manual struct init.
        // Let's use manual init.
        crate::types::SignInEntry {
            time_generated: Some(time.to_string()),
            user_principal_name: Some(user.to_string()),
            user_id: None,
            client_app_used: None,
            user_agent: None,
            ip_address: None,
            location: None,
            device_detail: None,
            risk_detail: None,
            risk_level_aggregated: None,
            risk_level_during_sign_in: None,
            risk_state: None,
            conditional_access_status: None,
            app_display_name: None,
            resource_display_name: None,
            result_type: None,
            result_description: None,
            category: None,
        }
    }

    fn mock_audit(user: &str, time: &str, op: &str) -> AuditLogEntry {
        crate::types::AuditLogEntry {
            creation_time: Some(time.to_string()),
            operation: Some(op.to_string()),
            user_id: Some(user.to_string()),
            client_ip: None,
            result_status: None,
            parameters: None,
            extended_properties: None,
            user_agent: None,
            workload: None, // Added field
            object_id: None, // Added field
            category: None,
        }
    }

    #[test]
    fn test_reconstruct_session_basic() {
        let signins = vec![mock_signin("alice@example.com", "2023-01-01T10:00:00Z")];
        let audits = vec![
            mock_audit("alice@example.com", "2023-01-01T10:30:00Z", "FileDeleted"),
            mock_audit("alice@example.com", "2023-01-01T11:01:00Z", "FileDeleted"), // > 60 mins, should be excluded
        ];
        
        let sessions = reconstruct_sessions(&signins, &audits);
        
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].activities.len(), 1); // Only the 10:30 event
        assert_eq!(sessions[0].activities[0].operation, Some("FileDeleted".to_string()));
    }

    #[test]
    fn test_reconstruct_session_multi_user() {
        let signins = vec![
            mock_signin("alice@example.com", "2023-01-01T10:00:00Z"),
            mock_signin("bob@example.com", "2023-01-01T10:00:00Z"),
        ];
        let audits = vec![
            mock_audit("bob@example.com", "2023-01-01T10:15:00Z", "FileDeleted"),
        ];
        
        let sessions = reconstruct_sessions(&signins, &audits);
        
        // Alice has session with 0 activities
        // Bob has session with 1 activity
        assert_eq!(sessions.len(), 2);
        
        let bob_session = sessions.iter().find(|s| s.user == "bob@example.com").unwrap();
        assert_eq!(bob_session.activities.len(), 1);
        
        let alice_session = sessions.iter().find(|s| s.user == "alice@example.com").unwrap();
        assert_eq!(alice_session.activities.len(), 0);
    }
}
