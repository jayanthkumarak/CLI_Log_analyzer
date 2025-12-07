use crate::types::{LogDataSet, BehavioralProfile, UserSession};
use std::collections::{HashMap, HashSet};

/// Analyzes behavior across the entire dataset to detect anomalies and build profiles.
pub fn analyze_behavior(dataset: &LogDataSet, sessions: &[UserSession]) -> Vec<BehavioralProfile> {
    let mut profiles: Vec<BehavioralProfile> = Vec::new();

    // 1. Build Frequency Maps (UEBA-Lite)
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut ua_counts: HashMap<String, usize> = HashMap::new();
    let mut country_counts: HashMap<String, usize> = HashMap::new();
    let mut op_counts: HashMap<String, usize> = HashMap::new();

    let total_signins = dataset.sign_ins.len();
    let total_audit = dataset.audit_logs.len();

    for s in &dataset.sign_ins {
        if let Some(ip) = &s.ip_address { *ip_counts.entry(ip.clone()).or_default() += 1; }
        if let Some(ua) = &s.user_agent { *ua_counts.entry(ua.clone()).or_default() += 1; }
        if let Some(loc) = &s.location { *country_counts.entry(loc.clone()).or_default() += 1; }
    }
    for a in &dataset.audit_logs {
        if let Some(op) = &a.operation { *op_counts.entry(op.clone()).or_default() += 1; }
        if let Some(ip) = &a.client_ip { *ip_counts.entry(ip.clone()).or_default() += 1; }
    }

    // Define "Rare" Threshold (e.g., < 1% of traffic)
    let is_rare = |count: usize, total: usize| -> bool {
        if total < 100 { count == 1 } else { (count as f64 / total as f64) < 0.01 }
    };

    // 2. Build Profiles per User
    let mut user_sessions_map: HashMap<&str, Vec<&UserSession>> = HashMap::new();
    for s in sessions {
        user_sessions_map.entry(&s.user).or_default().push(s);
    }

    // Get unique users
    let mut all_users: HashSet<String> = HashSet::new();
    for s in &dataset.sign_ins { 
        if let Some(u) = &s.user_principal_name { all_users.insert(u.clone()); }
    }
    for a in &dataset.audit_logs { 
        all_users.insert(a.user().to_string()); 
    }

    for user in all_users {
        let mut profile = BehavioralProfile {
            user: user.clone(),
            risk_score: 0.0,
            rare_events: Vec::new(),
        };

        if let Some(user_sessions) = user_sessions_map.get(user.as_str()) {
            for s in user_sessions {
                profile.risk_score += s.risk_score;
                
                // Check IP Rarity
                if let Some(ip) = &s.sign_in.ip_address {
                     if is_rare(*ip_counts.get(ip).unwrap_or(&0), total_signins + total_audit) {
                        profile.rare_events.push(format!("Rare IP: {}", ip));
                        profile.risk_score += 10.0;
                    }
                }

                // Check UA Rarity
                if let Some(ua) = &s.sign_in.user_agent {
                     if is_rare(*ua_counts.get(ua).unwrap_or(&0), total_signins) {
                        profile.rare_events.push(format!("Rare UA: {}", ua));
                        profile.risk_score += 5.0;
                    }
                }

                // Check Location Rarity
                if let Some(loc) = &s.sign_in.location {
                     if is_rare(*country_counts.get(loc).unwrap_or(&0), total_signins) {
                        profile.rare_events.push(format!("Rare Location: {}", loc));
                        profile.risk_score += 20.0;
                    }
                }
            }
        }

        profile.rare_events.sort();
        profile.rare_events.dedup();
        profiles.push(profile);
    }

    profiles.sort_by(|a, b| b.risk_score.partial_cmp(&a.risk_score).unwrap());
    profiles
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_signin(user: &str, risk: &str, ip: &str) -> crate::types::SignInEntry {
        crate::types::SignInEntry {
            time_generated: Some("2023-01-01T12:00:00Z".to_string()),
            user_principal_name: Some(user.to_string()),
            user_id: None,
            client_app_used: None,
            user_agent: Some("TestAgent".to_string()),
            ip_address: Some(ip.to_string()),
            location: Some("US".to_string()),
            device_detail: None,
            risk_detail: None,
            risk_level_aggregated: Some(risk.to_string()),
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

    fn mock_session(user: &str, risk_score: f64, ip: &str) -> UserSession {
        // Construct a session with minimal fields for behavior testing
        let signin = mock_signin(user, "Low", ip);
        UserSession {
            user: user.to_string(),
            start_time: chrono::Utc::now(),
            end_time: chrono::Utc::now(),
            activities: Vec::new(),
            risk_score,
            sign_in: signin,
            anomalies: Vec::new(),
        }
    }

    #[test]
    fn test_analyze_behavior_rarity() {
        let mut dataset = LogDataSet::default();
        // 100 signins from IP A (Common)
        for _ in 0..100 {
            dataset.sign_ins.push(mock_signin("user1", "Low", "1.1.1.1"));
        }
        // 1 signin from IP B (Rare)
        dataset.sign_ins.push(mock_signin("user2@example.com", "Low", "2.2.2.2"));

        let sessions = vec![
            mock_session("user1@example.com", 0.0, "1.1.1.1"),
            mock_session("user2@example.com", 0.0, "2.2.2.2"),
        ];

        let profiles = analyze_behavior(&dataset, &sessions);

        // Find user2 profile
        let user2_profile = profiles.iter().find(|p| p.user == "user2@example.com");
        assert!(user2_profile.is_some());
        let p = user2_profile.unwrap();
        
        // Should have "Rare IP" event and elevated risk score
        assert!(p.rare_events.iter().any(|e| e.contains("Rare IP")));
        assert!(p.risk_score >= 10.0);
    }
}
