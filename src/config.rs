//! Detection configuration - thresholds for anomaly detection
//! These can be overridden via CLI arguments

/// Thresholds for password spray detection (T1110.003)
pub const PASSWORD_SPRAY_THRESHOLD: usize = 10;
pub const PASSWORD_SPRAY_WINDOW_MINS: i64 = 30;

/// Thresholds for credential stuffing detection (T1110.004)
pub const CREDENTIAL_STUFFING_FAILURES: usize = 20;

/// Thresholds for MFA fatigue detection
pub const MFA_FATIGUE_THRESHOLD: usize = 5;
pub const MFA_FATIGUE_WINDOW_MINS: i64 = 10;

/// Impossible travel - time window in minutes
/// If user logs in from different countries within this window, flag as suspicious
pub const IMPOSSIBLE_TRAVEL_WINDOW_MINS: i64 = 60;

/// Mass deletion threshold for ransomware detection
pub const MASS_DELETION_THRESHOLD: usize = 50;

/// High volume IP threshold
pub const HIGH_VOLUME_IP_THRESHOLD: usize = 100;

/// Sensitive admin roles for privilege escalation detection
pub const SENSITIVE_ROLES: &[&str] = &[
    "Global Administrator",
    "Exchange Administrator", 
    "SharePoint Administrator",
    "Security Administrator",
    "Privileged Role Administrator",
    "User Administrator",
    "Application Administrator",
    "Cloud Application Administrator",
    "Compliance Administrator",
];

/// Operations that indicate privilege escalation
pub const PRIVILEGE_ESCALATION_OPS: &[&str] = &[
    "Add member to role",
    "Add-MsolRoleMember",
    "Add-RoleGroupMember",
    "Update-RoleManagementPolicyAssignment",
];

/// Suspicious inbox rule parameters indicating BEC or email hiding
pub const EMAIL_HIDING_KEYWORDS: &[&str] = &[
    "MarkAsRead",
    "MoveToFolder",
    "DeleteMessage",
    "ForwardTo",
    "RedirectTo",
    "ForwardAsAttachmentTo",
];

/// Operations for OAuth consent detection
pub const OAUTH_CONSENT_OPS: &[&str] = &[
    "Consent to application",
    "Add service principal",
    "Add delegated permission grant",
    "Add app role assignment",
];
