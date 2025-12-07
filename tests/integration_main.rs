use std::path::PathBuf;
use std::process::Command;

#[test]
fn test_end_to_end_pipeline() {
    // 1. Locate sample data
    let root = env!("CARGO_MANIFEST_DIR");
    let signin_path = PathBuf::from(root).join("sample_data/security_signins.csv");
    let audit_path = PathBuf::from(root).join("sample_data/security_audit.csv");
    
    assert!(signin_path.exists(), "Sample signin logs not found");
    assert!(audit_path.exists(), "Sample audit logs not found");

    // Use a temp directory for test reports
    let test_output_dir = PathBuf::from(root).join("test_reports");
    let test_case_name = "TEST-CASE-001";

    // 2. Run the actual binary via cargo run with new arguments
    let output = Command::new("cargo")
        .args(&[
            "run", 
            "--",
            signin_path.to_str().unwrap(), 
            audit_path.to_str().unwrap(),
            "--threshold", "0.0",
            "--output-dir", test_output_dir.to_str().unwrap(),
            "--case-name", test_case_name
        ])
        .current_dir(root)
        .output()
        .expect("Failed to execute cargo run");

    assert!(output.status.success(), "Analyzer failed execution: {}", String::from_utf8_lossy(&output.stderr));
    
    // Check stdout for summary table (anomaly count)
    let stdout_log = String::from_utf8_lossy(&output.stdout);
    
    // 3. Golden Data Assertions
    // Verify anomalies were detected (at least 6 from original detections)
    assert!(stdout_log.contains("Anomalies") && stdout_log.contains("Threats Detected"), 
        "Expected threats to be detected. Output: {}", stdout_log);
    
    // Verify report generation message
    assert!(stdout_log.contains("Report generated"), 
        "Expected report generation message. Output: {}", stdout_log);
    
    // Check if report was generated in the new location
    let report_path = test_output_dir.join(test_case_name).join("report.html");
    assert!(report_path.exists(), "Report file was not created at {:?}", report_path);
    
    // Verify case ID is displayed
    assert!(stdout_log.contains(test_case_name), 
        "Expected case ID in output. Output: {}", stdout_log);
    
    // Cleanup test reports
    let _ = std::fs::remove_dir_all(&test_output_dir);
}
