//! M365 Log Analyzer - High-performance security log analysis tool
//!
//! Analyzes Microsoft 365 security logs and generates detailed HTML reports.

mod analyzer;
mod parser;
mod report;
mod types;
mod session;
mod behavior;
mod config;
mod detections;

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
use colored::*;
use indicatif::{ProgressBar, ProgressStyle};
use comfy_table::{Table, presets::UTF8_FULL, Cell, Color};

#[derive(Parser, Debug)]
#[command(name = "m365-analyzer")]
#[command(about = "High-performance M365 security log analyzer")]
#[command(version)]
struct Args {
    /// Input CSV file(s) to analyze (Sign-in logs or Audit logs)
    #[arg(required = true)]
    input: Vec<PathBuf>,

    /// Custom case name (optional, auto-generated if not provided)
    #[arg(short = 'c', long)]
    case_name: Option<String>,

    /// Output directory for reports (default: ./reports)
    #[arg(short, long, default_value = "reports")]
    output_dir: PathBuf,

    /// Anomaly detection threshold (0.0-1.0)
    #[arg(short, long, default_value = "0.1")]
    threshold: f64,
}

/// Generate a unique case ID based on timestamp
fn generate_case_id() -> String {
    use chrono::Local;
    Local::now().format("CASE-%Y%m%d-%H%M%S").to_string()
}

fn main() -> Result<()> {
    let args = Args::parse();

    println!("{}", "\nM365 Security Log Analyzer".bold().bright_blue());
    println!("{}", "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".dimmed());

    // 1. Loading
    let spinner = ProgressBar::new_spinner();
    spinner.set_style(ProgressStyle::default_spinner()
        .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ ")
        .template("{spinner:.green} {msg}")?);
    spinner.set_message("Parsing log files...");
    spinner.enable_steady_tick(std::time::Duration::from_millis(100));

    let dataset = parser::parse_log_files(&args.input)?;
    spinner.finish_with_message("Logs loaded successfully");

    println!("   ├─ Sign-in Logs: {}", dataset.sign_ins.len().to_string().cyan());
    println!("   └─ Audit Logs:   {}", dataset.audit_logs.len().to_string().cyan());

    // 2. Analysis
    let spinner = ProgressBar::new_spinner();
    spinner.set_style(ProgressStyle::default_spinner()
        .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ ")
        .template("{spinner:.blue} {msg}")?);
    spinner.set_message("Analyzing events...");
    spinner.enable_steady_tick(std::time::Duration::from_millis(80));

    let results = analyzer::analyze(&dataset, args.threshold)?;
    spinner.finish_with_message("Analysis complete");

    // 3. Summary Table
    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec![
        Cell::new("Category").fg(Color::Cyan), 
        Cell::new("Count").fg(Color::Cyan), 
        Cell::new("Status").fg(Color::Cyan)
    ]);

    let anomaly_status = if results.anomalies.is_empty() {
        Cell::new("Clean").fg(Color::Green)
    } else {
        Cell::new("Threats Detected").fg(Color::Red).add_attribute(comfy_table::Attribute::Bold)
    };

    table.add_row(vec![
        Cell::new("Anomalies"),
        Cell::new(results.anomalies.len()),
        anomaly_status
    ]);
    table.add_row(vec![
        Cell::new("Security Insights"),
        Cell::new(results.insights.len()),
        Cell::new("Info").fg(Color::Yellow)
    ]);
     table.add_row(vec![
        Cell::new("High Risk Users"),
        Cell::new(results.user_profiles.iter().filter(|p| p.risk_score > 50.0).count()),
        if results.user_profiles.iter().any(|p| p.risk_score > 50.0) { Cell::new("Critical").fg(Color::Red) } else { Cell::new("None").fg(Color::Green) }
    ]);

    println!("\n{}", table);

    // 4. Report Generation - Create case folder structure
    let case_id = args.case_name.unwrap_or_else(generate_case_id);
    let case_dir = args.output_dir.join(&case_id);
    std::fs::create_dir_all(&case_dir)?;
    
    let output_path = case_dir.join("report.html");
    let source_files: Vec<String> = args.input.iter()
        .map(|p| p.file_name().unwrap_or_default().to_string_lossy().to_string())
        .collect();
    
    report::generate_html(&results, &output_path, &case_id, &source_files)?;

    println!("\n{} Case: {}", "📁".green(), case_id.cyan());
    println!("{} Report generated: {}", "✔".green(), output_path.display().to_string().underline());
    println!("{} Open the report in your browser to investigate.", "➤".yellow());

    Ok(())
}
