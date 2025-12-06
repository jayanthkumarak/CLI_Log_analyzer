//! M365 Log Analyzer - High-performance security log analysis tool
//!
//! Analyzes Microsoft 365 security logs and generates detailed HTML reports.

mod analyzer;
mod parser;
mod report;
mod types;

use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "m365-analyzer")]
#[command(about = "High-performance M365 security log analyzer")]
#[command(version)]
struct Args {
    /// Input CSV file(s) to analyze
    #[arg(required = true)]
    input: Vec<PathBuf>,

    /// Output HTML report file
    #[arg(short, long, default_value = "report.html")]
    output: PathBuf,

    /// Anomaly detection threshold (0.0-1.0)
    #[arg(short, long, default_value = "0.1")]
    threshold: f64,
}

fn main() -> Result<()> {
    let args = Args::parse();

    eprintln!("M365 Security Log Analyzer v{}", env!("CARGO_PKG_VERSION"));
    eprintln!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    // Parse all input files
    let mut all_entries = Vec::new();
    for input_path in &args.input {
        eprintln!("📂 Parsing: {}", input_path.display());
        let entries = parser::parse_csv(input_path)?;
        eprintln!("   └─ {} entries loaded", entries.len());
        all_entries.extend(entries);
    }

    eprintln!("\n📊 Analyzing {} total entries...", all_entries.len());

    // Run analysis
    let results = analyzer::analyze(&all_entries, args.threshold)?;

    eprintln!("   └─ {} anomalies detected", results.anomalies.len());
    eprintln!("   └─ {} security insights", results.insights.len());

    // Generate report
    eprintln!("\n📝 Generating report: {}", args.output.display());
    report::generate_html(&results, &args.output)?;

    eprintln!("\n✅ Done! Open {} in your browser.", args.output.display());

    Ok(())
}
