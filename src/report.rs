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
pub fn generate_html(results: &AnalysisResults, output_path: &Path) -> Result<()> {
    let mut file = File::create(output_path)?;

    write!(file, "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")?;
    write!(file, "<meta charset=\"UTF-8\">\n")?;
    write!(file, "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n")?;
    write!(file, "<title>M365 Security Report</title>\n")?;
    write!(file, "<style>{}</style>\n", CSS)?;
    write!(file, "</head>\n<body>\n<div class=\"container\">\n")?;

    // Header
    write!(file, "<h1>🛡️ M365 Security Report</h1>\n")?;
    write!(
        file,
        "<p class=\"subtitle\">{} entries analyzed • {} to {}</p>\n",
        results.statistics.total_entries, results.time_range.0, results.time_range.1
    )?;

    // Statistics Grid
    write!(file, "<div class=\"grid grid-4\">\n")?;
    write_stat(&mut file, "Users", results.statistics.unique_users, "stat-users")?;
    write_stat(&mut file, "IPs", results.statistics.unique_ips, "stat-ips")?;
    write_stat(&mut file, "Locations", results.statistics.unique_locations, "stat-locations")?;
    write_stat(&mut file, "Failed Logins", results.statistics.failed_logins, "stat-failed")?;
    write_stat(&mut file, "High Risk", results.statistics.high_risk_events, "stat-risk")?;
    write_stat(&mut file, "Medium Risk", results.statistics.medium_risk_events, "stat-risk")?;
    write_stat(&mut file, "CA Blocks", results.statistics.ca_blocks, "stat-failed")?;
    write_stat(&mut file, "Success", results.statistics.successful_logins, "stat-ips")?;
    write!(file, "</div>\n")?;

    // Anomalies Section
    write!(file, "<div class=\"card\">\n")?;
    write!(file, "<div class=\"section-header\">\n")?;
    write!(file, "<h2>⚠️ Detected Anomalies</h2>\n")?;
    write!(file, "<span class=\"count-badge\">{}</span>\n", results.anomalies.len())?;
    write!(file, "</div>\n")?;

    if results.anomalies.is_empty() {
        write!(file, "<div class=\"empty-state\">✅ No anomalies detected</div>\n")?;
    } else {
        for anomaly in &results.anomalies {
            write!(
                file,
                "<div class=\"anomaly {}\">\n",
                anomaly.severity.css_class()
            )?;
            write!(
                file,
                "<div style=\"display:flex;justify-content:space-between;align-items:center\">\n"
            )?;
            write!(file, "<h3>{}</h3>\n", anomaly.anomaly_type)?;
            write!(
                file,
                "<span class=\"badge {}\">{}</span>\n",
                anomaly.severity.css_class(),
                anomaly.severity.as_str()
            )?;
            write!(file, "</div>\n")?;
            write!(file, "<p>{}</p>\n", anomaly.description)?;
            write!(
                file,
                "<p style=\"color:var(--text-secondary);font-size:0.875rem;margin-top:0.5rem\">💡 {}</p>\n",
                anomaly.recommendation
            )?;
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
