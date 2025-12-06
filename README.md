# M365 Security Log Analyzer

A blazing-fast CLI tool for analyzing Microsoft 365 security logs.

## Features

- **Fast**: Analyzes 1M+ rows in under a second
- **Lightweight**: Single 829KB binary, no runtime dependencies
- **Self-contained reports**: Generates HTML with embedded CSS (dark mode)
- **Streaming parsing**: Handles large files without loading into memory

## Installation

```bash
# Build from source
cargo build --release

# Binary will be at target/release/m365-analyzer
```

## Usage

```bash
# Basic usage
./m365-analyzer logs.csv -o report.html

# Multiple files
./m365-analyzer *.csv -o combined_report.html

# Custom threshold for anomaly detection
./m365-analyzer logs.csv --threshold 0.15 -o report.html
```

## Supported Log Types

- Sign-in logs
- Audit logs
- Conditional Access logs
- Any M365 CSV export with standard columns

## Analysis Features

- **Anomaly Detection**
  - Suspicious IP patterns
  - Failed login clustering
  - Multiple location access

- **Security Insights**
  - High-risk user identification
  - Conditional Access policy analysis
  - Risk factor analysis (malware, anonymous IP, etc.)

- **Statistics**
  - Unique users, IPs, locations
  - Risk level distribution
  - Success/failure rates

## Example Output

```
M365 Security Log Analyzer v1.0.0
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📂 Parsing: logs.csv
   └─ 27 entries loaded

📊 Analyzing 27 total entries...
   └─ 0 anomalies detected
   └─ 4 security insights

📝 Generating report: report.html

✅ Done! Open report.html in your browser.
```

## Requirements

- Rust 1.70+ (for building)
- No runtime dependencies

## License

MIT
