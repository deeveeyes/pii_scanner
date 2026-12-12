use clap::Parser;
use tracing_subscriber::EnvFilter;

use pii_scanner::config::{Cli, ScanConfig};
use pii_scanner::pipeline;

fn main() {
    let cli = Cli::parse();

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .init();

    let config = ScanConfig::from_cli(cli);
    match pipeline::run_scan(&config) {
        Ok(summary) => {
            println!(
                "Scan complete: discovered={}, scanned={}, cached_skipped={}, error_skipped={}, findings={}, output={}",
                summary.files_discovered,
                summary.files_scanned,
                summary.files_cached_skipped,
                summary.files_error_skipped,
                summary.findings_count,
                config.output_path.display()
            );
        }
        Err(err) => {
            eprintln!("Error: {err:#}");
            std::process::exit(1);
        }
    }
}
