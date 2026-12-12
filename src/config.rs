use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use clap::Parser;

pub const DEFAULT_MAX_FILE_SIZE: u64 = 52_428_800; // 50 MiB
pub const DEFAULT_OUTPUT_PATH: &str = "pii_findings.csv";
pub const DEFAULT_CACHE_DB_PATH: &str = ".pii_scanner_cache.db";

pub const DEFAULT_ALLOWED_EXTENSIONS: &[&str] = &[
    "txt", "csv", "tsv", "json", "xml", "log", "md", "eml", "docx", "xlsx", "xls", "pptx", "pdf",
];

pub const DEFAULT_EXCLUDED_DIR_NAMES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "venv",
    ".venv",
    "__pycache__",
    "$recycle.bin",
    "system volume information",
];

#[derive(Parser, Debug, Clone)]
#[command(
    name = "pii_scanner",
    version,
    about = "Strictly offline cross-platform local PII scanner"
)]
pub struct Cli {
    /// Optional positional scan root files or directories.
    #[arg(value_name = "PATHS")]
    pub positional_paths: Vec<PathBuf>,

    /// Additional scan root files or directories (comma-separated or repeated).
    #[arg(long = "paths", value_name = "PATH", value_delimiter = ',')]
    pub paths: Vec<PathBuf>,

    /// Filter drive enumeration to specific drives (e.g. C:\, D:, /). Ignored if explicit paths are provided.
    #[arg(long = "drives", value_name = "DRIVE", value_delimiter = ',')]
    pub drives: Vec<String>,

    /// Include removable drives (USB/external) during automatic drive discovery.
    #[arg(long)]
    pub include_removable: bool,

    /// Output CSV report path.
    #[arg(
        short = 'o',
        long,
        value_name = "PATH",
        default_value = DEFAULT_OUTPUT_PATH
    )]
    pub output: PathBuf,

    /// SQLite incremental cache database path.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_CACHE_DB_PATH)]
    pub cache_db: PathBuf,

    /// Ignore incremental cache skip checks and re-scan all discovered files.
    #[arg(long)]
    pub rescan: bool,

    /// Output raw unmasked PII values in the masked_value column (emits terminal warning).
    #[arg(long)]
    pub unmask: bool,

    /// Redact Aadhaar fully as XXXX-XXXX-XXXX instead of XXXX-XXXX-1234 (no-op if --unmask is set).
    #[arg(long)]
    pub strict_mask: bool,

    /// Maximum file size in bytes to scan.
    #[arg(long, value_name = "BYTES", default_value_t = DEFAULT_MAX_FILE_SIZE)]
    pub max_size: u64,

    /// Optional worker thread count for the Rayon pool.
    #[arg(long, value_name = "N")]
    pub threads: Option<usize>,

    /// Disable the interactive progress bar.
    #[arg(long)]
    pub no_progress: bool,

    /// Optional extra .scannerignore-format file path.
    #[arg(long, value_name = "PATH")]
    pub ignore_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub roots: Vec<PathBuf>,
    pub drives_filter: Vec<String>,
    pub include_removable: bool,
    pub output_path: PathBuf,
    pub cache_db_path: PathBuf,
    pub rescan: bool,
    pub unmask: bool,
    pub strict_mask: bool,
    pub max_file_size: u64,
    pub threads: Option<usize>,
    pub show_progress: bool,
    pub extra_ignore_file: Option<PathBuf>,
    pub allowed_extensions: HashSet<String>,
    pub excluded_dir_names: HashSet<String>,
}

impl ScanConfig {
    pub fn default_allowed_extensions() -> HashSet<String> {
        DEFAULT_ALLOWED_EXTENSIONS
            .iter()
            .map(|ext| (*ext).to_string())
            .collect()
    }

    pub fn default_excluded_dir_names() -> HashSet<String> {
        DEFAULT_EXCLUDED_DIR_NAMES
            .iter()
            .map(|name| (*name).to_string())
            .collect()
    }

    pub fn from_cli(cli: Cli) -> Self {
        let mut roots = cli.positional_paths;
        roots.extend(cli.paths);

        Self {
            roots,
            drives_filter: cli.drives,
            include_removable: cli.include_removable,
            output_path: cli.output,
            cache_db_path: cli.cache_db,
            rescan: cli.rescan,
            unmask: cli.unmask,
            strict_mask: cli.strict_mask,
            max_file_size: cli.max_size,
            threads: cli.threads,
            show_progress: !cli.no_progress,
            extra_ignore_file: cli.ignore_file,
            allowed_extensions: Self::default_allowed_extensions(),
            excluded_dir_names: Self::default_excluded_dir_names(),
        }
    }

    pub fn for_roots(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            drives_filter: Vec::new(),
            include_removable: false,
            output_path: PathBuf::from(DEFAULT_OUTPUT_PATH),
            cache_db_path: PathBuf::from(DEFAULT_CACHE_DB_PATH),
            rescan: false,
            unmask: false,
            strict_mask: false,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            threads: None,
            show_progress: false,
            extra_ignore_file: None,
            allowed_extensions: Self::default_allowed_extensions(),
            excluded_dir_names: Self::default_excluded_dir_names(),
        }
    }

    pub fn is_extension_allowed(&self, ext: &str) -> bool {
        self.allowed_extensions
            .contains(&ext.to_ascii_lowercase())
    }

    /// Evaluates default OS/developer exclusions against a path relative to its scan root.
    ///
    /// Never pass an unstripped absolute path with ancestor OS temp directories (e.g.
    /// `%LOCALAPPDATA%\Temp` or `/tmp`); strip the scan root first so explicit scan roots inside
    /// temporary directories are never rejected by ancestor path components.
    pub fn is_excluded_relative(&self, rel_path: &Path) -> bool {
        let parts = normalized_normal_components(rel_path);
        if parts.is_empty() {
            return false;
        }

        if parts.iter().any(|p| self.excluded_dir_names.contains(p)) {
            return true;
        }

        // Consecutive path components matched anywhere under a root.
        if parts
            .windows(3)
            .any(|w| w[0] == "appdata" && w[1] == "local" && w[2] == "temp")
        {
            return true;
        }
        if parts
            .windows(2)
            .any(|w| w[0] == "library" && w[1] == "caches")
        {
            return true;
        }

        // Windows drive-root subpaths relative to scan root.
        matches!(
            parts[0].as_str(),
            "windows" | "program files" | "program files (x86)"
        )
    }

    /// Evaluates exclusions for a relative path under a specific `root`, additionally excluding
    /// Unix top-level virtual/system directories (`/proc`, `/sys`, `/dev`, `/run`, `/tmp`) when
    /// scanning `/`.
    pub fn is_excluded_relative_for_root(&self, root: &Path, rel_path: &Path) -> bool {
        if self.is_excluded_relative(rel_path) {
            return true;
        }

        if is_unix_filesystem_root(root) {
            let parts = normalized_normal_components(rel_path);
            if let Some(first) = parts.first()
                && matches!(first.as_str(), "proc" | "sys" | "dev" | "run" | "tmp")
            {
                return true;
            }
        }

        false
    }

    /// Strips `root` from `abs_path` and checks `is_excluded_relative_for_root`.
    /// Returns `false` if `abs_path` equals `root` or does not have `root` as a prefix.
    pub fn is_excluded_path(&self, root: &Path, abs_path: &Path) -> bool {
        match abs_path.strip_prefix(root) {
            Ok(rel_path) => self.is_excluded_relative_for_root(root, rel_path),
            Err(_) => false,
        }
    }
}

fn normalized_normal_components(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(segment) => Some(segment.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn is_unix_filesystem_root(root: &Path) -> bool {
    root == Path::new("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_config_for_roots_sets_defaults() {
        let root = PathBuf::from("sample_root");
        let cfg = ScanConfig::for_roots(vec![root.clone()]);

        assert_eq!(cfg.roots, vec![root]);
        assert!(cfg.drives_filter.is_empty());
        assert!(!cfg.include_removable);
        assert_eq!(cfg.output_path, PathBuf::from(DEFAULT_OUTPUT_PATH));
        assert_eq!(cfg.cache_db_path, PathBuf::from(DEFAULT_CACHE_DB_PATH));
        assert!(!cfg.rescan);
        assert!(!cfg.unmask);
        assert!(!cfg.strict_mask);
        assert_eq!(cfg.max_file_size, DEFAULT_MAX_FILE_SIZE);
        assert_eq!(cfg.threads, None);
        assert!(!cfg.show_progress);
        assert_eq!(cfg.extra_ignore_file, None);

        for ext in [
            "txt", "csv", "tsv", "json", "xml", "log", "md", "eml", "docx", "xlsx", "xls", "pptx",
            "pdf",
        ] {
            assert!(cfg.is_extension_allowed(ext), "expected {ext} allowed");
            assert!(
                cfg.is_extension_allowed(&ext.to_ascii_uppercase()),
                "expected uppercase {ext} allowed"
            );
        }
        assert!(!cfg.is_extension_allowed("png"));
        assert!(!cfg.is_extension_allowed("jpg"));
        assert!(!cfg.is_extension_allowed("exe"));
    }

    #[test]
    fn cli_try_parse_from_parses_all_flags_and_merges_paths() {
        let cli = Cli::try_parse_from([
            "pii_scanner",
            "pos_a",
            "pos_b",
            "--paths",
            "flag_a,flag_b",
            "--drives",
            "C:\\,D:",
            "--include-removable",
            "--output",
            "out.csv",
            "--cache-db",
            "cache.sqlite",
            "--rescan",
            "--unmask",
            "--strict-mask",
            "--max-size",
            "1048576",
            "--threads",
            "4",
            "--no-progress",
            "--ignore-file",
            ".customignore",
        ])
        .expect("CLI flags should parse");

        let cfg = ScanConfig::from_cli(cli);
        assert_eq!(
            cfg.roots,
            vec![
                PathBuf::from("pos_a"),
                PathBuf::from("pos_b"),
                PathBuf::from("flag_a"),
                PathBuf::from("flag_b"),
            ]
        );
        assert_eq!(cfg.drives_filter, vec!["C:\\", "D:"]);
        assert!(cfg.include_removable);
        assert_eq!(cfg.output_path, PathBuf::from("out.csv"));
        assert_eq!(cfg.cache_db_path, PathBuf::from("cache.sqlite"));
        assert!(cfg.rescan);
        assert!(cfg.unmask);
        assert!(cfg.strict_mask);
        assert_eq!(cfg.max_file_size, 1_048_576);
        assert_eq!(cfg.threads, Some(4));
        assert!(!cfg.show_progress);
        assert_eq!(cfg.extra_ignore_file, Some(PathBuf::from(".customignore")));
    }

    #[test]
    fn cli_defaults_match_spec() {
        let cli = Cli::try_parse_from(["pii_scanner"]).expect("default CLI should parse");
        let cfg = ScanConfig::from_cli(cli);

        assert!(cfg.roots.is_empty());
        assert!(cfg.drives_filter.is_empty());
        assert!(!cfg.include_removable);
        assert_eq!(cfg.output_path, PathBuf::from("pii_findings.csv"));
        assert_eq!(cfg.cache_db_path, PathBuf::from(".pii_scanner_cache.db"));
        assert!(!cfg.rescan);
        assert!(!cfg.unmask);
        assert!(!cfg.strict_mask);
        assert_eq!(cfg.max_file_size, 52_428_800);
        assert_eq!(cfg.threads, None);
        assert!(cfg.show_progress);
        assert_eq!(cfg.extra_ignore_file, None);
    }

    #[test]
    fn relative_exclusions_match_os_and_dev_paths() {
        let cfg = ScanConfig::for_roots(vec![]);

        assert!(!cfg.is_excluded_relative(Path::new("")));
        assert!(!cfg.is_excluded_relative(Path::new(".")));
        assert!(!cfg.is_excluded_relative(Path::new("docs/report.pdf")));

        assert!(cfg.is_excluded_relative(Path::new(".git/config")));
        assert!(cfg.is_excluded_relative(Path::new("repo/node_modules/pkg/index.json")));
        assert!(cfg.is_excluded_relative(Path::new("project/TARGET/debug/log.txt")));
        assert!(cfg.is_excluded_relative(Path::new("app/.venv/lib/site.txt")));
        assert!(cfg.is_excluded_relative(Path::new("app/venv/lib/site.txt")));
        assert!(cfg.is_excluded_relative(Path::new("app/__pycache__/mod.txt")));
        assert!(cfg.is_excluded_relative(Path::new("$Recycle.Bin/item.txt")));
        assert!(cfg.is_excluded_relative(Path::new("System Volume Information/meta.txt")));

        assert!(cfg.is_excluded_relative(Path::new("Windows/System32/drivers/etc/hosts")));
        assert!(cfg.is_excluded_relative(Path::new("Program Files/App/readme.txt")));
        assert!(cfg.is_excluded_relative(Path::new("Program Files (x86)/App/readme.txt")));
        assert!(cfg.is_excluded_relative(Path::new("Users/alice/AppData/Local/Temp/tmp1.txt")));
        assert!(cfg.is_excluded_relative(Path::new("Users/alice/Library/Caches/cache.txt")));

        // Nested 'windows' directory inside a project is not a drive-root subpath
        assert!(!cfg.is_excluded_relative(Path::new("src/windows/mod.txt")));
    }

    #[test]
    fn relative_exclusions_do_not_reject_temp_or_tmp_ancestors() {
        let cfg = ScanConfig::for_roots(vec![]);

        let win_temp_root = Path::new(r"C:\Users\alice\AppData\Local\Temp\pii_test_fixture");
        let win_temp_file =
            Path::new(r"C:\Users\alice\AppData\Local\Temp\pii_test_fixture\notes\data.txt");
        assert!(!cfg.is_excluded_path(win_temp_root, win_temp_root));
        assert!(!cfg.is_excluded_path(win_temp_root, win_temp_file));

        let win_nested_git =
            Path::new(r"C:\Users\alice\AppData\Local\Temp\pii_test_fixture\.git\HEAD");
        assert!(cfg.is_excluded_path(win_temp_root, win_nested_git));

        let unix_tmp_root = Path::new("/tmp/pii_test_fixture");
        let unix_tmp_file = Path::new("/tmp/pii_test_fixture/sub/data.txt");
        let unix_tmp_dev_subdir = Path::new("/tmp/pii_test_fixture/tmp/data.txt");
        assert!(!cfg.is_excluded_path(unix_tmp_root, unix_tmp_root));
        assert!(!cfg.is_excluded_path(unix_tmp_root, unix_tmp_file));
        assert!(!cfg.is_excluded_path(unix_tmp_root, unix_tmp_dev_subdir));

        // When scanning Unix '/', /proc, /sys, /dev, /run, /tmp are excluded
        let unix_root = Path::new("/");
        assert!(cfg.is_excluded_path(unix_root, Path::new("/proc/1/status")));
        assert!(cfg.is_excluded_path(unix_root, Path::new("/tmp/anything.txt")));
        assert!(cfg.is_excluded_path(unix_root, Path::new("/Library/Caches/foo.txt")));
        assert!(!cfg.is_excluded_path(unix_root, Path::new("/home/alice/notes.txt")));
    }
}
