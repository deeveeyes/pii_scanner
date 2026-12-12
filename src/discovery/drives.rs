use std::collections::HashSet;
use std::path::{Path, PathBuf};

use sysinfo::Disks;

use crate::config::ScanConfig;

const VIRTUAL_OR_NETWORK_FS: &[&str] = &[
    "nfs", "cifs", "smb", "smbfs", "webdav", "9p", "tmpfs", "devtmpfs", "proc", "sysfs",
    "cgroup", "cgroup2", "overlay", "squashfs", "ramfs", "iso9660", "udf",
];

pub fn discover_drives(config: &ScanConfig) -> Vec<PathBuf> {
    let disks = Disks::new_with_refreshed_list();
    let candidates = disks.list().iter().filter_map(|disk| {
        if disk.total_space() == 0 {
            return None;
        }
        if disk.is_removable() && !config.include_removable {
            return None;
        }
        let fs_name = disk.file_system().to_string_lossy().to_ascii_lowercase();
        if VIRTUAL_OR_NETWORK_FS.contains(&fs_name.as_str()) {
            return None;
        }
        Some(disk.mount_point().to_path_buf())
    });

    filter_and_dedup_mounts(candidates, &config.drives_filter)
}

pub(crate) fn filter_and_dedup_mounts<I>(mounts: I, drives_filter: &[String]) -> Vec<PathBuf>
where
    I: IntoIterator<Item = PathBuf>,
{
    let normalized_filters: HashSet<String> = drives_filter
        .iter()
        .filter_map(|raw| normalize_drive_spec(raw))
        .collect();
    let has_filter = !drives_filter.is_empty();

    let mut seen = HashSet::new();
    let mut result = Vec::new();

    for mount in mounts {
        let Some(norm_mount) = normalize_mount_path(&mount) else {
            continue;
        };

        if has_filter && !normalized_filters.contains(&norm_mount) {
            continue;
        }

        if seen.insert(norm_mount) {
            result.push(mount);
        }
    }

    result
}

pub(crate) fn normalize_mount_path(path: &Path) -> Option<String> {
    normalize_drive_spec(&path.to_string_lossy())
}

pub(crate) fn normalize_drive_spec(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let bytes = trimmed.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_alphabetic() {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        return Some(format!("{drive}:\\"));
    }

    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rest = trimmed[2..].replace('/', "\\");
        if rest.is_empty() || rest == "\\" {
            return Some(format!("{drive}:\\"));
        }
        let rest_trimmed = rest.trim_end_matches('\\');
        let rest_norm = if cfg!(windows) {
            rest_trimmed.to_ascii_lowercase()
        } else {
            rest_trimmed.to_string()
        };
        return Some(format!("{drive}:{rest_norm}"));
    }

    if trimmed == "/" {
        return Some("/".to_string());
    }

    let normalized = if cfg!(windows) {
        trimmed.replace('/', "\\")
    } else {
        trimmed.to_string()
    };

    if normalized == "\\" {
        return Some(normalized);
    }

    let stripped = normalized.trim_end_matches(['/', '\\']);
    if stripped.is_empty() {
        Some(normalized[..1].to_string())
    } else if cfg!(windows) {
        Some(stripped.to_ascii_lowercase())
    } else {
        Some(stripped.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_drive_spec_handles_windows_variants_and_case() {
        assert_eq!(normalize_drive_spec("c").as_deref(), Some("C:\\"));
        assert_eq!(normalize_drive_spec("C").as_deref(), Some("C:\\"));
        assert_eq!(normalize_drive_spec("c:").as_deref(), Some("C:\\"));
        assert_eq!(normalize_drive_spec("C:").as_deref(), Some("C:\\"));
        assert_eq!(normalize_drive_spec("C:\\").as_deref(), Some("C:\\"));
        assert_eq!(normalize_drive_spec("c:/").as_deref(), Some("C:\\"));
        assert_eq!(normalize_drive_spec(" d:\\ ").as_deref(), Some("D:\\"));
        assert_eq!(normalize_drive_spec("/").as_deref(), Some("/"));
        assert_eq!(
            normalize_drive_spec("/mnt/data/").as_deref(),
            Some(if cfg!(windows) {
                "\\mnt\\data"
            } else {
                "/mnt/data"
            })
        );
        assert_eq!(normalize_drive_spec("   "), None);
    }

    #[test]
    fn filter_and_dedup_mounts_filters_and_deduplicates() {
        let mounts = vec![
            PathBuf::from("C:\\"),
            PathBuf::from("c:\\"),
            PathBuf::from("D:\\"),
            PathBuf::from("E:\\"),
        ];

        let filtered = filter_and_dedup_mounts(
            mounts.clone(),
            &["c".to_string(), "D:".to_string(), "C:\\".to_string()],
        );
        assert_eq!(filtered, vec![PathBuf::from("C:\\"), PathBuf::from("D:\\")]);

        let unfiltered = filter_and_dedup_mounts(mounts, &[]);
        assert_eq!(
            unfiltered,
            vec![
                PathBuf::from("C:\\"),
                PathBuf::from("D:\\"),
                PathBuf::from("E:\\"),
            ]
        );
    }

    #[test]
    fn discover_drives_runs_without_panicking() {
        let cfg = ScanConfig::for_roots(vec![]);
        let _drives = discover_drives(&cfg);
    }
}
