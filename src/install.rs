//! Installation helpers: default config file and systemd unit.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub const UNIT_NAME: &str = "portguard.service";
pub const UNIT_DIR: &str = "/etc/systemd/system";

/// Default config written by `portguard init-config`. Uses the same values
/// as the built-in defaults of `config::parse`.
pub const DEFAULT_CONFIG: &str = r#"# portguard configuration. See README.md / prd.md section 3.
# Run `pgctl reload` after manual edits. Comments are lost when the daemon writes back.

default_mode: monitor           # mode for unconfigured ports: deny / allow / monitor
protected_ports: [22]           # protected ports, always allow
log_level: info                 # trace / debug / info / warn / error
socket: /run/portguard/portguard.sock
read_group: portguard           # members can query
admin_group: portguard-admin    # members can query and modify
gateway_macs: []                # extra gateway MACs
sample:
  max_sources_per_port: 1000    # max sources recorded per port
  max_age: 7d                   # evict sources not seen for this long
  rate: 100                     # monitor sample limit per port per second, 0 = unlimited
  access_rate: 5                # access-event limit per log rule per second, 0 = off (needs server)

ports: {}
"#;

/// Render the systemd unit for the given binary and config paths.
pub fn render_unit(bin: &Path, config: &Path) -> String {
    format!(
        "[Unit]
Description=portguard nftables inbound port access control
Wants=network-pre.target
Before=network-pre.target
After=local-fs.target

[Service]
Type=simple
ExecStart={bin} run --config {config}
Restart=on-failure
RestartSec=2
RuntimeDirectory=portguard
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
",
        bin = bin.display(),
        config = config.display(),
    )
}

/// Write `content` to `path` with `mode`. Refuses to overwrite an existing
/// file unless `force`. Writes a temp file then renames, so an interrupted
/// write never leaves a truncated file behind.
pub fn write_file(path: &Path, content: &str, mode: u32, force: bool) -> Result<()> {
    if !force && path.exists() {
        bail!(
            "{} already exists, use --force to overwrite",
            path.display()
        );
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir).with_context(|| format!("create directory {}", dir.display()))?;
    let name = path.file_name().context("invalid path")?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
    let result = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        // The umask may have narrowed `mode`; set it explicitly.
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Whether a group exists in the local group database.
pub fn group_exists(name: &str) -> Result<bool> {
    let c = std::ffi::CString::new(name).context("group name contains NUL")?;
    // SAFETY: getgrnam reads a NUL-terminated string; we only test for NULL.
    Ok(unsafe { !libc::getgrnam(c.as_ptr()).is_null() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Mode;

    #[test]
    fn default_config_is_valid() {
        let (c, warnings) = crate::config::parse(DEFAULT_CONFIG, chrono::Utc::now()).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(c.default_mode, Mode::Monitor);
        assert_eq!(c.protected_ports, vec![22]);
        assert!(c.ports.is_empty());
    }

    #[test]
    fn unit_has_exec_start() {
        let u = render_unit(
            Path::new("/usr/local/bin/portguard"),
            Path::new("/etc/portguard/config.yaml"),
        );
        assert!(u.contains(
            "ExecStart=/usr/local/bin/portguard run --config /etc/portguard/config.yaml\n"
        ));
        assert!(u.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn write_file_refuses_overwrite_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/config.yaml");
        write_file(&p, "a", 0o600, false).unwrap();
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_file(&p, "b", 0o600, false).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "a");
        write_file(&p, "b", 0o600, true).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), "b");
        assert_eq!(fs::read_dir(p.parent().unwrap()).unwrap().count(), 1);
    }
}
