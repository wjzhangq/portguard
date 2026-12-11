use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use portguard::config::{self, CONFIG_PATH};
use portguard::install::{self, DEFAULT_CONFIG, UNIT_DIR, UNIT_NAME};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser)]
#[command(name = "portguard", version = env!("PORTGUARD_VERSION"), about = "portguard daemon")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon
    Run {
        #[arg(long, default_value = CONFIG_PATH)]
        config: PathBuf,
    },
    /// Generate the default config file
    InitConfig {
        #[arg(long, default_value = CONFIG_PATH)]
        config: PathBuf,
        /// Overwrite an existing config file
        #[arg(long)]
        force: bool,
    },
    /// Install the systemd service: create groups, generate config if missing, write the unit file
    InstallService {
        #[arg(long, default_value = CONFIG_PATH)]
        config: PathBuf,
        /// Daemon binary path, defaults to the current executable
        #[arg(long)]
        bin: Option<PathBuf>,
        #[arg(long, default_value = UNIT_DIR)]
        unit_dir: PathBuf,
        /// Overwrite an existing unit file
        #[arg(long)]
        force: bool,
        /// Run systemctl enable (does not start the service)
        #[arg(long)]
        enable: bool,
    },
}

fn main() -> Result<()> {
    // Both ring and aws-lc-rs may end up enabled through dependencies, in which
    // case rustls cannot pick a process-level provider on its own and panics.
    // Errors only if a provider is already installed, which is fine.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    match Cli::parse().cmd {
        None => println!("portguard {}", env!("PORTGUARD_VERSION")),
        Some(Cmd::Run { config }) => run(&config)?,
        Some(Cmd::InitConfig { config, force }) => {
            install::write_file(&config, DEFAULT_CONFIG, 0o600, force)?;
            println!("Created {}", config.display());
        }
        Some(Cmd::InstallService {
            config,
            bin,
            unit_dir,
            force,
            enable,
        }) => install_service(&config, bin, &unit_dir, force, enable)?,
    }
    Ok(())
}

fn run(config: &Path) -> Result<()> {
    let code = portguard::daemon::run(config)?;
    if code != 0 {
        // Exit code 75 asks systemd to restart into the new (or restored) binary.
        std::process::exit(code);
    }
    Ok(())
}

fn install_service(
    config: &Path,
    bin: Option<PathBuf>,
    unit_dir: &Path,
    force: bool,
    enable: bool,
) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("root privileges required");
    }
    let bin = match bin {
        Some(b) => b,
        None => std::env::current_exe().context("get current executable path")?,
    };
    for p in [&bin, &config.to_path_buf()] {
        let s = p.to_string_lossy();
        if !p.is_absolute()
            || s.chars()
                .any(|c| c.is_whitespace() || c == '%' || c == '"' || c == '\\')
        {
            bail!("path must be absolute and contain no whitespace, %, quotes or backslashes: {s}");
        }
    }

    let (read_group, admin_group) = if config.exists() {
        let loaded = config::load(config).context("existing config file is invalid")?;
        println!("Keeping existing config {}", config.display());
        (loaded.config.read_group, loaded.config.admin_group)
    } else {
        install::write_file(config, DEFAULT_CONFIG, 0o600, false)?;
        println!("Created {}", config.display());
        ("portguard".to_string(), "portguard-admin".to_string())
    };

    for g in [read_group, admin_group].iter().filter(|g| !g.is_empty()) {
        if install::group_exists(g)? {
            println!("Group {g} already exists");
        } else {
            exec("groupadd", &["--system", g])?;
            println!("Created group {g}");
        }
    }

    let unit = unit_dir.join(UNIT_NAME);
    install::write_file(&unit, &install::render_unit(&bin, config), 0o644, force)?;
    println!("Wrote {}", unit.display());

    exec("systemctl", &["daemon-reload"])?;
    if enable {
        exec("systemctl", &["enable", UNIT_NAME])?;
        println!("Enabled {UNIT_NAME}, it will start on next boot");
    } else {
        println!("Run `systemctl enable --now {UNIT_NAME}` to enable and start it");
    }
    Ok(())
}

fn exec(prog: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(prog)
        .args(args)
        .status()
        .with_context(|| format!("run {prog}"))?;
    if !status.success() {
        bail!("{prog} {} failed: {status}", args.join(" "));
    }
    Ok(())
}
