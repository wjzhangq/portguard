//! pgctl: command-line client for the portguard daemon.

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use portguard::proto::*;
use portguard::types::{Mac, Mode, Net};

#[derive(Parser)]
#[command(name = "pgctl", version = env!("PORTGUARD_VERSION"), about = "portguard control tool")]
struct Cli {
    /// Daemon socket
    #[arg(long, default_value = "/run/portguard/portguard.sock")]
    socket: String,
    /// Print the raw JSON response
    #[arg(long)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List managed ports
    List,
    /// New-connection statistics
    Stats { port: Option<u16> },
    /// Sampled sources of monitor ports
    Samples { port: Option<u16> },
    /// Show your permission level
    Whoami,
    /// Processes listening on ports (including Docker containers)
    Procs { port: Option<u16> },
    /// Outbound anomaly alerts (SSH brute force, long-lived connections)
    Egress {
        /// Show at most this many recent alerts
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Host CPU, memory, disk, network and GPU snapshot
    Metrics,
    /// Processes by name (PID, start time, container)
    ProcFind {
        /// Exact process names (comm or argv0 basename)
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Port configuration
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Reload the config file
    Reload,
    /// Whitelist of a deny port
    #[command(subcommand)]
    Whitelist(ListCmd),
    /// Blacklist of an allow / monitor port
    #[command(subcommand)]
    Blacklist(ListCmd),
    /// Sampling of monitor ports
    #[command(subcommand)]
    Sample(SampleCmd),
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Show a port's configuration
    Get { port: u16 },
    /// Set the mode of a port
    SetMode {
        port: u16,
        mode: Mode,
        /// Confirm deleting the current list or denying all access
        #[arg(long)]
        force: bool,
        /// Do not close established connections when switching to deny
        #[arg(long)]
        keep_established: bool,
    },
    /// Accept only MAC rules on a deny port
    SetMacOnly { port: u16, state: OnOff },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct TargetArg {
    /// IPv4 address or CIDR
    #[arg(long)]
    ip: Option<Net>,
    /// MAC address
    #[arg(long)]
    mac: Option<Mac>,
}

impl TargetArg {
    fn get(&self) -> Target {
        match (self.ip, self.mac) {
            (Some(ip), _) => Target::Ip(ip),
            (_, Some(mac)) => Target::Mac(mac),
            _ => unreachable!("clap enforces one of --ip / --mac"),
        }
    }
}

#[derive(Subcommand)]
enum ListCmd {
    /// Add a rule
    Add {
        port: u16,
        #[command(flatten)]
        target: TargetArg,
        #[arg(long)]
        comment: Option<String>,
        /// Blacklist only: expire after this long, e.g. 1h, 30m, 7d
        #[arg(long)]
        ttl: Option<humantime::Duration>,
        /// Blacklist only: do not close established connections of the source
        #[arg(long)]
        keep_established: bool,
        /// Blacklist only: confirm blocking a gateway MAC or a protected-port session
        #[arg(long)]
        force: bool,
    },
    /// Remove a rule by index or value
    Rm {
        port: u16,
        /// Rule number from `ls`
        #[arg(required_unless_present_any = ["ip", "mac"], conflicts_with_all = ["ip", "mac"])]
        index: Option<usize>,
        #[arg(long, conflicts_with = "mac")]
        ip: Option<Net>,
        #[arg(long)]
        mac: Option<Mac>,
        /// Whitelist only: do not close connections that lose access
        #[arg(long)]
        keep_established: bool,
    },
    /// List rules
    Ls { port: u16 },
}

#[derive(Subcommand)]
enum SampleCmd {
    Enable {
        port: u16,
    },
    /// Stop sampling, collected data is kept
    Disable {
        port: u16,
    },
    /// Clear collected data of one port, or of all ports
    Clear {
        port: Option<u16>,
    },
    /// Max sampled new connections per second, 0 = unlimited
    Rate {
        port: u16,
        rate: u32,
    },
}

fn list_req(kind: ListKind, c: ListCmd) -> Result<Request> {
    Ok(match c {
        ListCmd::Add {
            port,
            target,
            comment,
            ttl,
            keep_established,
            force,
        } => {
            if kind == ListKind::Whitelist && (ttl.is_some() || force) {
                bail!("--ttl and --force only apply to blacklist add");
            }
            Request::ListAdd {
                port,
                kind,
                target: target.get(),
                comment,
                ttl_secs: ttl.map(|d| d.as_secs().max(1)),
                keep_established,
                force,
            }
        }
        ListCmd::Rm {
            port,
            index,
            ip,
            mac,
            keep_established,
        } => {
            let sel = match (index, ip, mac) {
                (Some(i), _, _) => Selector::Index(i),
                (_, Some(ip), _) => Selector::Value(Target::Ip(ip)),
                (_, _, Some(mac)) => Selector::Value(Target::Mac(mac)),
                _ => bail!("give an INDEX, --ip or --mac"),
            };
            Request::ListRm {
                port,
                kind,
                sel,
                keep_established,
            }
        }
        ListCmd::Ls { port } => Request::ListLs { port, kind },
    })
}

fn request(cmd: Cmd) -> Result<Request> {
    Ok(match cmd {
        Cmd::List => Request::List,
        Cmd::Stats { port } => Request::Stats { port },
        Cmd::Samples { port } => Request::Samples { port },
        Cmd::Whoami => Request::Whoami,
        Cmd::Procs { port } => Request::Procs { port },
        Cmd::Egress { limit } => Request::Egress { limit: Some(limit) },
        Cmd::ProcFind { names } => Request::ProcFind { names },
        Cmd::Metrics => Request::Metrics,
        Cmd::Reload => Request::Reload,
        Cmd::Config(ConfigCmd::Get { port }) => Request::ConfigGet { port },
        Cmd::Config(ConfigCmd::SetMode {
            port,
            mode,
            force,
            keep_established,
        }) => Request::SetMode {
            port,
            mode,
            force,
            keep_established,
        },
        Cmd::Config(ConfigCmd::SetMacOnly { port, state }) => Request::SetMacOnly {
            port,
            on: matches!(state, OnOff::On),
        },
        Cmd::Whitelist(c) => list_req(ListKind::Whitelist, c)?,
        Cmd::Blacklist(c) => list_req(ListKind::Blacklist, c)?,
        Cmd::Sample(SampleCmd::Enable { port }) => Request::SampleEnable { port },
        Cmd::Sample(SampleCmd::Disable { port }) => Request::SampleDisable { port },
        Cmd::Sample(SampleCmd::Clear { port }) => Request::SampleClear { port },
        Cmd::Sample(SampleCmd::Rate { port, rate }) => Request::SampleRate { port, rate },
    })
}

fn call(socket: &str, req: &Request) -> Result<(Response, String)> {
    let mut s = UnixStream::connect(socket)
        .with_context(|| format!("connect to {socket} (is the portguard daemon running?)"))?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    s.write_all(&line)?;
    let mut out = String::new();
    BufReader::new(s)
        .read_line(&mut out)
        .context("read daemon response")?;
    let resp = serde_json::from_str(&out).context("invalid daemon response")?;
    Ok((resp, out))
}

/// Print rows as left-aligned columns.
fn table(head: &[&str], rows: Vec<Vec<String>>) {
    let mut w: Vec<usize> = head.iter().map(|h| h.len()).collect();
    for r in &rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let line = |cells: Vec<String>| {
        let s: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<width$}", width = w[i]))
            .collect();
        println!("{}", s.join("  ").trim_end());
    };
    line(head.iter().map(|h| h.to_string()).collect());
    rows.into_iter().for_each(line);
}

fn time(t: chrono::DateTime<chrono::Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn rule_rows(kind: ListKind, rules: &[RuleRow]) {
    let mut head = vec!["INDEX", "TYPE", "VALUE", "COMMENT"];
    if kind == ListKind::Blacklist {
        head.push("EXPIRES");
    }
    let rows = rules
        .iter()
        .map(|r| {
            let (ty, v) = match r.target {
                Target::Ip(n) => ("ip", n.to_string()),
                Target::Mac(m) => ("mac", m.to_string()),
            };
            let mut row = vec![
                r.index.to_string(),
                ty.into(),
                v,
                r.comment.clone().unwrap_or_default(),
            ];
            if kind == ListKind::Blacklist {
                row.push(r.expires_at.map(time).unwrap_or_else(|| "never".into()));
            }
            row
        })
        .collect();
    table(&head, rows);
}

fn bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < U.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn opt_rate(n: Option<u64>) -> String {
    n.map(|b| format!("{}/s", bytes(b)))
        .unwrap_or_else(|| "-".into())
}

fn print_metrics(m: &portguard::metrics::Report) {
    let usage = m
        .cpu
        .usage
        .map(|u| format!("{:.1}%", u * 100.0))
        .unwrap_or_else(|| "-".into());
    println!(
        "collected {}  boot {}",
        time(m.collected_at),
        m.boot_id.as_deref().unwrap_or("-")
    );
    println!(
        "cpu  load {:.2} {:.2} {:.2}  usage {usage}",
        m.cpu.load1, m.cpu.load5, m.cpu.load15
    );
    println!(
        "memory  {} available / {}",
        bytes(m.memory.available_bytes),
        bytes(m.memory.total_bytes)
    );
    println!(
        "swap  {} free / {}",
        bytes(m.swap.free_bytes),
        bytes(m.swap.total_bytes)
    );
    println!(
        "disks  {} hardware  read {}  write {}",
        bytes(m.disks.hardware_bytes),
        opt_rate(m.disks.read_bps),
        opt_rate(m.disks.write_bps)
    );
    if !m.disks.filesystems.is_empty() {
        let rows = m
            .disks
            .filesystems
            .iter()
            .map(|f| {
                vec![
                    f.mount.clone(),
                    f.fstype.clone(),
                    f.dev.clone(),
                    bytes(f.size_bytes),
                    bytes(f.used_bytes),
                    bytes(f.avail_bytes),
                ]
            })
            .collect();
        table(&["MOUNT", "FSTYPE", "DEV", "SIZE", "USED", "AVAIL"], rows);
    }
    if !m.disks.block_devices.is_empty() {
        let rows = m
            .disks
            .block_devices
            .iter()
            .map(|d| vec![d.name.clone(), bytes(d.size_bytes)])
            .collect();
        table(&["DISK", "SIZE"], rows);
    }
    println!(
        "network  rx {} ({})  tx {} ({})  today rx {} tx {} ({})",
        bytes(m.network.rx_bytes),
        opt_rate(m.network.rx_bps),
        bytes(m.network.tx_bytes),
        opt_rate(m.network.tx_bps),
        bytes(m.network.rx_bytes_today),
        bytes(m.network.tx_bytes_today),
        m.network.day
    );
    if !m.network.nics.is_empty() {
        let rows = m
            .network
            .nics
            .iter()
            .map(|n| {
                vec![
                    n.name.clone(),
                    bytes(n.rx_bytes),
                    opt_rate(n.rx_bps),
                    bytes(n.tx_bytes),
                    opt_rate(n.tx_bps),
                ]
            })
            .collect();
        table(&["NIC", "RX", "RX/S", "TX", "TX/S"], rows);
    }
    if !m.gpus.is_empty() {
        let rows = m
            .gpus
            .iter()
            .map(|g| {
                let power = g
                    .power_watts
                    .map(|w| format!("{w:.1} W"))
                    .unwrap_or_else(|| "-".into());
                let limit = g
                    .power_limit_watts
                    .map(|w| format!("{w:.0} W"))
                    .unwrap_or_else(|| "-".into());
                vec![
                    g.vendor.clone(),
                    g.index.to_string(),
                    g.name.clone(),
                    bytes(g.mem_used_bytes),
                    bytes(g.mem_total_bytes),
                    power,
                    limit,
                ]
            })
            .collect();
        table(
            &[
                "VENDOR",
                "INDEX",
                "NAME",
                "MEM USED",
                "MEM TOTAL",
                "POWER",
                "LIMIT",
            ],
            rows,
        );
    }
}

fn print(data: Data) {
    match data {
        Data::Ports { ports } => {
            let rows = ports
                .into_iter()
                .map(|p| {
                    let proto = match (p.tcp, p.udp) {
                        (true, true) => "tcp,udp",
                        (true, false) => "tcp",
                        (false, true) => "udp",
                        _ => "-",
                    };
                    let rules = match (p.whitelist, p.blacklist) {
                        (0, 0) => "-".to_string(),
                        (w, 0) => format!("{w} whitelist"),
                        (_, b) => format!("{b} blacklist"),
                    };
                    let state = if p.open { "open" } else { "closed" };
                    let mut procs: Vec<String> = vec![];
                    for r in &p.procs {
                        let mut s = format!("{}({})", r.name, r.pid);
                        if let Some(c) = &r.container {
                            s.push_str(&format!("[{c}]"));
                        }
                        if !procs.contains(&s) {
                            procs.push(s);
                        }
                    }
                    let procs = if procs.is_empty() {
                        "-".to_string()
                    } else {
                        procs.join(",")
                    };
                    vec![
                        p.port.to_string(),
                        proto.into(),
                        state.into(),
                        p.mode.to_string(),
                        rules,
                        procs,
                    ]
                })
                .collect();
            table(
                &["PORT", "PROTOCOL", "STATE", "MODE", "RULES", "PROCESS"],
                rows,
            );
        }
        Data::Stats { stats } => {
            let rows = stats
                .into_iter()
                .map(|s| {
                    vec![
                        s.port.to_string(),
                        s.mode.to_string(),
                        s.allowed.to_string(),
                        s.dropped.to_string(),
                        s.blacklisted.to_string(),
                    ]
                })
                .collect();
            table(&["PORT", "MODE", "ALLOWED", "DROPPED", "BLACKLISTED"], rows);
        }
        Data::Samples { samples } => {
            let rows = samples
                .into_iter()
                .map(|r| {
                    let s = r.source;
                    vec![
                        r.port.to_string(),
                        s.ip.to_string(),
                        s.mac.map_or("-".into(), |m| m.to_string()),
                        s.count.to_string(),
                        s.blacklisted.to_string(),
                        time(s.first_seen),
                        time(s.last_seen),
                    ]
                })
                .collect();
            table(
                &[
                    "PORT",
                    "SOURCE_IP",
                    "SOURCE_MAC",
                    "COUNT",
                    "BLACKLISTED",
                    "FIRST_SEEN",
                    "LAST_SEEN",
                ],
                rows,
            );
        }
        Data::Whoami { uid, user, level } => {
            let l = match level {
                Level::Admin => "admin (query and modify)",
                Level::Read => "read (query only)",
                Level::None => "none",
            };
            println!("user {user} (uid {uid}): {l}");
        }
        Data::Port(p) => {
            println!("port:      {}", p.port);
            let mut mode = p.mode.to_string();
            if p.protected {
                mode += " (protected)";
            } else if !p.configured {
                mode += " (default_mode)";
            }
            println!("mode:      {mode}");
            println!("state:     {}", if p.open { "open" } else { "closed" });
            if p.mode == Mode::Deny {
                println!("mac_only:  {}", if p.mac_only { "on" } else { "off" });
            }
            if let Some(s) = p.sampling {
                let rate = if s.rate == 0 {
                    "unlimited".into()
                } else {
                    format!("{}/s", s.rate)
                };
                match (&s.unavailable, s.nflog_group) {
                    (Some(why), _) => println!("sampling:  unavailable ({why})"),
                    (None, group) => println!(
                        "sampling:  {}, rate {rate}, NFLOG group {}",
                        if s.enabled { "enabled" } else { "disabled" },
                        group.map_or("-".into(), |g| g.to_string())
                    ),
                }
            }
            let (kind, rules) = if p.mode == Mode::Deny {
                (ListKind::Whitelist, p.whitelist)
            } else {
                (ListKind::Blacklist, p.blacklist)
            };
            println!("{kind}:");
            if rules.is_empty() {
                println!("  (empty)");
            } else {
                rule_rows(kind, &rules);
            }
        }
        Data::Rules { kind, rules } => rule_rows(kind, &rules),
        Data::Procs { procs } => {
            let rows = procs
                .into_iter()
                .map(|p| {
                    vec![
                        p.port.to_string(),
                        p.proto,
                        p.pid.to_string(),
                        p.ppid.to_string(),
                        p.container.unwrap_or_else(|| "-".into()),
                        p.name,
                        p.cmdline,
                    ]
                })
                .collect();
            table(
                &[
                    "PORT",
                    "PROTO",
                    "PID",
                    "PPID",
                    "CONTAINER",
                    "NAME",
                    "CMDLINE",
                ],
                rows,
            );
        }
        Data::Egress(e) => {
            let mut state = if e.enabled { "enabled" } else { "disabled" }.to_string();
            if let Some(why) = &e.unavailable {
                state += &format!(", ssh detection unavailable ({why})");
            }
            println!(
                "egress detection: {state}; {} alerts total, {} evicted",
                e.total, e.dropped
            );
            if e.alerts.is_empty() {
                return;
            }
            let rows = e
                .alerts
                .into_iter()
                .map(|a| {
                    let kind = serde_json::to_value(a.kind)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_default();
                    let detail = match (a.count, a.duration) {
                        (Some(c), _) => format!("{c} connections"),
                        (_, Some(d)) => {
                            humantime::format_duration(Duration::from_secs(d)).to_string()
                        }
                        _ => "-".into(),
                    };
                    let procs = if a.procs.is_empty() {
                        "-".to_string()
                    } else {
                        let mut parts: Vec<String> = Vec::new();
                        for p in &a.procs {
                            let mut s = format!("{}({})", p.name, p.pid);
                            if let Some(c) = &p.container {
                                s.push_str(&format!("[{c}]"));
                            }
                            if !parts.contains(&s) {
                                parts.push(s);
                            }
                        }
                        parts.join(",")
                    };
                    vec![
                        a.seq.to_string(),
                        time(a.ts),
                        kind,
                        format!("{}:{}", a.dst, a.dport),
                        detail,
                        procs,
                    ]
                })
                .collect();
            table(
                &["SEQ", "TIME", "KIND", "DESTINATION", "DETAIL", "PROCESS"],
                rows,
            );
        }
        Data::Metrics(m) => print_metrics(&m),
        Data::ProcFind { results } => {
            let mut rows = vec![];
            for r in results {
                if r.procs.is_empty() {
                    rows.push(vec![r.name.clone(), "-".into()]);
                }
                for p in r.procs {
                    rows.push(vec![
                        r.name.clone(),
                        p.pid.to_string(),
                        p.ppid.to_string(),
                        time(p.start_time),
                        p.container.unwrap_or_else(|| "-".into()),
                        p.cmdline,
                    ]);
                }
                if r.truncated {
                    rows.push(vec![r.name, "(truncated)".into()]);
                }
            }
            table(
                &["NAME", "PID", "PPID", "START_TIME", "CONTAINER", "CMDLINE"],
                rows,
            );
        }
    }
}

fn main() {
    // Exit quietly when stdout is closed early (e.g. `pgctl list | head`).
    // SAFETY: called before any other threads exist.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
    }
}

fn run(cli: Cli) -> Result<i32> {
    let req = request(cli.cmd)?;
    let (resp, raw) = call(&cli.socket, &req)?;
    if cli.json {
        print!("{raw}");
        return Ok(if resp.ok { 0 } else { 1 });
    }
    for m in &resp.messages {
        println!("{m}");
    }
    if !resp.ok {
        eprintln!(
            "error: {}",
            resp.error.as_deref().unwrap_or("request failed")
        );
        if resp.need_force {
            eprintln!("re-run with --force to proceed");
        }
        return Ok(1);
    }
    if let Some(d) = resp.data {
        print(d);
    }
    Ok(0)
}
