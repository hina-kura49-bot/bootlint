#![forbid(unsafe_code)]

use bootlint::finding::Severity;
use bootlint::report::{self, FileReport};
use bootlint::{InputKind, Options, analyze_file, env, interesting_name, rules};
use clap::{Parser, ValueEnum};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Human,
    Json,
    Sarif,
}

/// Audit the boot chain of embedded Linux devices: U-Boot environment,
/// FIT images, device trees and kernel configuration.
#[derive(Debug, Parser)]
#[command(name = "bootlint", version, about, long_about = None)]
struct Cli {
    /// Files or directories to audit (directories are scanned for known file names and FDT blobs).
    #[arg(required_unless_present = "list_rules")]
    paths: Vec<PathBuf>,

    /// Input type (default: detect from content).
    #[arg(short = 't', long = "type", value_enum, default_value_t = InputKind::Auto)]
    kind: InputKind,

    /// Output format.
    #[arg(short, long, value_enum, default_value_t = Format::Human)]
    format: Format,

    /// Shortcut for --format json.
    #[arg(long, conflicts_with_all = ["format", "sarif"])]
    json: bool,

    /// Shortcut for --format sarif.
    #[arg(long, conflicts_with = "format")]
    sarif: bool,

    /// Write the report to a file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Exit with status 1 if any finding is at or above this severity.
    #[arg(long, value_name = "SEVERITY")]
    fail_on: Option<Severity>,

    /// Hide findings below this severity.
    #[arg(long, value_name = "SEVERITY", default_value = "info")]
    min_severity: Severity,

    /// Binary environment size (CONFIG_ENV_SIZE), e.g. 0x2000 or 8k. Default: auto-detect.
    #[arg(long, value_parser = parse_num)]
    env_size: Option<usize>,

    /// Byte offset of the binary environment inside the file (e.g. a raw flash dump).
    #[arg(long, value_parser = parse_num, default_value = "0")]
    env_offset: usize,

    /// Omit inventory/decoding details from the human report.
    #[arg(short, long)]
    quiet: bool,

    /// Disable ANSI colors.
    #[arg(long)]
    no_color: bool,

    /// Print the rule catalog and exit.
    #[arg(long)]
    list_rules: bool,
}

fn parse_num(s: &str) -> Result<usize, String> {
    let s = s.trim();
    let r = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        usize::from_str_radix(h, 16)
    } else if let Some(k) = s.strip_suffix(['k', 'K']) {
        k.parse::<usize>().map(|v| v * 1024)
    } else {
        s.parse::<usize>()
    };
    r.map_err(|e| format!("invalid number '{s}': {e}"))
}

fn collect(path: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if !path.is_dir() {
        out.push(path.to_path_buf());
        return;
    }
    if depth > 8 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(path) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for p in entries {
        if p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            collect(&p, out, depth + 1);
        } else if p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(interesting_name)
            || has_fdt_magic(&p)
        {
            out.push(p);
        }
    }
}

fn has_fdt_magic(p: &Path) -> bool {
    use std::io::Read;
    let mut buf = [0u8; 4];
    std::fs::File::open(p)
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok()
        && u32::from_be_bytes(buf) == bootlint::fdt::FDT_MAGIC
}

fn print_rules() {
    println!("{:<12} {:<9} TITLE", "ID", "SEVERITY");
    for r in rules::all() {
        println!("{:<12} {:<9} {}", r.id, r.severity.as_str(), r.title);
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.list_rules {
        print_rules();
        return ExitCode::SUCCESS;
    }
    let format = if cli.json {
        Format::Json
    } else if cli.sarif {
        Format::Sarif
    } else {
        cli.format
    };
    let opts = Options {
        kind: cli.kind,
        env: env::BinOptions {
            size: cli.env_size,
            offset: cli.env_offset,
        },
    };

    let mut files = Vec::new();
    for p in &cli.paths {
        if !p.exists() {
            eprintln!("bootlint: {}: no such file or directory", p.display());
            return ExitCode::from(2);
        }
        let before = files.len();
        collect(p, &mut files, 0);
        if p.is_dir() && files.len() == before {
            eprintln!("bootlint: {}: no candidate files found", p.display());
        }
    }

    let mut reports = Vec::new();
    for path in &files {
        let display = path.display().to_string();
        match analyze_file(path, &opts) {
            Ok(mut a) => {
                a.findings.retain(|f| f.severity >= cli.min_severity);
                reports.push(FileReport {
                    path: display,
                    kind: Some(a.kind),
                    findings: a.findings,
                    details: a.details,
                    score: a.score,
                    error: None,
                });
            }
            Err(e) => reports.push(FileReport {
                path: display,
                kind: None,
                findings: Vec::new(),
                details: Vec::new(),
                score: None,
                error: Some(format!("{e:#}")),
            }),
        }
    }

    let color = !cli.no_color
        && cli.output.is_none()
        && std::env::var_os("NO_COLOR").is_none()
        && std::io::stdout().is_terminal();
    let rendered = match format {
        Format::Human => report::human(&reports, color, !cli.quiet),
        Format::Json => {
            serde_json::to_string_pretty(&report::json(&reports)).unwrap_or_default() + "\n"
        }
        Format::Sarif => {
            serde_json::to_string_pretty(&report::sarif(&reports)).unwrap_or_default() + "\n"
        }
    };
    let write_result = match &cli.output {
        Some(p) => std::fs::write(p, rendered.as_bytes()),
        None => std::io::stdout().write_all(rendered.as_bytes()),
    };
    if let Err(e) = write_result {
        eprintln!("bootlint: cannot write report: {e}");
        return ExitCode::from(2);
    }

    if let Some(threshold) = cli.fail_on
        && reports
            .iter()
            .flat_map(|r| &r.findings)
            .any(|f| f.severity >= threshold)
    {
        return ExitCode::from(1);
    }
    if reports.iter().any(|r| r.error.is_some()) {
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
