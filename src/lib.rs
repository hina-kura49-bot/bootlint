//! bootlint: boot-chain security auditor for embedded Linux devices.
//!
//! Inputs: U-Boot environments (text or binary), FIT images, device trees
//! (binary or source) and Linux kernel configurations.

#![forbid(unsafe_code)]

pub mod cmdline;
pub mod dtb;
pub mod dts;
pub mod env;
pub mod fdt;
pub mod finding;
pub mod fit;
pub mod kconfig;
pub mod report;
pub mod rules;

use anyhow::{Context, Result, bail};
use finding::Finding;
use serde::Serialize;
use std::path::Path;

/// Weighted hardening score (kernel config).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Score {
    /// 0-100, severity weighted.
    pub value: u32,
    pub passed: u32,
    pub total: u32,
}

/// Result of analyzing one input.
#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    /// Detected input kind (`uboot-env`, `fit`, `dtb`, `kconfig`).
    pub kind: String,
    pub findings: Vec<Finding>,
    /// Inventory and decoding notes for the human report.
    pub details: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<Score>,
}

impl Analysis {
    pub fn new(kind: &str) -> Self {
        Analysis {
            kind: kind.to_string(),
            findings: Vec::new(),
            details: Vec::new(),
            score: None,
        }
    }
}

/// Input type selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum InputKind {
    /// Detect from content.
    Auto,
    /// Text environment (fw_printenv output, uEnv.txt).
    Env,
    /// Binary environment blob with CRC32 header.
    EnvBin,
    /// FIT image (.itb) or FIT source (.its).
    Fit,
    /// Device tree blob or source.
    Dtb,
    /// Kernel .config, config.gz or kernel image with IKCONFIG.
    Kconfig,
}

/// Options that influence decoding.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub kind: InputKind,
    pub env: env::BinOptions,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            kind: InputKind::Auto,
            env: env::BinOptions::default(),
        }
    }
}

const MAX_DECOMPRESSED: u64 = 64 << 20;

fn as_text(data: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(data).ok()?;
    let printable = s
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .count();
    (printable * 100 >= s.chars().count() * 95).then_some(s)
}

fn analyze_tree(root: &fdt::Node, kind: InputKind, from_source: bool) -> Analysis {
    let as_fit = match kind {
        InputKind::Fit => true,
        InputKind::Dtb => false,
        _ => fit::is_fit(root),
    };
    if !as_fit {
        let mut a = dtb::analyze(root);
        if from_source {
            a.kind = "dts".into();
        }
        return a;
    }
    let mut a = fit::analyze(root);
    if from_source {
        a.kind = "fit-source".into();
        // Signature values and hashes are filled in by mkimage; their absence is expected in .its.
        a.findings.retain(|f| f.rule_id != "BL-FIT-007");
        a.details
            .push("source input: signature values are added by mkimage, BL-FIT-007 skipped".into());
    }
    a
}

fn analyze_env(e: &env::Env) -> Analysis {
    let mut a = Analysis::new("uboot-env");
    a.details.extend(e.notes.iter().cloned());
    for k in ["bootcmd", "bootdelay", "bootargs"] {
        if let Some(v) = e.get(k) {
            a.details.push(format!("{k}={v}"));
        }
    }
    a.findings = env::analyze(e);
    a
}

/// Analyze an in-memory input.
pub fn analyze_bytes(data: &[u8], opts: &Options) -> Result<Analysis> {
    analyze_inner(data, opts, 0)
}

fn analyze_inner(data: &[u8], opts: &Options, depth: u8) -> Result<Analysis> {
    let gz = data.starts_with(&[0x1f, 0x8b]);
    if gz && depth < 2 {
        let inner = kconfig::gunzip(data, MAX_DECOMPRESSED).context("gzip decompression failed")?;
        let mut a = analyze_inner(&inner, opts, depth + 1)?;
        a.details.insert(0, "gzip-compressed input".into());
        return Ok(a);
    }
    match opts.kind {
        InputKind::EnvBin => return Ok(analyze_env(&env::parse_binary(data, opts.env)?)),
        InputKind::Env => {
            let text = std::str::from_utf8(data).context("environment is not UTF-8 text")?;
            return Ok(analyze_env(&env::parse_text(text)));
        }
        InputKind::Kconfig => {
            let text = match std::str::from_utf8(data) {
                Ok(t) if kconfig::looks_like_kconfig(t) => t.to_string(),
                _ => kconfig::extract_ikconfig(data)
                    .context("no kernel config found (not .config text, no IKCFG_ST marker)")?,
            };
            return Ok(kconfig::analyze(&kconfig::parse(&text)));
        }
        InputKind::Fit | InputKind::Dtb | InputKind::Auto => {}
    }

    if fdt::is_fdt(data) {
        let root = fdt::parse(data)?;
        return Ok(analyze_tree(&root, opts.kind, false));
    }
    if let Some(text) = as_text(data) {
        if matches!(opts.kind, InputKind::Fit | InputKind::Dtb) || dts::looks_like_dts(text) {
            let root = dts::parse(text)?;
            return Ok(analyze_tree(&root, opts.kind, true));
        }
        if kconfig::looks_like_kconfig(text) {
            return Ok(kconfig::analyze(&kconfig::parse(text)));
        }
        if env::looks_like_text_env(text) {
            return Ok(analyze_env(&env::parse_text(text)));
        }
    }
    if matches!(opts.kind, InputKind::Fit | InputKind::Dtb) {
        bail!("not a flattened device tree or device tree source");
    }
    if let Some(cfg) = kconfig::extract_ikconfig(data) {
        let mut a = kconfig::analyze(&kconfig::parse(&cfg));
        a.details
            .insert(0, "config extracted from kernel image (IKCONFIG)".into());
        return Ok(a);
    }
    env::parse_binary(data, opts.env)
        .map(|e| analyze_env(&e))
        .context("unrecognized input (not FDT/FIT, DTS, kernel config, or U-Boot environment)")
}

/// Read and analyze a file.
pub fn analyze_file(path: &Path, opts: &Options) -> Result<Analysis> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot stat {}", path.display()))?;
    if meta.len() > 512 << 20 {
        bail!("file is larger than 512 MiB; extract the relevant partition first");
    }
    let data = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    analyze_bytes(&data, opts)
}

/// File names worth auditing when scanning a directory.
pub fn interesting_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let exts = [
        ".itb", ".fit", ".dtb", ".dtbo", ".dts", ".its", ".env", ".config",
    ];
    exts.iter().any(|e| n.ends_with(e))
        || n == "uenv.txt"
        || n == "config.gz"
        || n.starts_with("config-")
        || n.starts_with("fw_env")
        || n.starts_with("u-boot-env")
        || n.starts_with("uboot-env")
        || n.starts_with("uboot.env")
        || n == "boot.cmd"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_detects_each_input_kind() {
        let opts = Options::default();
        let env_text = b"bootdelay=3\nbootcmd=bootz 0\n";
        assert_eq!(analyze_bytes(env_text, &opts).unwrap().kind, "uboot-env");

        let bin = env::build_binary(&[("bootdelay", "3"), ("bootcmd", "x")], 0x1000, None, false);
        assert_eq!(analyze_bytes(&bin, &opts).unwrap().kind, "uboot-env");

        let dtb = fdt::write(&fdt::Node::new("/").prop_str("compatible", "x"));
        assert_eq!(analyze_bytes(&dtb, &opts).unwrap().kind, "dtb");

        let fit = fdt::write(
            &fdt::Node::new("/")
                .child(fdt::Node::new("images").child(fdt::Node::new("k").prop("data", vec![1])))
                .child(fdt::Node::new("configurations")),
        );
        assert_eq!(analyze_bytes(&fit, &opts).unwrap().kind, "fit");

        let kcfg = "CONFIG_A=y\nCONFIG_B=y\nCONFIG_C=y\nCONFIG_D=y\n# CONFIG_E is not set\n";
        assert_eq!(
            analyze_bytes(kcfg.as_bytes(), &opts).unwrap().kind,
            "kconfig"
        );

        let dts = "/dts-v1/;\n/ { compatible = \"x\"; };\n";
        assert_eq!(analyze_bytes(dts.as_bytes(), &opts).unwrap().kind, "dts");
    }

    #[test]
    fn gzip_kconfig_is_decompressed() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"CONFIG_A=y\nCONFIG_B=y\nCONFIG_C=y\nCONFIG_D=y\nCONFIG_KGDB=y\n")
            .unwrap();
        let a = analyze_bytes(&gz.finish().unwrap(), &Options::default()).unwrap();
        assert_eq!(a.kind, "kconfig");
        assert_eq!(a.details[0], "gzip-compressed input");
    }

    #[test]
    fn its_source_skips_missing_signature_values() {
        let its = r#"/dts-v1/;
/ {
    images {
        kernel { data = /incbin/("zImage"); type = "kernel"; hash-1 { algo = "sha256"; }; };
    };
    configurations {
        default = "conf-1";
        conf-1 { kernel = "kernel"; signature-1 { algo = "sha256,rsa4096"; key-name-hint = "dev"; sign-images = "kernel"; }; };
    };
};"#;
        let a = analyze_bytes(its.as_bytes(), &Options::default()).unwrap();
        assert_eq!(a.kind, "fit-source");
        assert!(a.findings.is_empty(), "{:#?}", a.findings);
    }

    #[test]
    fn unrecognized_binary_is_an_error() {
        let junk: Vec<u8> = (0..600u32).map(|i| (i * 7 + 3) as u8).collect();
        assert!(analyze_bytes(&junk, &Options::default()).is_err());
    }

    #[test]
    fn directory_name_filter() {
        assert!(interesting_name("uEnv.txt"));
        assert!(interesting_name("image.itb"));
        assert!(interesting_name("config-6.1.0"));
        assert!(!interesting_name("passwd"));
    }
}
