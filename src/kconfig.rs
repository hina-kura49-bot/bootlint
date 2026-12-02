//! Linux kernel `.config` hardening checks with a weighted score.

use crate::finding::{Finding, Severity};
use crate::rules::Rule;
use crate::{Analysis, Score, cmdline};
use flate2::read::GzDecoder;
use std::collections::HashMap;
use std::io::Read;

/// A condition on a kernel config option.
#[derive(Debug, Clone, Copy)]
pub enum Cond {
    /// Option is built in (`=y`) or a module (`=m`).
    Set(&'static str),
    /// Option is absent, `is not set`, or `=n`.
    Unset(&'static str),
}

/// One hardening check.
#[derive(Debug, Clone, Copy)]
pub struct Check {
    pub id: &'static str,
    pub option: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub help: &'static str,
    /// The check passes if any condition holds.
    pub ok_if_any: &'static [Cond],
    /// Skip the check when this condition holds (e.g. architecture lacks the feature).
    pub skip_if: Option<Cond>,
}

use Cond::*;
use Severity::*;

macro_rules! check {
    ($id:expr, $opt:expr, $sev:expr, $title:expr, $help:expr, [$($c:expr),+ $(,)?]) => {
        Check { id: $id, option: $opt, severity: $sev, title: $title, help: $help, ok_if_any: &[$($c),+], skip_if: None }
    };
    ($id:expr, $opt:expr, $sev:expr, $title:expr, $help:expr, [$($c:expr),+ $(,)?], skip $s:expr) => {
        Check { id: $id, option: $opt, severity: $sev, title: $title, help: $help, ok_if_any: &[$($c),+], skip_if: Some($s) }
    };
}

pub const CHECKS: &[Check] = &[
    check!("BL-KCFG-001", "RANDOMIZE_BASE", Medium, "KASLR disabled",
        "CONFIG_RANDOMIZE_BASE=y randomizes the kernel base address (not available on 32-bit ARM).",
        [Set("RANDOMIZE_BASE")], skip Set("ARM")),
    check!(
        "BL-KCFG-002",
        "STRICT_DEVMEM",
        Medium,
        "/dev/mem not restricted",
        "CONFIG_STRICT_DEVMEM=y (or no /dev/mem at all) prevents raw access to kernel memory.",
        [Set("STRICT_DEVMEM"), Unset("DEVMEM")]
    ),
    check!(
        "BL-KCFG-003",
        "IO_STRICT_DEVMEM",
        Low,
        "/dev/mem I/O ranges not restricted",
        "CONFIG_IO_STRICT_DEVMEM=y blocks /dev/mem access to MMIO regions claimed by drivers.",
        [Set("IO_STRICT_DEVMEM"), Unset("DEVMEM")]
    ),
    check!(
        "BL-KCFG-004",
        "DEVMEM",
        Low,
        "/dev/mem enabled",
        "Production images rarely need /dev/mem; CONFIG_DEVMEM=n removes the interface.",
        [Unset("DEVMEM")]
    ),
    check!(
        "BL-KCFG-005",
        "DEVKMEM",
        High,
        "/dev/kmem enabled",
        "CONFIG_DEVKMEM=y exposes kernel virtual memory to root (removed in Linux 5.13).",
        [Unset("DEVKMEM")]
    ),
    check!(
        "BL-KCFG-006",
        "MODULE_SIG_FORCE",
        High,
        "Unsigned kernel modules can be loaded",
        "CONFIG_MODULE_SIG_FORCE=y (or CONFIG_MODULES=n) stops root from loading arbitrary code into the kernel.",
        [Set("MODULE_SIG_FORCE"), Unset("MODULES")]
    ),
    check!(
        "BL-KCFG-007",
        "KGDB",
        High,
        "Kernel debugger (KGDB) built in",
        "CONFIG_KGDB=y allows kernel debugging over a serial console (kgdboc).",
        [Unset("KGDB")]
    ),
    check!(
        "BL-KCFG-008",
        "KGDB_KDB",
        Medium,
        "KDB shell built in",
        "CONFIG_KGDB_KDB=y provides an interactive kernel debugger shell on the console.",
        [Unset("KGDB_KDB")]
    ),
    check!(
        "BL-KCFG-009",
        "SECURITY_LOCKDOWN_LSM",
        Medium,
        "Kernel lockdown not available",
        "CONFIG_SECURITY_LOCKDOWN_LSM=y (ideally with LOCK_DOWN_KERNEL_FORCE_*) restricts root from modifying the running kernel.",
        [Set("SECURITY_LOCKDOWN_LSM")]
    ),
    check!(
        "BL-KCFG-010",
        "STACKPROTECTOR_STRONG",
        Medium,
        "Strong stack protector disabled",
        "CONFIG_STACKPROTECTOR_STRONG=y (CC_STACKPROTECTOR_STRONG before 4.18) adds stack canaries.",
        [
            Set("STACKPROTECTOR_STRONG"),
            Set("CC_STACKPROTECTOR_STRONG")
        ]
    ),
    check!(
        "BL-KCFG-011",
        "STRICT_KERNEL_RWX",
        Medium,
        "Kernel text/rodata not write-protected",
        "CONFIG_STRICT_KERNEL_RWX=y (DEBUG_RODATA on old kernels) maps kernel code read-only and data non-executable.",
        [Set("STRICT_KERNEL_RWX"), Set("DEBUG_RODATA")]
    ),
    check!(
        "BL-KCFG-012",
        "STRICT_MODULE_RWX",
        Low,
        "Module memory not write-protected",
        "CONFIG_STRICT_MODULE_RWX=y applies W^X to loaded modules.",
        [
            Set("STRICT_MODULE_RWX"),
            Set("DEBUG_SET_MODULE_RONX"),
            Unset("MODULES")
        ]
    ),
    check!(
        "BL-KCFG-013",
        "HARDENED_USERCOPY",
        Medium,
        "Hardened usercopy disabled",
        "CONFIG_HARDENED_USERCOPY=y bounds-checks copies between kernel and user space.",
        [Set("HARDENED_USERCOPY")]
    ),
    check!(
        "BL-KCFG-014",
        "FORTIFY_SOURCE",
        Medium,
        "FORTIFY_SOURCE disabled",
        "CONFIG_FORTIFY_SOURCE=y detects many buffer overflows in string/memory functions.",
        [Set("FORTIFY_SOURCE")]
    ),
    check!(
        "BL-KCFG-015",
        "SLAB_FREELIST_RANDOM",
        Low,
        "Slab freelist not randomized",
        "CONFIG_SLAB_FREELIST_RANDOM=y makes heap exploitation less predictable.",
        [Set("SLAB_FREELIST_RANDOM")]
    ),
    check!(
        "BL-KCFG-016",
        "SLAB_FREELIST_HARDENED",
        Low,
        "Slab freelist not hardened",
        "CONFIG_SLAB_FREELIST_HARDENED=y protects slab metadata.",
        [Set("SLAB_FREELIST_HARDENED")]
    ),
    check!(
        "BL-KCFG-017",
        "INIT_ON_ALLOC_DEFAULT_ON",
        Low,
        "Heap memory not zeroed on allocation",
        "CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y prevents information leaks from uninitialized memory.",
        [Set("INIT_ON_ALLOC_DEFAULT_ON")]
    ),
    check!(
        "BL-KCFG-018",
        "PROC_KCORE",
        Medium,
        "/proc/kcore enabled",
        "CONFIG_PROC_KCORE=y exposes physical memory as an ELF core file to root.",
        [Unset("PROC_KCORE")]
    ),
    check!(
        "BL-KCFG-019",
        "KEXEC",
        Medium,
        "kexec enabled",
        "CONFIG_KEXEC=y lets root boot an arbitrary kernel, bypassing the verified boot chain.",
        [Unset("KEXEC")]
    ),
    check!(
        "BL-KCFG-020",
        "HIBERNATION",
        Low,
        "Hibernation enabled",
        "Hibernation images can be tampered with offline and defeat lockdown.",
        [Unset("HIBERNATION")]
    ),
    check!(
        "BL-KCFG-021",
        "DEBUG_FS",
        Low,
        "debugfs enabled",
        "CONFIG_DEBUG_FS=y exposes driver internals, often including register access.",
        [Unset("DEBUG_FS")]
    ),
    check!(
        "BL-KCFG-022",
        "MAGIC_SYSRQ",
        Low,
        "Magic SysRq enabled",
        "SysRq over the serial console (BREAK) can dump memory/tasks or reboot.",
        [Unset("MAGIC_SYSRQ")]
    ),
    check!(
        "BL-KCFG-023",
        "BPF_UNPRIV_DEFAULT_OFF",
        Low,
        "Unprivileged BPF allowed by default",
        "CONFIG_BPF_UNPRIV_DEFAULT_OFF=y disables unprivileged eBPF, a common exploitation primitive.",
        [Set("BPF_UNPRIV_DEFAULT_OFF"), Unset("BPF_SYSCALL")]
    ),
    check!(
        "BL-KCFG-024",
        "SECCOMP",
        Low,
        "seccomp disabled",
        "CONFIG_SECCOMP=y allows services to sandbox their system calls.",
        [Set("SECCOMP")]
    ),
    check!(
        "BL-KCFG-025",
        "SECURITY_DMESG_RESTRICT",
        Low,
        "dmesg readable by unprivileged users",
        "CONFIG_SECURITY_DMESG_RESTRICT=y hides kernel logs (and leaked pointers) from non-root users.",
        [Set("SECURITY_DMESG_RESTRICT")]
    ),
    check!(
        "BL-KCFG-026",
        "PANIC_ON_OOPS",
        Low,
        "Kernel continues after an oops",
        "CONFIG_PANIC_ON_OOPS=y stops exploitation attempts that rely on surviving an oops.",
        [Set("PANIC_ON_OOPS")]
    ),
    check!(
        "BL-KCFG-027",
        "IKCONFIG_PROC",
        Low,
        "Kernel config exposed in /proc/config.gz",
        "CONFIG_IKCONFIG_PROC=y helps attackers fingerprint the kernel.",
        [Unset("IKCONFIG_PROC")]
    ),
    check!(
        "BL-KCFG-028",
        "DEVPORT",
        Low,
        "/dev/port enabled",
        "CONFIG_DEVPORT=y allows raw I/O port access from user space.",
        [Unset("DEVPORT")]
    ),
    check!(
        "BL-KCFG-029",
        "VMAP_STACK",
        Low,
        "Kernel stacks lack guard pages",
        "CONFIG_VMAP_STACK=y detects kernel stack overflows.",
        [Set("VMAP_STACK")]
    ),
    check!(
        "BL-KCFG-030",
        "SECURITY",
        Low,
        "No major LSM enabled",
        "SELinux, AppArmor, Smack or TOMOYO confine compromised services.",
        [
            Set("SECURITY_SELINUX"),
            Set("SECURITY_APPARMOR"),
            Set("SECURITY_SMACK"),
            Set("SECURITY_TOMOYO")
        ]
    ),
    check!(
        "BL-KCFG-031",
        "DM_VERITY",
        Low,
        "dm-verity not available",
        "CONFIG_DM_VERITY=y enables verified read-only root filesystems (not needed if another integrity scheme is used).",
        [Set("DM_VERITY")]
    ),
];

/// Rule entries for the catalog.
pub fn rules() -> impl Iterator<Item = Rule> {
    CHECKS.iter().map(|c| Rule {
        id: c.id,
        severity: c.severity,
        title: c.title,
        help: c.help,
    })
}

/// Parsed kernel configuration: option name (without `CONFIG_`) to value.
#[derive(Debug, Clone, Default)]
pub struct KConfig {
    pub opts: HashMap<String, String>,
}

impl KConfig {
    pub fn is_set(&self, name: &str) -> bool {
        matches!(self.opts.get(name).map(|s| s.as_str()), Some("y" | "m"))
    }

    fn holds(&self, c: Cond) -> bool {
        match c {
            Set(n) => self.is_set(n),
            Unset(n) => !self.is_set(n),
        }
    }
}

/// Parse `.config` text.
pub fn parse(text: &str) -> KConfig {
    let mut cfg = KConfig::default();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("# CONFIG_")
            && let Some(name) = rest.strip_suffix(" is not set")
        {
            cfg.opts.insert(name.to_string(), "n".to_string());
        } else if let Some(rest) = line.strip_prefix("CONFIG_")
            && let Some((k, v)) = rest.split_once('=')
        {
            cfg.opts.insert(k.to_string(), v.to_string());
        }
    }
    cfg
}

/// Returns true if text looks like a kernel `.config`.
pub fn looks_like_kconfig(text: &str) -> bool {
    text.lines()
        .filter(|l| {
            let l = l.trim();
            (l.starts_with("CONFIG_") && l.contains('='))
                || (l.starts_with("# CONFIG_") && l.ends_with(" is not set"))
        })
        .take(5)
        .count()
        >= 5
}

/// Decompress gzip data with a size cap.
pub fn gunzip(data: &[u8], max: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    GzDecoder::new(data).take(max).read_to_end(&mut out).ok()?;
    Some(out)
}

/// Extract an embedded config (CONFIG_IKCONFIG) from an uncompressed kernel image.
pub fn extract_ikconfig(data: &[u8]) -> Option<String> {
    const START: &[u8] = b"IKCFG_ST";
    let pos = data.windows(START.len()).position(|w| w == START)?;
    let gz = &data[pos + START.len()..];
    let out = gunzip(gz, 16 << 20)?;
    let text = String::from_utf8(out).ok()?;
    looks_like_kconfig(&text).then_some(text)
}

fn weight(s: Severity) -> u32 {
    match s {
        Critical => 4,
        High => 3,
        Medium => 2,
        Low => 1,
        Info => 0,
    }
}

/// Run hardening checks and compute a score.
pub fn analyze(cfg: &KConfig) -> Analysis {
    let mut a = Analysis::new("kconfig");
    let arch = ["ARM64", "ARM", "X86_64", "X86", "RISCV", "MIPS", "PPC"]
        .iter()
        .find(|a| cfg.is_set(a))
        .copied()
        .unwrap_or("unknown");
    a.details.push(format!("architecture: {arch}"));
    if let Some(v) = cfg.opts.get("LOCALVERSION").filter(|v| v.len() > 2) {
        a.details.push(format!("localversion: {v}"));
    }

    let (mut got, mut total, mut passed, mut applicable) = (0u32, 0u32, 0u32, 0u32);
    let mut skipped = Vec::new();
    for c in CHECKS {
        if c.skip_if.is_some_and(|s| cfg.holds(s)) {
            skipped.push(c.option);
            continue;
        }
        applicable += 1;
        let w = weight(c.severity);
        total += w;
        if c.ok_if_any.iter().any(|cond| cfg.holds(*cond)) {
            got += w;
            passed += 1;
            continue;
        }
        let describe = |name: &str| match cfg.opts.get(name) {
            Some(v) if v == "n" => format!("# CONFIG_{name} is not set"),
            Some(v) => format!("CONFIG_{name}={v}"),
            None => format!("CONFIG_{name} absent"),
        };
        let current = if cfg.opts.contains_key(c.option) || c.ok_if_any.len() == 1 {
            describe(c.option)
        } else {
            // e.g. "No major LSM": show every alternative that was considered.
            c.ok_if_any
                .iter()
                .map(|cond| match cond {
                    Set(n) | Unset(n) => describe(n),
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        a.findings
            .push(Finding::new(c.id, format!("CONFIG_{}", c.option), c.help).evidence(current));
    }
    if !skipped.is_empty() {
        a.details
            .push(format!("not applicable on {arch}: {}", skipped.join(", ")));
    }

    let value = (got * 100).checked_div(total).unwrap_or(100);
    a.score = Some(Score {
        value,
        passed,
        total: applicable,
    });
    a.details.push(format!(
        "hardening score: {value}/100 ({passed}/{applicable} checks passed, severity weighted)"
    ));

    if let Some(raw) = cfg.opts.get("CMDLINE") {
        let line = raw.trim_matches('"');
        if !line.is_empty() {
            let mut f = cmdline::analyze(line, "CONFIG_CMDLINE");
            if !cfg.is_set("CMDLINE_FORCE") && !cfg.is_set("CMDLINE_EXTEND") {
                f = cmdline::demote(
                    f,
                    "(built-in command line is used only when the bootloader passes none; severity lowered)",
                );
            }
            a.findings.extend(f);
        }
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    const HARDENED: &str = "\
# Automatically generated file; DO NOT EDIT.
CONFIG_ARM64=y
CONFIG_RANDOMIZE_BASE=y
# CONFIG_DEVMEM is not set
CONFIG_MODULES=y
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y
CONFIG_SECURITY_LOCKDOWN_LSM=y
CONFIG_STACKPROTECTOR_STRONG=y
CONFIG_STRICT_KERNEL_RWX=y
CONFIG_STRICT_MODULE_RWX=y
CONFIG_HARDENED_USERCOPY=y
CONFIG_FORTIFY_SOURCE=y
CONFIG_SLAB_FREELIST_RANDOM=y
CONFIG_SLAB_FREELIST_HARDENED=y
CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y
# CONFIG_PROC_KCORE is not set
# CONFIG_KEXEC is not set
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_UNPRIV_DEFAULT_OFF=y
CONFIG_SECCOMP=y
CONFIG_SECURITY_DMESG_RESTRICT=y
CONFIG_PANIC_ON_OOPS=y
CONFIG_VMAP_STACK=y
CONFIG_SECURITY_SELINUX=y
CONFIG_DM_VERITY=y
";

    const WEAK: &str = "\
CONFIG_ARM=y
CONFIG_DEVMEM=y
CONFIG_DEVKMEM=y
CONFIG_MODULES=y
CONFIG_KGDB=y
CONFIG_KGDB_KDB=y
CONFIG_PROC_KCORE=y
CONFIG_CMDLINE=\"console=ttyS0,115200 init=/bin/sh\"
CONFIG_CMDLINE_FORCE=y
";

    #[test]
    fn hardened_config_scores_100() {
        let a = analyze(&parse(HARDENED));
        assert!(a.findings.is_empty(), "{:#?}", a.findings);
        assert_eq!(a.score.unwrap().value, 100);
    }

    #[test]
    fn weak_config_scores_low_and_flags_key_options() {
        let a = analyze(&parse(WEAK));
        let ids: Vec<&str> = a.findings.iter().map(|f| f.rule_id.as_str()).collect();
        for id in [
            "BL-KCFG-002",
            "BL-KCFG-005",
            "BL-KCFG-006",
            "BL-KCFG-007",
            "BL-KCFG-018",
            "BL-CMD-002",
        ] {
            assert!(ids.contains(&id), "missing {id}");
        }
        assert!(
            !ids.contains(&"BL-KCFG-001"),
            "KASLR is skipped on 32-bit ARM"
        );
        let score = a.score.unwrap();
        assert!(score.value < 20, "score {}", score.value);
        let cmd = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-CMD-002")
            .unwrap();
        assert_eq!(
            cmd.severity,
            Severity::Critical,
            "CMDLINE_FORCE keeps severity"
        );
    }

    #[test]
    fn legacy_option_aliases_are_accepted() {
        let cfg = parse("CONFIG_CC_STACKPROTECTOR_STRONG=y\nCONFIG_DEBUG_RODATA=y\n");
        let a = analyze(&cfg);
        let ids: Vec<&str> = a.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(!ids.contains(&"BL-KCFG-010"));
        assert!(!ids.contains(&"BL-KCFG-011"));
    }

    #[test]
    fn detection_and_ikconfig_extraction() {
        assert!(looks_like_kconfig(HARDENED));
        assert!(!looks_like_kconfig("bootdelay=3\n"));
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(HARDENED.as_bytes()).unwrap();
        let mut kernel = b"\x00\x01garbage-before".to_vec();
        kernel.extend_from_slice(b"IKCFG_ST");
        kernel.extend(gz.finish().unwrap());
        kernel.extend_from_slice(b"IKCFG_ED more kernel");
        let text = extract_ikconfig(&kernel).unwrap();
        assert!(text.contains("CONFIG_RANDOMIZE_BASE=y"));
        assert!(extract_ikconfig(b"no marker here").is_none());
    }
}
