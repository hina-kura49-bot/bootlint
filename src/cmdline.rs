//! Kernel command line analysis shared by the U-Boot environment, device tree
//! `/chosen/bootargs` and `CONFIG_CMDLINE` checks.

use crate::finding::{Finding, Severity};

/// Consoles that are not hardware UARTs.
const NON_UART_CONSOLES: &[&str] = &["tty0", "tty1", "tty", "null", "none", "netcon0"];

/// Returns true if `console=` value names a serial device.
pub fn is_uart_console(dev: &str) -> bool {
    let name = dev.split(',').next().unwrap_or(dev);
    if name.is_empty() || NON_UART_CONSOLES.contains(&name) {
        return false;
    }
    // tty<N> are virtual terminals; anything else starting with tty (ttyS, ttyAMA,
    // ttymxc, ttyO, ttyPS, ttyMSM, ttySAC, ttyLP, ttyUSB...) is serial.
    if let Some(rest) = name.strip_prefix("tty") {
        return !rest.chars().all(|c| c.is_ascii_digit());
    }
    // Firmware-style consoles: uart8250,mmio,..., hvc, ttyDCC etc.
    name.starts_with("uart") || name.starts_with("hvc") || name.starts_with("dcc")
}

const SHELLS: &[&str] = &[
    "/bin/sh",
    "/bin/bash",
    "/bin/ash",
    "/bin/busybox",
    "/bin/dash",
    "/bin/zsh",
    "/sbin/sh",
    "/usr/bin/sh",
    "/usr/bin/bash",
    "sh",
];

/// Analyze a kernel command line. `location` is where it came from.
pub fn analyze(cmdline: &str, location: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let mut verbose = Vec::new();
    let mut weakened = Vec::new();
    let mut debugger = Vec::new();
    let mut network = Vec::new();

    for &tok in &tokens {
        let (key, val) = match tok.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (tok, None),
        };
        match (key, val) {
            ("console", Some(v)) if is_uart_console(v) => {
                out.push(
                    Finding::new(
                        "BL-CMD-001",
                        location,
                        format!(
                            "Kernel console is routed to serial device '{}'.",
                            v.split(',').next().unwrap_or(v)
                        ),
                    )
                    .evidence(tok),
                );
            }
            ("init" | "rdinit", Some(v)) => {
                let base = v.trim_matches('"');
                if SHELLS.contains(&base) || base.ends_with("/sh") {
                    out.push(
                        Finding::new(
                            "BL-CMD-002",
                            location,
                            format!("{key}= starts '{base}' instead of the normal init system."),
                        )
                        .evidence(tok),
                    );
                }
            }
            ("single" | "S" | "s" | "1" | "emergency" | "rescue" | "-s", None) => {
                out.push(
                    Finding::new(
                        "BL-CMD-003",
                        location,
                        format!("'{tok}' boots into single-user / rescue mode."),
                    )
                    .evidence(tok),
                );
            }
            ("systemd.unit", Some(v)) if v.starts_with("rescue") || v.starts_with("emergency") => {
                out.push(
                    Finding::new(
                        "BL-CMD-003",
                        location,
                        format!("systemd.unit={v} boots into a rescue shell."),
                    )
                    .evidence(tok),
                );
            }
            ("root", Some("/dev/nfs")) | ("nfsroot", Some(_)) => network.push(tok),
            ("ip", Some(v)) if v != "off" && v != "none" => network.push(tok),
            ("rd.shell" | "rd.break" | "rd.emergency" | "rd.rescue", _)
            | ("systemd.debug-shell" | "systemd.debug_shell", _) => {
                if val.is_none_or(|v| v != "0" && v != "false" && v != "no") {
                    out.push(
                        Finding::new(
                            "BL-CMD-005",
                            location,
                            format!("'{tok}' enables a root debug shell."),
                        )
                        .evidence(tok),
                    );
                }
            }
            ("loglevel", Some(v)) if v.parse::<u32>().is_ok_and(|n| n >= 7) => verbose.push(tok),
            ("debug" | "ignore_loglevel" | "initcall_debug" | "earlycon" | "earlyprintk", _)
            | ("memblock", Some("debug")) => verbose.push(tok),
            ("selinux" | "enforcing" | "apparmor" | "module.sig_enforce", Some("0"))
            | ("security", Some("none"))
            | ("lockdown", Some("none"))
            | ("iomem", Some("relaxed"))
            | ("mitigations", Some("off"))
            | ("init_on_alloc" | "init_on_free", Some("0"))
            | ("pti" | "kpti", Some("off" | "0"))
            | ("randomize_kstack_offset", Some("off" | "0"))
            | ("nokaslr" | "nosmap" | "nosmep" | "nopti" | "noexec" | "norandmaps", None) => {
                weakened.push(tok)
            }
            ("kgdboc" | "kgdbcon" | "kgdbwait" | "kgdbdbgp" | "kgdboc_earlycon", _) => {
                debugger.push(tok)
            }
            _ => {}
        }
    }

    if !network.is_empty() {
        out.push(
            Finding::new(
                "BL-CMD-004",
                location,
                "Kernel mounts its root filesystem or configures IP from the network.",
            )
            .evidence(network.join(" ")),
        );
    }
    if !verbose.is_empty() {
        out.push(
            Finding::new(
                "BL-CMD-006",
                location,
                "Verbose or early kernel logging is enabled.",
            )
            .evidence(verbose.join(" ")),
        );
    }
    if !weakened.is_empty() {
        out.push(
            Finding::new(
                "BL-CMD-007",
                location,
                "Kernel hardening is weakened by command line parameters.",
            )
            .evidence(weakened.join(" ")),
        );
    }
    if !debugger.is_empty() {
        out.push(
            Finding::new(
                "BL-CMD-008",
                location,
                "Kernel debugger (KGDB) is configured on a console.",
            )
            .evidence(debugger.join(" ")),
        );
    }
    out
}

/// Lower the severity of every finding by one step.
pub fn demote(findings: Vec<Finding>, note: &str) -> Vec<Finding> {
    findings
        .into_iter()
        .map(|mut f| {
            f.severity = f.severity.lower();
            f.message = format!("{} {note}", f.message);
            f
        })
        .collect()
}

/// Highest severity in a list.
pub fn max_severity(findings: &[Finding]) -> Option<Severity> {
    findings.iter().map(|f| f.severity).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(cmd: &str) -> Vec<String> {
        analyze(cmd, "bootargs")
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }

    #[test]
    fn uart_console_detection() {
        assert!(is_uart_console("ttyS0,115200n8"));
        assert!(is_uart_console("ttyAMA0"));
        assert!(is_uart_console("ttymxc1,115200"));
        assert!(is_uart_console("uart8250,mmio32,0x1c28000"));
        assert!(!is_uart_console("tty0"));
        assert!(!is_uart_console("tty1"));
        assert!(!is_uart_console("null"));
    }

    #[test]
    fn hardened_cmdline_is_clean() {
        assert!(ids("root=/dev/mmcblk0p2 rootwait ro quiet console=tty1").is_empty());
    }

    #[test]
    fn detects_shell_init_and_single_user() {
        let ids = ids("console=ttyS0,115200 init=/bin/sh single");
        assert!(ids.contains(&"BL-CMD-001".to_string()));
        assert!(ids.contains(&"BL-CMD-002".to_string()));
        assert!(ids.contains(&"BL-CMD-003".to_string()));
        let f = analyze("init=/bin/sh", "x");
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn detects_network_debug_and_weakening() {
        let ids = ids(
            "root=/dev/nfs nfsroot=10.0.0.1:/srv ip=dhcp rd.shell loglevel=8 nokaslr selinux=0 kgdboc=ttyS0,115200",
        );
        for id in [
            "BL-CMD-004",
            "BL-CMD-005",
            "BL-CMD-006",
            "BL-CMD-007",
            "BL-CMD-008",
        ] {
            assert!(ids.contains(&id.to_string()), "missing {id} in {ids:?}");
        }
    }

    #[test]
    fn low_loglevel_and_disabled_flags_are_ignored() {
        assert!(ids("loglevel=3 rd.shell=0 ip=off").is_empty());
    }

    #[test]
    fn demote_lowers_severity() {
        let f = demote(analyze("init=/bin/sh", "x"), "(unused)");
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].message.ends_with("(unused)"));
    }
}
