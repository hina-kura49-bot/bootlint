//! Rule catalog. Every finding refers to one of these rules by ID.

use crate::finding::Severity;
use crate::kconfig;

/// Static description of a rule.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub help: &'static str,
}

const fn r(id: &'static str, severity: Severity, title: &'static str, help: &'static str) -> Rule {
    Rule {
        id,
        severity,
        title,
        help,
    }
}

use Severity::*;

/// Rules for kernel command lines (U-Boot bootargs, /chosen/bootargs, CONFIG_CMDLINE).
pub const CMDLINE_RULES: &[Rule] = &[
    r(
        "BL-CMD-001",
        Medium,
        "Kernel console on a serial UART",
        "console= points at a hardware UART, exposing kernel messages and often a login prompt on the debug header.",
    ),
    r(
        "BL-CMD-002",
        Critical,
        "init replaced with a shell",
        "init=/bin/sh (or rdinit=) gives an unauthenticated root shell at boot.",
    ),
    r(
        "BL-CMD-003",
        High,
        "Single-user / rescue boot",
        "single, S, 1, emergency or rescue targets typically drop to a root shell without full authentication.",
    ),
    r(
        "BL-CMD-004",
        Medium,
        "Root filesystem or IP config from the network",
        "root=/dev/nfs, nfsroot= or ip= make the device trust network-supplied data during boot.",
    ),
    r(
        "BL-CMD-005",
        High,
        "Initramfs / systemd debug shell",
        "rd.shell, rd.break or systemd.debug-shell provide a root shell on the console.",
    ),
    r(
        "BL-CMD-006",
        Low,
        "Verbose kernel logging",
        "loglevel>=7, debug, ignore_loglevel, earlycon or initcall_debug leak addresses and driver details on the console.",
    ),
    r(
        "BL-CMD-007",
        Medium,
        "Kernel security feature disabled on the command line",
        "Parameters such as selinux=0, nokaslr, module.sig_enforce=0, lockdown=none, iomem=relaxed or mitigations=off weaken kernel hardening.",
    ),
    r(
        "BL-CMD-008",
        High,
        "Kernel debugger enabled on the command line",
        "kgdboc= / kgdbwait / kgdbcon expose the in-kernel debugger over a console.",
    ),
];

/// Rules for the U-Boot environment.
pub const ENV_RULES: &[Rule] = &[
    r(
        "BL-ENV-001",
        High,
        "Autoboot can be interrupted without a stop key",
        "bootdelay >= 0 with no bootstopkey / bootstopkeysha256 / bootdelaykey lets anyone on the UART stop autoboot and reach the U-Boot shell.",
    ),
    r(
        "BL-ENV-002",
        High,
        "Autoboot disabled (bootdelay=-1)",
        "bootdelay=-1 disables autoboot entirely, so the device drops straight to the U-Boot prompt.",
    ),
    r(
        "BL-ENV-003",
        Low,
        "U-Boot console not silenced",
        "silent is not set; U-Boot prints its banner, environment-driven commands and memory layout on the UART.",
    ),
    r(
        "BL-ENV-004",
        Medium,
        "Network boot command in the boot path",
        "tftp/dhcp/bootp/pxe/nfs/wget in bootcmd (or scripts it runs) loads code from the network, typically without authentication.",
    ),
    r(
        "BL-ENV-005",
        Low,
        "No runtime environment access control (.flags)",
        "No .flags variable is present. Unless CONFIG_ENV_FLAGS_LIST_STATIC or CONFIG_ENV_WRITEABLE_LIST is set at build time, bootcmd/bootargs can be changed from the shell or with fw_setenv.",
    ),
    r(
        "BL-ENV-006",
        High,
        "Image verification disabled",
        "verify=n disables image checksum verification in bootm; secure-boot style variables set to off suggest verification is disabled.",
    ),
    r(
        "BL-ENV-007",
        Medium,
        "Kernel booted without signature verification",
        "bootz/booti/go boot raw images that U-Boot never signature-checks; bootm without a FIT configuration may be a legacy uImage protected only by CRC32.",
    ),
    r(
        "BL-ENV-008",
        High,
        "Boot from removable media or unauthenticated script",
        "Loading from USB, or running a boot script with 'source', executes attacker-replaceable content unless it is inside a signed FIT.",
    ),
    r(
        "BL-ENV-009",
        Medium,
        "USB download / flashing gadget reachable",
        "fastboot, dfu, ums or rockusb allow reading or writing flash over USB.",
    ),
    r(
        "BL-ENV-010",
        Info,
        "Environment CRC invalid",
        "The binary environment CRC32 did not match; U-Boot would ignore it and use the built-in default environment.",
    ),
    r(
        "BL-ENV-011",
        Info,
        "Secure-boot related variable present",
        "A variable hints at secure/verified boot. The environment cannot prove that fuses or keys are actually provisioned.",
    ),
    r(
        "BL-ENV-012",
        Info,
        "Redundant environment copies differ",
        "The two redundant environment copies contain different variables; the active one is chosen by the flag byte.",
    ),
];

/// Rules for FIT images.
pub const FIT_RULES: &[Rule] = &[
    r(
        "BL-FIT-001",
        Medium,
        "FIT image component has no hash node",
        "Images without hash-* subnodes cannot be integrity checked or covered by a configuration signature.",
    ),
    r(
        "BL-FIT-002",
        High,
        "Weak hash algorithm",
        "crc32/md5 (and to a lesser extent sha1) hashes can be forged; configuration signatures sign these hash values, so a weak image hash undermines the signature.",
    ),
    r(
        "BL-FIT-003",
        High,
        "FIT image is not signed",
        "No signature nodes in images or configurations. Anyone able to write the boot medium can replace the kernel.",
    ),
    r(
        "BL-FIT-004",
        High,
        "Configuration not signed",
        "Only images are signed (or some configurations are unsigned). Image-only signatures allow mix-and-match attacks combining validly signed images in a malicious configuration.",
    ),
    r(
        "BL-FIT-005",
        High,
        "Configuration signature does not cover all referenced images",
        "An image referenced by a signed configuration is missing from sign-images / hashed-nodes, so it can be swapped without breaking the signature.",
    ),
    r(
        "BL-FIT-006",
        Medium,
        "Weak signature algorithm",
        "sha1-based signatures or RSA keys below 3072 bits (RSA-1024 is broken; RSA-2048 is acceptable only until about 2030).",
    ),
    r(
        "BL-FIT-007",
        High,
        "Signature node without a value",
        "A signature node exists but holds no value property; mkimage was probably not run with a signing key, so nothing is actually signed.",
    ),
    r(
        "BL-FIT-008",
        Low,
        "Broken FIT structure",
        "Missing default configuration, or a configuration references a non-existent image.",
    ),
    r(
        "BL-FIT-009",
        Medium,
        "Unit address in FIT node name",
        "Node names containing '@' were used to bypass FIT signature verification in U-Boot before 2021.04 (CVE-2021-27097 / CVE-2021-27138).",
    ),
    r(
        "BL-FIT-010",
        High,
        "Embedded hash does not match image data",
        "The stored hash value differs from the hash of the embedded data: the image was modified after signing or is corrupt.",
    ),
    r(
        "BL-FIT-011",
        Info,
        "Image data stored externally",
        "data-offset/data-position images were not hash-verified by bootlint (external data is not read).",
    ),
];

/// Rules for device trees (control DTB and kernel DTB).
pub const DTB_RULES: &[Rule] = &[
    r(
        "BL-DTB-001",
        Medium,
        "No verified-boot keys in U-Boot control DTB",
        "This looks like a U-Boot control DTB but has no /signature node, so U-Boot cannot enforce FIT signatures (keys might live in a separate DTB).",
    ),
    r(
        "BL-DTB-002",
        Medium,
        "Verified-boot key required for images only",
        "required = \"image\" verifies individual images, not configurations, leaving mix-and-match attacks possible. Prefer required = \"conf\".",
    ),
    r(
        "BL-DTB-003",
        High,
        "Verified-boot key not required",
        "A /signature key without a required property is optional: U-Boot boots unsigned FIT images when no key is required.",
    ),
    r(
        "BL-DTB-004",
        Medium,
        "Debug peripheral enabled",
        "JTAG/CoreSight/DCC style debug blocks are enabled (status okay or absent).",
    ),
    r(
        "BL-DTB-005",
        Low,
        "Serial UARTs enabled",
        "Enabled UART controllers are candidate debug consoles; check which one is wired to a header.",
    ),
    r(
        "BL-DTB-006",
        Low,
        "stdout-path points at a serial console",
        "/chosen/stdout-path selects a UART for the boot console.",
    ),
    r(
        "BL-DTB-007",
        Low,
        "USB controller in device/OTG mode",
        "dr_mode = peripheral/otg enables USB gadget functionality (DFU, fastboot, ACM consoles) as an attack surface.",
    ),
    r(
        "BL-DTB-008",
        Medium,
        "Weak verified-boot key",
        "The public key in /signature uses sha1 or an RSA modulus below 3072 bits.",
    ),
];

/// Iterate over every rule, including the kernel config hardening rules.
pub fn all() -> Vec<Rule> {
    let mut v: Vec<Rule> = Vec::new();
    v.extend_from_slice(ENV_RULES);
    v.extend_from_slice(CMDLINE_RULES);
    v.extend_from_slice(FIT_RULES);
    v.extend_from_slice(DTB_RULES);
    v.extend(kconfig::rules());
    v
}

/// Find a rule by ID.
pub fn lookup(id: &str) -> Option<Rule> {
    ENV_RULES
        .iter()
        .chain(CMDLINE_RULES)
        .chain(FIT_RULES)
        .chain(DTB_RULES)
        .copied()
        .find(|r| r.id == id)
        .or_else(|| kconfig::rules().find(|r| r.id == id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn rule_ids_are_unique() {
        let all = all();
        let ids: HashSet<_> = all.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), all.len());
    }

    #[test]
    fn lookup_finds_kconfig_rules() {
        assert!(lookup("BL-KCFG-001").is_some());
        assert!(lookup("BL-ENV-001").is_some());
        assert!(lookup("BL-NOPE-999").is_none());
    }
}
