//! Device tree (control DTB and kernel DTB) analysis.

use crate::fdt::Node;
use crate::finding::{Finding, Severity};
use crate::{Analysis, cmdline, fit};

fn enabled(n: &Node) -> bool {
    match n.str("status") {
        None => true,
        Some(s) => s == "okay" || s == "ok",
    }
}

fn compatibles(n: &Node) -> Vec<String> {
    n.strs("compatible").unwrap_or_default()
}

const DEBUG_COMPAT: &[&str] = &[
    "jtag",
    "coresight",
    "arm,dcc",
    "-etm",
    "debug-module",
    "-swd",
];

fn is_debug(n: &Node) -> bool {
    let base = n.base_name().to_ascii_lowercase();
    if base.contains("jtag") || base.starts_with("etm") || base.starts_with("coresight") {
        return true;
    }
    compatibles(n).iter().any(|c| {
        let c = c.to_ascii_lowercase();
        DEBUG_COMPAT.iter().any(|p| c.contains(p))
    })
}

fn is_uart(n: &Node) -> bool {
    let base = n.base_name().to_ascii_lowercase();
    if base == "serial" || base == "uart" {
        return true;
    }
    compatibles(n).iter().any(|c| {
        let c = c.to_ascii_lowercase();
        c.contains("uart") || c.contains("serial") || c.contains("16550") || c.contains("pl011")
    })
}

/// Heuristic: does this look like a U-Boot control DTB (vs. a kernel DTB)?
fn is_uboot_control(root: &Node) -> bool {
    let mut hit = root.child_named("config").is_some()
        || root.child_named("binman").is_some()
        || root.child_named("signature").is_some();
    if !hit {
        root.walk(&mut |_, n| {
            if n.props.iter().any(|(k, _)| {
                k.starts_with("bootph-") || k.starts_with("u-boot,dm-") || k == "u-boot,boot-led"
            }) {
                hit = true;
            }
        });
    }
    hit
}

/// Analyze a device tree.
pub fn analyze(root: &Node) -> Analysis {
    let mut a = Analysis::new("dtb");
    if let Some(m) = root.str("model") {
        a.details.push(format!("model: {m}"));
    }
    if let Some(c) = root.strs("compatible") {
        a.details.push(format!("compatible: {}", c.join(", ")));
    }
    let control = is_uboot_control(root);
    if control {
        a.details
            .push("looks like a U-Boot control DTB".to_string());
    }

    // --- verified boot keys
    match root.child_named("signature") {
        Some(sig) => {
            if sig.children.is_empty() {
                a.findings.push(Finding::new(
                    "BL-DTB-003",
                    "/signature",
                    "/signature exists but contains no keys.",
                ));
            }
            for key in &sig.children {
                let path = format!("/signature/{}", key.name);
                let req = key.str("required");
                let algo = key.str("algo");
                let bits = key.u32("rsa,num-bits");
                a.details.push(format!(
                    "key {}: algo={} bits={} required={}",
                    key.name,
                    algo.clone().unwrap_or_else(|| "?".into()),
                    bits.map(|b| b.to_string()).unwrap_or_else(|| "-".into()),
                    req.clone().unwrap_or_else(|| "(none)".into()),
                ));
                match req.as_deref() {
                    Some("conf") => {}
                    Some("image") => a.findings.push(
                        Finding::new(
                            "BL-DTB-002",
                            path.as_str(),
                            "Key is required for images, not configurations.",
                        )
                        .evidence("required = \"image\""),
                    ),
                    Some(other) => a.findings.push(
                        Finding::new(
                            "BL-DTB-003",
                            path.as_str(),
                            format!("Unrecognized required value '{other}'; the key is likely not enforced."),
                        )
                        .evidence(format!("required = \"{other}\"")),
                    ),
                    None => a.findings.push(Finding::new(
                        "BL-DTB-003",
                        path.as_str(),
                        "Key has no required property; signature checking is optional.",
                    )),
                }
                let mut weak: Option<(Severity, String)> =
                    algo.as_deref().and_then(fit::sig_algo_issue);
                if let Some(b) = bits {
                    let w = if b < 2048 {
                        Some((Severity::High, format!("{b}-bit RSA modulus is factorable")))
                    } else if b < 3072 {
                        Some((
                            Severity::Low,
                            format!("{b}-bit RSA modulus is below 3072 bits"),
                        ))
                    } else {
                        None
                    };
                    if let Some(w) = w
                        && weak.as_ref().is_none_or(|x| w.0 > x.0)
                    {
                        weak = Some(w);
                    }
                }
                if let Some((sev, why)) = weak {
                    a.findings.push(
                        Finding::new("BL-DTB-008", path.as_str(), format!("Weak key: {why}."))
                            .severity(sev)
                            .evidence(format!(
                                "algo={} rsa,num-bits={}",
                                algo.clone().unwrap_or_default(),
                                bits.map(|b| b.to_string()).unwrap_or_default()
                            )),
                    );
                }
            }
        }
        None if control => a.findings.push(Finding::new(
            "BL-DTB-001",
            "/",
            "No /signature node with verified-boot public keys.",
        )),
        None => {}
    }

    // --- peripherals
    let mut debug = Vec::new();
    let mut uarts = Vec::new();
    let mut otg = Vec::new();
    root.walk(&mut |path, n| {
        if path == "/" || !enabled(n) {
            return;
        }
        if is_debug(n) {
            debug.push(path.to_string());
        } else if is_uart(n) {
            uarts.push(path.to_string());
        }
        if let Some(mode) = n.str("dr_mode")
            && (mode == "otg" || mode == "peripheral")
        {
            otg.push(format!("{path} ({mode})"));
        }
    });
    if !debug.is_empty() {
        a.findings.push(
            Finding::new(
                "BL-DTB-004",
                debug[0].as_str(),
                format!("{} debug node(s) enabled.", debug.len()),
            )
            .evidence(debug.join(", ")),
        );
    }
    if !uarts.is_empty() {
        a.findings.push(
            Finding::new(
                "BL-DTB-005",
                uarts[0].as_str(),
                format!("{} UART node(s) enabled.", uarts.len()),
            )
            .evidence(uarts.join(", ")),
        );
    }
    if !otg.is_empty() {
        a.findings.push(
            Finding::new(
                "BL-DTB-007",
                otg[0].split(' ').next().unwrap_or("/"),
                "USB controller configured for device/OTG mode.",
            )
            .evidence(otg.join(", ")),
        );
    }

    // --- /chosen
    if let Some(chosen) = root.child_named("chosen") {
        if let Some(sp) = chosen.str("stdout-path") {
            let target = sp.split(':').next().unwrap_or(&sp).to_string();
            let target_is_serial = target.contains("serial")
                || target.contains("uart")
                || resolve_alias(root, &target).is_some_and(is_uart);
            if target_is_serial {
                a.findings.push(
                    Finding::new(
                        "BL-DTB-006",
                        "/chosen/stdout-path",
                        format!("Boot console is '{sp}'."),
                    )
                    .evidence(format!("stdout-path = \"{sp}\"")),
                );
            }
        }
        if let Some(args) = chosen.str("bootargs") {
            a.findings
                .extend(cmdline::analyze(&args, "/chosen/bootargs"));
        }
    }

    // --- U-Boot /config node
    if let Some(cfg) = root.child_named("config") {
        if let Some(cmd) = cfg.str("bootcmd") {
            a.details.push(format!("/config bootcmd: {cmd}"));
        }
        if let Some(d) = cfg.u32("bootdelay-sec") {
            a.details
                .push(format!("/config bootdelay-sec: {}", d as i32));
        }
    }

    a
}

/// Resolve `stdout-path` targets given as an alias (`serial0`) or a path.
fn resolve_alias<'a>(root: &'a Node, target: &str) -> Option<&'a Node> {
    if target.starts_with('/') {
        return root.find(target);
    }
    let path = root.child_named("aliases")?.str(target)?;
    if path.starts_with('/') {
        return root.find(&path);
    }
    // DTS input: `serial0 = &uart1;` is stored as the label name.
    let mut found = None;
    root.walk(&mut |_, n| {
        if found.is_none() && n.labels.contains(&path) {
            found = Some(n);
        }
    });
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fdt;

    fn ids(a: &Analysis) -> Vec<&str> {
        a.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    fn key(required: Option<&str>, algo: &str, bits: u32) -> Node {
        let mut k = Node::new("key-dev")
            .prop_str("algo", algo)
            .prop_u32("rsa,num-bits", bits)
            .prop_str("key-name-hint", "dev");
        if let Some(r) = required {
            k = k.prop_str("required", r);
        }
        k
    }

    #[test]
    fn control_dtb_with_required_conf_key_is_clean() {
        let t = Node::new("/")
            .child(Node::new("signature").child(key(Some("conf"), "sha256,rsa4096", 4096)))
            .child(Node::new("config").prop_u32("bootdelay-sec", 0));
        let t = fdt::parse(&fdt::write(&t)).unwrap();
        let a = analyze(&t);
        assert!(a.findings.is_empty(), "{:#?}", a.findings);
        assert!(a.details.iter().any(|d| d.contains("required=conf")));
    }

    #[test]
    fn key_requirement_levels() {
        let t = Node::new("/").child(Node::new("signature").child(key(
            Some("image"),
            "sha256,rsa2048",
            2048,
        )));
        let a = analyze(&t);
        assert!(ids(&a).contains(&"BL-DTB-002"));
        let w = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-DTB-008")
            .unwrap();
        assert_eq!(w.severity, Severity::Low);

        let t = Node::new("/").child(Node::new("signature").child(key(None, "sha1,rsa1024", 1024)));
        let a = analyze(&t);
        assert!(ids(&a).contains(&"BL-DTB-003"));
        let w = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-DTB-008")
            .unwrap();
        assert_eq!(w.severity, Severity::High);
    }

    #[test]
    fn control_dtb_without_keys() {
        let t = Node::new("/").child(Node::new("config"));
        assert!(ids(&analyze(&t)).contains(&"BL-DTB-001"));
        // a kernel DTB without U-Boot markers should not be flagged
        let t = Node::new("/").prop_str("compatible", "acme,board");
        assert!(!ids(&analyze(&t)).contains(&"BL-DTB-001"));
    }

    #[test]
    fn debug_uart_otg_and_chosen() {
        let t = Node::new("/")
            .child(Node::new("aliases").prop_str("serial0", "/soc/serial@1000"))
            .child(
                Node::new("chosen")
                    .prop_str("stdout-path", "serial0:115200n8")
                    .prop_str("bootargs", "console=ttyS0 rd.shell"),
            )
            .child(
                Node::new("soc")
                    .child(Node::new("serial@1000").prop_str("compatible", "snps,dw-apb-uart"))
                    .child(
                        Node::new("serial@2000")
                            .prop_str("compatible", "snps,dw-apb-uart")
                            .prop_str("status", "disabled"),
                    )
                    .child(
                        Node::new("etm@3000")
                            .prop_strs("compatible", &["arm,coresight-etm4x", "arm,primecell"])
                            .prop_str("status", "okay"),
                    )
                    .child(Node::new("usb@4000").prop_str("dr_mode", "otg")),
            );
        let a = analyze(&t);
        let ids = ids(&a);
        for id in [
            "BL-DTB-004",
            "BL-DTB-005",
            "BL-DTB-006",
            "BL-DTB-007",
            "BL-CMD-001",
            "BL-CMD-005",
        ] {
            assert!(ids.contains(&id), "missing {id}: {ids:?}");
        }
        let uart = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-DTB-005")
            .unwrap();
        assert_eq!(uart.evidence.as_deref(), Some("/soc/serial@1000"));
    }
}
