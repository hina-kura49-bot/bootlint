//! FIT (Flattened Image Tree, .itb) analysis.

use crate::fdt::{self, Node};
use crate::finding::{Finding, Severity};
use crate::{Analysis, dtb, kconfig};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Configuration properties that reference images.
const IMAGE_REF_PROPS: &[&str] = &[
    "kernel",
    "fdt",
    "ramdisk",
    "loadables",
    "firmware",
    "fpga",
    "setup",
    "script",
    "standalone",
    "tee",
];

/// Images signed by mkimage when a configuration signature has no sign-images.
const DEFAULT_SIGN_IMAGES: &[&str] = &["kernel", "fdt", "script"];

/// Returns true if the tree looks like a FIT image.
pub fn is_fit(root: &Node) -> bool {
    root.child_named("images")
        .is_some_and(|i| !i.children.is_empty())
        || (root.child_named("configurations").is_some() && root.child_named("images").is_some())
}

/// Assess a signature algorithm string such as `sha256,rsa2048`.
pub fn sig_algo_issue(algo: &str) -> Option<(Severity, String)> {
    let lower = algo.to_ascii_lowercase();
    let (hash, crypto) = lower.split_once(',').unwrap_or((lower.as_str(), ""));
    let mut issues = Vec::new();
    let mut sev = Severity::Info;
    match hash {
        "md5" => {
            issues.push("md5 digest is broken");
            sev = sev.max(Severity::High);
        }
        "sha1" => {
            issues.push("sha1 digest is collision-prone");
            sev = sev.max(Severity::Medium);
        }
        _ => {}
    }
    if let Some(bits) = crypto
        .strip_prefix("rsa")
        .and_then(|b| b.parse::<u32>().ok())
    {
        if bits < 2048 {
            issues.push("RSA modulus below 2048 bits is factorable");
            sev = sev.max(Severity::High);
        } else if bits < 3072 {
            issues.push("RSA-2048 is below the 3072-bit level recommended beyond 2030");
            sev = sev.max(Severity::Low);
        }
    }
    if issues.is_empty() {
        None
    } else {
        Some((sev, issues.join("; ")))
    }
}

fn hash_algo_severity(algo: &str) -> Option<Severity> {
    let a = algo.to_ascii_lowercase();
    if a.starts_with("crc") || a == "md5" {
        Some(Severity::High)
    } else if a == "sha1" {
        Some(Severity::Medium)
    } else {
        None
    }
}

/// Compute a FIT hash value over `data`; None for unsupported algorithms.
fn compute_hash(algo: &str, data: &[u8]) -> Option<Vec<u8>> {
    Some(match algo.to_ascii_lowercase().as_str() {
        "crc32" => crc32fast::hash(data).to_be_bytes().to_vec(),
        "md5" => Md5::digest(data).to_vec(),
        "sha1" => Sha1::digest(data).to_vec(),
        "sha256" => Sha256::digest(data).to_vec(),
        "sha384" => Sha384::digest(data).to_vec(),
        "sha512" => Sha512::digest(data).to_vec(),
        _ => return None,
    })
}

fn sub_nodes<'a>(n: &'a Node, prefix: &str) -> Vec<&'a Node> {
    n.children
        .iter()
        .filter(|c| c.base_name().starts_with(prefix))
        .collect()
}

/// Analyze a parsed FIT image.
pub fn analyze(root: &Node) -> Analysis {
    let mut a = Analysis::new("fit");
    let empty = Node::new("images");
    let images = root.child_named("images").unwrap_or(&empty);
    let empty_conf = Node::new("configurations");
    let configs = root.child_named("configurations").unwrap_or(&empty_conf);

    if let Some(d) = root.str("description") {
        a.details.push(format!("description: {d}"));
    }

    let mut any_image_sig = false;
    let mut at_names = Vec::new();
    let mut external = Vec::new();

    for img in &images.children {
        let path = format!("/images/{}", img.name);
        if img.name.contains('@') {
            at_names.push(path.clone());
        }
        let hashes = sub_nodes(img, "hash");
        let sigs = sub_nodes(img, "signature");
        let hash_algos: Vec<String> = hashes.iter().filter_map(|h| h.str("algo")).collect();
        let sig_algos: Vec<String> = sigs.iter().filter_map(|s| s.str("algo")).collect();
        let data = img.raw("data");
        let size = data
            .map(|d| d.len() as u64)
            .or_else(|| img.u32("data-size").map(u64::from));
        a.details.push(format!(
            "image {}: type={} arch={} os={} compression={} size={} hash=[{}] signature=[{}]",
            img.name,
            img.str("type").unwrap_or_else(|| "?".into()),
            img.str("arch").unwrap_or_else(|| "-".into()),
            img.str("os").unwrap_or_else(|| "-".into()),
            img.str("compression").unwrap_or_else(|| "none".into()),
            size.map(|s| s.to_string()).unwrap_or_else(|| "?".into()),
            hash_algos.join(","),
            sig_algos.join(","),
        ));

        if hashes.is_empty() {
            a.findings.push(Finding::new(
                "BL-FIT-001",
                path.as_str(),
                "Image has no hash-* node.",
            ));
        }
        for h in &hashes {
            let hpath = format!("{path}/{}", h.name);
            let Some(algo) = h.str("algo") else {
                continue;
            };
            if let Some(sev) = hash_algo_severity(&algo) {
                a.findings.push(
                    Finding::new(
                        "BL-FIT-002",
                        hpath.as_str(),
                        format!("Image hash uses weak algorithm '{algo}'."),
                    )
                    .severity(sev)
                    .evidence(format!("algo = \"{algo}\"")),
                );
            }
            if let (Some(d), Some(stored)) = (data, h.raw("value"))
                && let Some(calc) = compute_hash(&algo, d)
                && calc.as_slice() != stored
            {
                a.findings.push(
                    Finding::new(
                        "BL-FIT-010",
                        hpath.as_str(),
                        format!("Stored {algo} value does not match the embedded image data."),
                    )
                    .evidence(format!(
                        "stored {} computed {}",
                        hex(stored),
                        hex(&calc)
                    )),
                );
            }
        }
        if data.is_none() && (img.has("data-offset") || img.has("data-position")) {
            external.push(path.clone());
        }
        for s in &sigs {
            any_image_sig = true;
            check_signature(&mut a, s, &format!("{path}/{}", s.name));
        }

        // Nested content audits.
        let compressed = img.str("compression").is_some_and(|c| c != "none");
        if let Some(d) = data.filter(|_| !compressed) {
            match img.str("type").as_deref() {
                Some("flat_dt") if fdt::is_fdt(d) => {
                    if let Ok(tree) = fdt::parse(d) {
                        let nested = dtb::analyze(&tree);
                        prefix_into(&mut a, nested, &path);
                    }
                }
                Some("kernel") | Some("kernel_noload") => {
                    if let Some(cfg) = kconfig::extract_ikconfig(d) {
                        let nested = kconfig::analyze(&kconfig::parse(&cfg));
                        a.score = nested.score;
                        prefix_into(&mut a, nested, &path);
                    }
                }
                _ => {}
            }
        }
    }

    // --- configurations
    let default = configs.str("default");
    match &default {
        Some(d) if configs.child_named(d).is_none() => a.findings.push(Finding::new(
            "BL-FIT-008",
            "/configurations",
            format!("Default configuration '{d}' does not exist."),
        )),
        None if !configs.children.is_empty() => a.findings.push(Finding::new(
            "BL-FIT-008",
            "/configurations",
            "No default configuration is set.",
        )),
        _ => {}
    }

    let mut signed_confs = Vec::new();
    let mut unsigned_confs = Vec::new();
    for conf in &configs.children {
        let path = format!("/configurations/{}", conf.name);
        if conf.name.contains('@') {
            at_names.push(path.clone());
        }
        let mut refs: Vec<(String, String)> = Vec::new();
        for prop in IMAGE_REF_PROPS {
            for name in conf.strs(prop).unwrap_or_default() {
                if name.is_empty() {
                    continue;
                }
                if images.child_named(&name).is_none() {
                    a.findings.push(Finding::new(
                        "BL-FIT-008",
                        path.as_str(),
                        format!("{prop} references missing image '{name}'."),
                    ));
                }
                refs.push((prop.to_string(), name));
            }
        }
        let sigs = sub_nodes(conf, "signature");
        a.details.push(format!(
            "config {}{}: {} signature=[{}]",
            conf.name,
            if default.as_deref() == Some(conf.name.as_str()) {
                " (default)"
            } else {
                ""
            },
            refs.iter()
                .map(|(p, n)| format!("{p}={n}"))
                .collect::<Vec<_>>()
                .join(" "),
            sigs.iter()
                .map(|s| {
                    format!(
                        "{} key={}",
                        s.str("algo").unwrap_or_else(|| "?".into()),
                        s.str("key-name-hint").unwrap_or_else(|| "?".into())
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        ));
        if sigs.is_empty() {
            unsigned_confs.push(path.clone());
            continue;
        }
        signed_confs.push(path.clone());
        for s in &sigs {
            let spath = format!("{path}/{}", s.name);
            check_signature(&mut a, s, &spath);
            check_coverage(&mut a, s, &spath, &refs);
        }
    }

    if !at_names.is_empty() {
        a.findings.push(
            Finding::new(
                "BL-FIT-009",
                "/",
                "Node names contain '@'. Ensure U-Boot is 2021.04 or newer (CVE-2021-27097/27138 rejected such names).",
            )
            .evidence(at_names.join(", ")),
        );
    }
    if !external.is_empty() {
        a.findings.push(
            Finding::new(
                "BL-FIT-011",
                "/images",
                "Some images use external data; their hashes were not verified.",
            )
            .evidence(external.join(", ")),
        );
    }

    if !any_image_sig && signed_confs.is_empty() {
        a.findings.push(Finding::new(
            "BL-FIT-003",
            "/",
            "No image or configuration carries a signature node.",
        ));
    } else if signed_confs.is_empty() {
        a.findings.push(Finding::new(
            "BL-FIT-004",
            "/configurations",
            "Only images are signed; configurations are not. Signed images can be recombined (mix-and-match).",
        ));
    } else if !unsigned_confs.is_empty() {
        let unsigned_default = default
            .as_ref()
            .is_some_and(|d| unsigned_confs.contains(&format!("/configurations/{d}")));
        a.findings.push(
            Finding::new(
                "BL-FIT-004",
                "/configurations",
                if unsigned_default {
                    "The default configuration is unsigned while others are signed."
                } else {
                    "Some configurations are unsigned and may be selectable (bootm addr#conf)."
                },
            )
            .severity(if unsigned_default {
                Severity::High
            } else {
                Severity::Medium
            })
            .evidence(unsigned_confs.join(", ")),
        );
    }

    a
}

fn check_signature(a: &mut Analysis, s: &Node, path: &str) {
    let algo = s.str("algo");
    if let Some(algo) = &algo
        && let Some((sev, why)) = sig_algo_issue(algo)
    {
        a.findings.push(
            Finding::new("BL-FIT-006", path, format!("Signature algorithm: {why}."))
                .severity(sev)
                .evidence(format!("algo = \"{algo}\"")),
        );
    }
    if !s.raw("value").is_some_and(|v| !v.is_empty()) {
        a.findings.push(Finding::new(
            "BL-FIT-007",
            path,
            "Signature node has no value: this FIT was assembled but never signed.",
        ));
    }
}

fn check_coverage(a: &mut Analysis, s: &Node, path: &str, refs: &[(String, String)]) {
    if let Some(hashed) = s.strs("hashed-nodes") {
        let missing: Vec<String> = refs
            .iter()
            .filter(|(_, name)| !hashed.iter().any(|h| h == &format!("/images/{name}")))
            .map(|(p, n)| format!("{p}={n}"))
            .collect();
        if !missing.is_empty() {
            a.findings.push(
                Finding::new(
                    "BL-FIT-005",
                    path,
                    "hashed-nodes does not include every image referenced by this configuration.",
                )
                .evidence(missing.join(", ")),
            );
        }
        return;
    }
    let (list, assumed) = match s.strs("sign-images") {
        Some(l) => (l, false),
        None => (
            DEFAULT_SIGN_IMAGES.iter().map(|s| s.to_string()).collect(),
            true,
        ),
    };
    let missing: Vec<String> = refs
        .iter()
        .filter(|(p, _)| !list.contains(p))
        .map(|(p, n)| format!("{p}={n}"))
        .collect();
    if !missing.is_empty() {
        let msg = if assumed {
            "sign-images is absent; assuming mkimage's default (kernel, fdt, script), these referenced images are not covered."
        } else {
            "sign-images does not list every image type referenced by this configuration."
        };
        a.findings.push(
            Finding::new("BL-FIT-005", path, msg)
                .severity(if assumed {
                    Severity::Medium
                } else {
                    Severity::High
                })
                .evidence(missing.join(", ")),
        );
    }
}

/// Merge a nested analysis, prefixing locations with the containing image path.
fn prefix_into(a: &mut Analysis, nested: Analysis, path: &str) {
    for mut f in nested.findings {
        f.location = format!("{path}:{}", f.location);
        a.findings.push(f);
    }
    for d in nested.details {
        a.details.push(format!("  {path} ({}): {d}", nested.kind));
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(a: &Analysis) -> Vec<&str> {
        a.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    fn image(name: &str, typ: &str, data: &[u8], hash_algo: &str) -> Node {
        let value = compute_hash(hash_algo, data).unwrap();
        Node::new(name)
            .prop_str("type", typ)
            .prop_str("compression", "none")
            .prop("data", data.to_vec())
            .child(
                Node::new("hash-1")
                    .prop_str("algo", hash_algo)
                    .prop("value", value),
            )
    }

    fn conf_sig(algo: &str, sign_images: Option<&[&str]>, signed: bool) -> Node {
        let mut s = Node::new("signature-1")
            .prop_str("algo", algo)
            .prop_str("key-name-hint", "dev");
        if let Some(l) = sign_images {
            s = s.prop_strs("sign-images", l);
        }
        if signed {
            s = s.prop("value", vec![0xaa; 256]);
        }
        s
    }

    fn fit(images: Vec<Node>, confs: Vec<Node>, default: Option<&str>) -> Node {
        let mut c = Node::new("configurations");
        if let Some(d) = default {
            c = c.prop_str("default", d);
        }
        for x in confs {
            c = c.child(x);
        }
        let mut i = Node::new("images");
        for x in images {
            i = i.child(x);
        }
        Node::new("/")
            .prop_str("description", "test fit")
            .child(i)
            .child(c)
    }

    fn good_fit() -> Node {
        fit(
            vec![
                image("kernel", "kernel", b"KERNEL", "sha256"),
                image("fdt", "flat_dt", b"not a dtb", "sha256"),
            ],
            vec![
                Node::new("conf-1")
                    .prop_str("kernel", "kernel")
                    .prop_str("fdt", "fdt")
                    .child(conf_sig("sha256,rsa4096", Some(&["kernel", "fdt"]), true)),
            ],
            Some("conf-1"),
        )
    }

    #[test]
    fn well_signed_fit_is_clean() {
        let tree = good_fit();
        // roundtrip through the binary format like a real .itb
        let parsed = fdt::parse(&fdt::write(&tree)).unwrap();
        assert!(is_fit(&parsed));
        let a = analyze(&parsed);
        assert!(a.findings.is_empty(), "{:#?}", a.findings);
        assert!(
            a.details
                .iter()
                .any(|d| d.contains("config conf-1 (default)"))
        );
    }

    #[test]
    fn unsigned_fit_is_flagged() {
        let tree = fit(
            vec![image("kernel", "kernel", b"K", "crc32")],
            vec![Node::new("conf-1").prop_str("kernel", "kernel")],
            Some("conf-1"),
        );
        let a = analyze(&tree);
        assert!(ids(&a).contains(&"BL-FIT-003"));
        let weak = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-FIT-002")
            .unwrap();
        assert_eq!(weak.severity, Severity::High);
    }

    #[test]
    fn image_only_signatures_flagged_as_mix_and_match() {
        let k = image("kernel", "kernel", b"K", "sha256").child(
            Node::new("signature-1")
                .prop_str("algo", "sha1,rsa2048")
                .prop("value", vec![1; 256]),
        );
        let tree = fit(
            vec![k],
            vec![Node::new("conf-1").prop_str("kernel", "kernel")],
            Some("conf-1"),
        );
        let a = analyze(&tree);
        assert!(ids(&a).contains(&"BL-FIT-004"));
        let weak = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-FIT-006")
            .unwrap();
        assert_eq!(weak.severity, Severity::Medium);
        assert!(weak.message.contains("sha1"));
    }

    #[test]
    fn incomplete_sign_images_and_placeholder_signature() {
        let tree = fit(
            vec![
                image("kernel", "kernel", b"K", "sha256"),
                image("rd", "ramdisk", b"R", "sha256"),
            ],
            vec![
                Node::new("conf-1")
                    .prop_str("kernel", "kernel")
                    .prop_str("ramdisk", "rd")
                    .child(conf_sig("sha256,rsa1024", Some(&["kernel"]), false)),
            ],
            Some("conf-1"),
        );
        let a = analyze(&tree);
        let ids = ids(&a);
        assert!(ids.contains(&"BL-FIT-005"));
        assert!(ids.contains(&"BL-FIT-007"));
        let algo = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-FIT-006")
            .unwrap();
        assert_eq!(algo.severity, Severity::High);
    }

    #[test]
    fn hashed_nodes_take_precedence_over_sign_images() {
        let mut sig = conf_sig("sha256,ecdsa256", None, true);
        sig = sig.prop_strs(
            "hashed-nodes",
            &["/", "/configurations/conf-1", "/images/kernel"],
        );
        let tree = fit(
            vec![
                image("kernel", "kernel", b"K", "sha256"),
                image("fdt", "flat_dt", b"F", "sha256"),
            ],
            vec![
                Node::new("conf-1")
                    .prop_str("kernel", "kernel")
                    .prop_str("fdt", "fdt")
                    .child(sig),
            ],
            Some("conf-1"),
        );
        let a = analyze(&tree);
        let f = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-FIT-005")
            .unwrap();
        assert!(f.evidence.as_deref().unwrap().contains("fdt=fdt"));
    }

    #[test]
    fn tampered_data_and_structure_problems() {
        let mut k = image("kernel@1", "kernel", b"ORIGINAL", "sha256");
        k.set_prop("data", b"TAMPERED".to_vec());
        let tree = fit(
            vec![k],
            vec![
                Node::new("conf@1")
                    .prop_str("kernel", "kernel@1")
                    .prop_str("fdt", "missing")
                    .child(conf_sig("sha256,rsa4096", Some(&["kernel", "fdt"]), true)),
            ],
            Some("nope"),
        );
        let a = analyze(&tree);
        let ids = ids(&a);
        assert!(ids.contains(&"BL-FIT-010"));
        assert!(ids.contains(&"BL-FIT-009"));
        assert_eq!(ids.iter().filter(|i| **i == "BL-FIT-008").count(), 2);
    }

    #[test]
    fn unsigned_default_among_signed_configs() {
        let mut t = good_fit();
        let confs = t
            .children
            .iter_mut()
            .find(|c| c.name == "configurations")
            .unwrap();
        confs
            .children
            .push(Node::new("conf-dbg").prop_str("kernel", "kernel"));
        confs.set_prop("default", b"conf-dbg\0".to_vec());
        let a = analyze(&t);
        let f = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-FIT-004")
            .unwrap();
        assert_eq!(f.severity, Severity::High);
    }

    #[test]
    fn embedded_dtb_is_audited() {
        let dtb_tree = Node::new("/").child(
            Node::new("jtag@100")
                .prop_str("compatible", "acme,jtag")
                .prop_str("status", "okay"),
        );
        let blob = fdt::write(&dtb_tree);
        let mut t = good_fit();
        let images = t.children.iter_mut().find(|c| c.name == "images").unwrap();
        images.children[1] = image("fdt", "flat_dt", &blob, "sha256");
        let a = analyze(&t);
        let f = a
            .findings
            .iter()
            .find(|f| f.rule_id == "BL-DTB-004")
            .unwrap();
        assert!(f.location.starts_with("/images/fdt:"));
    }

    #[test]
    fn algo_strength_table() {
        assert!(sig_algo_issue("sha256,rsa4096").is_none());
        assert!(sig_algo_issue("sha384,ecdsa384").is_none());
        assert_eq!(sig_algo_issue("sha256,rsa2048").unwrap().0, Severity::Low);
        assert_eq!(sig_algo_issue("sha1,rsa4096").unwrap().0, Severity::Medium);
        assert_eq!(sig_algo_issue("sha256,rsa1024").unwrap().0, Severity::High);
    }
}
