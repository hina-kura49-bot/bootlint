//! End-to-end tests of the `bootlint` binary using synthesized fixtures.

use bootlint::env::build_binary;
use bootlint::fdt::{self, Node};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("bootlint-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bootlint"))
}

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

fn run_json(args: &[&str]) -> (Value, i32) {
    let out = bin().arg("--json").args(args).output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}): {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (v, out.status.code().unwrap())
}

fn rule_ids(v: &Value, file: usize) -> Vec<String> {
    v["files"][file]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn weak_text_env_reports_and_fail_on_sets_exit_code() {
    let p = testdata("weak-uboot-env.txt");
    let (v, code) = run_json(&[p.to_str().unwrap()]);
    assert_eq!(code, 0, "no --fail-on means success");
    assert_eq!(v["files"][0]["kind"], "uboot-env");
    let ids = rule_ids(&v, 0);
    for id in [
        "BL-ENV-001",
        "BL-ENV-004",
        "BL-ENV-007",
        "BL-CMD-001",
        "BL-CMD-004",
    ] {
        assert!(ids.contains(&id.to_string()), "missing {id}: {ids:?}");
    }
    let (_, code) = run_json(&["--fail-on", "high", p.to_str().unwrap()]);
    assert_eq!(code, 1);
}

#[test]
fn hardened_env_passes_fail_on_low() {
    let p = testdata("hardened-uboot-env.txt");
    let (v, code) = run_json(&["--fail-on", "low", p.to_str().unwrap()]);
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["summary"]["total"], 0);
}

#[test]
fn binary_env_with_offset_and_size() {
    let t = TempDir::new("envbin");
    let mut img = vec![0u8; 0x200];
    img.extend(build_binary(
        &[
            ("bootdelay", "1"),
            ("bootcmd", "tftp 0x1000 x; bootm 0x1000"),
        ],
        0x2000,
        Some(1),
        false,
    ));
    let p = t.write("flash.bin", &img);
    let (v, code) = run_json(&[
        "--type",
        "env-bin",
        "--env-offset",
        "0x200",
        "--env-size",
        "8k",
        p.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    let ids = rule_ids(&v, 0);
    assert!(ids.contains(&"BL-ENV-004".to_string()), "{ids:?}");
    let details = v["files"][0]["details"][0].as_str().unwrap();
    assert!(details.contains("redundant"), "{details}");
}

#[test]
fn fit_image_sarif_output() {
    let t = TempDir::new("fit");
    let tree = Node::new("/")
        .child(
            Node::new("images").child(
                Node::new("kernel")
                    .prop_str("type", "kernel")
                    .prop("data", b"kernel".to_vec())
                    .child(Node::new("hash-1").prop_str("algo", "sha1")),
            ),
        )
        .child(
            Node::new("configurations")
                .prop_str("default", "conf-1")
                .child(Node::new("conf-1").prop_str("kernel", "kernel")),
        );
    let p = t.write("image.itb", &fdt::write(&tree));
    let out = bin()
        .args(["--sarif", "--fail-on", "high"])
        .arg(&p)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["version"], "2.1.0");
    let ids: Vec<&str> = v["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["ruleId"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"BL-FIT-003"));
    assert!(ids.contains(&"BL-FIT-002"));
}

#[test]
fn directory_scan_picks_known_files_and_dtbs() {
    let t = TempDir::new("dir");
    std::fs::create_dir_all(t.0.join("boot")).unwrap();
    t.write(
        "boot/uEnv.txt",
        b"bootargs=console=ttyS0 init=/bin/sh\nuenvcmd=run x\n",
    );
    t.write(
        "boot/unnamed.blob",
        &fdt::write(&Node::new("/").child(Node::new("config"))),
    );
    t.write("boot/README", b"not scanned");
    let (v, _) = run_json(&[t.0.to_str().unwrap()]);
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{v:#}");
    let all: Vec<String> = (0..2).flat_map(|i| rule_ids(&v, i)).collect();
    assert!(all.contains(&"BL-CMD-002".to_string()));
    assert!(all.contains(&"BL-DTB-001".to_string()));
}

#[test]
fn dts_and_kconfig_fixtures() {
    let (v, _) = run_json(&[
        testdata("board.dts").to_str().unwrap(),
        testdata("kernel-weak.config").to_str().unwrap(),
    ]);
    let dts = rule_ids(&v, 0);
    for id in [
        "BL-DTB-004",
        "BL-DTB-005",
        "BL-DTB-006",
        "BL-DTB-007",
        "BL-CMD-005",
    ] {
        assert!(dts.contains(&id.to_string()), "missing {id}: {dts:?}");
    }
    assert_eq!(v["files"][1]["kind"], "kconfig");
    let score = v["files"][1]["score"]["value"].as_u64().unwrap();
    assert!(score < 50, "score {score}");
}

#[test]
fn unreadable_input_exits_2_and_min_severity_filters() {
    let t = TempDir::new("bad");
    let p = t.write("junk.bin", &[0x5a; 100]);
    let (v, code) = run_json(&[p.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(v["files"][0]["error"].is_string());

    let (v, _) = run_json(&[
        "--min-severity",
        "critical",
        testdata("weak-uboot-env.txt").to_str().unwrap(),
    ]);
    for f in v["files"][0]["findings"].as_array().unwrap() {
        assert_eq!(f["severity"], "critical");
    }
}

#[test]
fn list_rules_and_human_output() {
    let out = bin().arg("--list-rules").output().unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("BL-ENV-001") && s.contains("BL-KCFG-031"));

    let out = bin()
        .arg("--no-color")
        .arg(testdata("weak-uboot-env.txt"))
        .output()
        .unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("Summary:"));
    assert!(s.contains("[uboot-env]"));
}
