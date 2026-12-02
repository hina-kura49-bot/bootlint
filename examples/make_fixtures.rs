//! Write synthetic binary fixtures (environment blob, FIT image, control DTB)
//! into a directory so bootlint can be tried without real firmware.
//!
//! Usage: cargo run --example make_fixtures -- <output-dir>

use bootlint::env::build_binary;
use bootlint::fdt::{Node, write};
use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    let dir = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "fixtures".into()));
    std::fs::create_dir_all(&dir)?;

    // Redundant 8 KiB environment, as found in a raw SPI/NAND dump.
    let env = build_binary(
        &[
            ("bootdelay", "2"),
            ("baudrate", "115200"),
            (
                "bootargs",
                "console=ttyS0,115200 root=/dev/mmcblk0p2 rootwait",
            ),
            (
                "bootcmd",
                "usb start; fatload usb 0 ${loadaddr} boot.scr; source ${loadaddr}; run mmcboot",
            ),
            (
                "mmcboot",
                "ext4load mmc 0:1 ${loadaddr} fitImage; bootm ${loadaddr}",
            ),
            ("loadaddr", "0x42000000"),
        ],
        0x2000,
        Some(1),
        false,
    );
    std::fs::write(dir.join("uboot-env.bin"), env)?;

    // FIT image with signed images but an unsigned configuration.
    let kernel = Node::new("kernel-1")
        .prop_str("description", "Linux kernel")
        .prop_str("type", "kernel")
        .prop_str("arch", "arm")
        .prop_str("os", "linux")
        .prop_str("compression", "gzip")
        .prop("data", b"\x1f\x8b-not-really-a-kernel".to_vec())
        .child(Node::new("hash-1").prop_str("algo", "sha1"))
        .child(
            Node::new("signature-1")
                .prop_str("algo", "sha1,rsa2048")
                .prop_str("key-name-hint", "dev")
                .prop("value", vec![0x5a; 256]),
        );
    let fdt = Node::new("fdt-1")
        .prop_str("type", "flat_dt")
        .prop_str("compression", "none")
        .prop(
            "data",
            write(
                &Node::new("/").child(
                    Node::new("jtag@0")
                        .prop_str("compatible", "acme,jtag")
                        .prop_str("status", "okay"),
                ),
            ),
        )
        .child(Node::new("hash-1").prop_str("algo", "crc32"));
    let fit = Node::new("/")
        .prop_str("description", "Example FIT")
        .child(Node::new("images").child(kernel).child(fdt))
        .child(
            Node::new("configurations")
                .prop_str("default", "conf-1")
                .child(
                    Node::new("conf-1")
                        .prop_str("kernel", "kernel-1")
                        .prop_str("fdt", "fdt-1"),
                ),
        );
    std::fs::write(dir.join("image.itb"), write(&fit))?;

    // U-Boot control DTB whose key is only required for images.
    let ctrl = Node::new("/")
        .prop_str("model", "Example board")
        .child(
            Node::new("signature").child(
                Node::new("key-dev")
                    .prop_str("required", "image")
                    .prop_str("algo", "sha256,rsa2048")
                    .prop_u32("rsa,num-bits", 2048)
                    .prop_str("key-name-hint", "dev"),
            ),
        )
        .child(Node::new("config").prop_u32("bootdelay-sec", 2));
    std::fs::write(dir.join("u-boot.dtb"), write(&ctrl))?;

    println!("wrote fixtures to {}", dir.display());
    Ok(())
}
