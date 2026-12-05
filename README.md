# bootlint

Boot-chain security auditor for embedded Linux devices. `bootlint` reads the
artifacts you pull off a board during a hardware security assessment and
points out what lets an attacker with physical access (UART, removable media,
flash programmer, network) take over the boot flow:

- **U-Boot environment**: `fw_printenv` output, `uEnv.txt`, `setenv` scripts,
  and binary environment blobs (CRC32 header, single or redundant layout,
  little or big endian, auto-detected size, optional offset into a flash dump).
- **FIT images** (`.itb`, and `.its` source): images, configurations, hash and
  signature nodes, algorithm strength, configuration vs. image signing,
  `sign-images` / `hashed-nodes` coverage, embedded hash verification, and
  nested audits of embedded device trees and uncompressed kernels (IKCONFIG).
- **Device trees** (`.dtb`, and `.dts` source): U-Boot control DTB
  `/signature` keys and their `required` mode, enabled JTAG/CoreSight and UART
  nodes, USB OTG/peripheral mode, `/chosen` console and boot arguments.
- **Kernel configuration**: `.config`, `/proc/config.gz`, or an uncompressed
  kernel image with an embedded config; 31 hardening checks and a severity
  weighted score.

Output is a human report, JSON or SARIF 2.1.0, with `--fail-on` for CI gates.
It is a single static binary with no runtime dependencies, never executes
anything from the input and does not touch the network.

## Install

Prebuilt binaries are published on PyPI for Linux (x86_64 and aarch64, glibc and
musl), macOS (Apple Silicon and Intel) and Windows (x86_64), so no Rust toolchain is
needed:

```sh
pipx install bootlint        # or: uv tool install bootlint, or pip install bootlint
```

[hwntools](https://github.com/reflex-hs/hwntools) installs it together with the other
Reflex tools with `pip install "hwntools[tools]"`.

To build from source with Cargo:

```sh
# latest version from GitHub (works today)
cargo install --locked --git https://github.com/reflex-hs/bootlint

# from crates.io (once published)
cargo install --locked bootlint

# from a checkout
cargo install --locked --path .
```

Building from source requires Rust 1.88 or newer.

## Usage

```sh
# Auto-detects the input type from content
bootlint fw_printenv.txt
bootlint uboot-env.bin image.itb u-boot.dtb /proc/config.gz

# Scan an extracted boot partition or rootfs (known file names + any FDT blob)
bootlint ./extracted/boot/

# Environment inside a raw SPI flash dump at a known offset
bootlint --type env-bin --env-offset 0x100000 --env-size 0x10000 spi.bin

# Machine-readable output and CI gating
bootlint --json image.itb > report.json
bootlint --sarif -o bootlint.sarif uEnv.txt
bootlint --fail-on high uEnv.txt image.itb   # exit 1 if any high/critical finding

# Rule catalog
bootlint --list-rules
```

Options:

| Option | Description |
| --- | --- |
| `-t, --type <auto\|env\|env-bin\|fit\|dtb\|kconfig>` | Force the input type (default `auto`). |
| `-f, --format <human\|json\|sarif>` | Output format; `--json` and `--sarif` are shortcuts. |
| `-o, --output <FILE>` | Write the report to a file. |
| `--fail-on <SEVERITY>` | Exit 1 if a finding at or above `info/low/medium/high/critical` exists. |
| `--min-severity <SEVERITY>` | Hide findings below this severity. |
| `--env-size <N>` | Binary environment size (`CONFIG_ENV_SIZE`), e.g. `0x2000` or `8k`. |
| `--env-offset <N>` | Offset of the environment inside the file. |
| `-q, --quiet` | Hide the inventory/decoding details in the human report. |
| `--no-color` | Disable ANSI colors (also honours `NO_COLOR`). |

Exit codes: `0` success, `1` `--fail-on` threshold reached, `2` an input
could not be read or recognized.

To try it without real firmware, generate synthetic fixtures:

```sh
cargo run --example make_fixtures -- fixtures
bootlint fixtures/
```

## Sample output

```text
== fixtures/uboot-env.bin [uboot-env]
  | binary environment: size 0x2000, redundant (CRC + flag) header, little-endian CRC32 OK
  | flag byte 0x01
  | bootcmd=usb start; fatload usb 0 ${loadaddr} boot.scr; source ${loadaddr}; run mmcboot
  | bootdelay=2
  | bootargs=console=ttyS0,115200 root=/dev/mmcblk0p2 rootwait
  HIGH     BL-ENV-001 Autoboot can be interrupted without a stop key @ bootdelay
           Any key on the UART within 2 s stops autoboot and opens the U-Boot shell.
           evidence: bootdelay=2
  HIGH     BL-ENV-008 Boot from removable media or unauthenticated script @ bootcmd
           Boot flow probes or loads from USB storage.
           evidence: fatload usb 0 0x42000000 boot.scr; usb start
  MEDIUM   BL-CMD-001 Kernel console on a serial UART @ bootargs
           Kernel console is routed to serial device 'ttyS0'.
           evidence: console=ttyS0,115200
  MEDIUM   BL-ENV-008 Boot from removable media or unauthenticated script @ bootcmd
           Boot script executed with 'source'; it is unauthenticated unless loaded from a signed FIT.
           evidence: source 0x42000000
  LOW      BL-ENV-003 U-Boot console not silenced @ silent
           silent is not enabled (requires CONFIG_SILENT_CONSOLE).
           evidence: silent unset
  LOW      BL-ENV-005 No runtime environment access control (.flags) @ .flags
           No .flags variable restricts which variables may be changed.
  LOW      BL-ENV-007 Kernel booted without signature verification @ mmcboot
           bootm without a #config selector: if this is a legacy uImage it is only CRC-checked; if it is a FIT, signatures apply only with a required key in the control DTB.
           evidence: bootm 0x42000000

== fixtures/image.itb [fit]
  | description: Example FIT
  | image kernel-1: type=kernel arch=arm os=linux compression=gzip size=22 hash=[sha1] signature=[sha1,rsa2048]
  | image fdt-1: type=flat_dt arch=- os=- compression=none size=150 hash=[crc32] signature=[]
  | config conf-1 (default): kernel=kernel-1 fdt=fdt-1 signature=[]
  HIGH     BL-FIT-002 Weak hash algorithm @ /images/fdt-1/hash-1
           Image hash uses weak algorithm 'crc32'.
           evidence: algo = "crc32"
  HIGH     BL-FIT-004 Configuration not signed @ /configurations
           Only images are signed; configurations are not. Signed images can be recombined (mix-and-match).
  MEDIUM   BL-DTB-004 Debug peripheral enabled @ /images/fdt-1:/jtag@0
           1 debug node(s) enabled.
           evidence: /jtag@0
  MEDIUM   BL-FIT-002 Weak hash algorithm @ /images/kernel-1/hash-1
           Image hash uses weak algorithm 'sha1'.
           evidence: algo = "sha1"
  MEDIUM   BL-FIT-006 Weak signature algorithm @ /images/kernel-1/signature-1
           Signature algorithm: sha1 digest is collision-prone; RSA-2048 is below the 3072-bit level recommended beyond 2030.
           evidence: algo = "sha1,rsa2048"

Summary: 2 file(s), 12 finding(s): 0 critical 4 high 5 medium 3 low 0 info
```

## Rules

| ID | Default severity | Title |
| --- | --- | --- |
| `BL-ENV-001` | high | Autoboot can be interrupted without a stop key |
| `BL-ENV-002` | high | Autoboot disabled (bootdelay=-1) |
| `BL-ENV-003` | low | U-Boot console not silenced |
| `BL-ENV-004` | medium | Network boot command in the boot path |
| `BL-ENV-005` | low | No runtime environment access control (.flags) |
| `BL-ENV-006` | high | Image verification disabled |
| `BL-ENV-007` | medium | Kernel booted without signature verification |
| `BL-ENV-008` | high | Boot from removable media or unauthenticated script |
| `BL-ENV-009` | medium | USB download / flashing gadget reachable |
| `BL-ENV-010` | info | Environment CRC invalid |
| `BL-ENV-011` | info | Secure-boot related variable present |
| `BL-ENV-012` | info | Redundant environment copies differ |
| `BL-CMD-001` | medium | Kernel console on a serial UART |
| `BL-CMD-002` | critical | init replaced with a shell |
| `BL-CMD-003` | high | Single-user / rescue boot |
| `BL-CMD-004` | medium | Root filesystem or IP config from the network |
| `BL-CMD-005` | high | Initramfs / systemd debug shell |
| `BL-CMD-006` | low | Verbose kernel logging |
| `BL-CMD-007` | medium | Kernel security feature disabled on the command line |
| `BL-CMD-008` | high | Kernel debugger enabled on the command line |
| `BL-FIT-001` | medium | FIT image component has no hash node |
| `BL-FIT-002` | high | Weak hash algorithm |
| `BL-FIT-003` | high | FIT image is not signed |
| `BL-FIT-004` | high | Configuration not signed |
| `BL-FIT-005` | high | Configuration signature does not cover all referenced images |
| `BL-FIT-006` | medium | Weak signature algorithm |
| `BL-FIT-007` | high | Signature node without a value |
| `BL-FIT-008` | low | Broken FIT structure |
| `BL-FIT-009` | medium | Unit address in FIT node name |
| `BL-FIT-010` | high | Embedded hash does not match image data |
| `BL-FIT-011` | info | Image data stored externally |
| `BL-DTB-001` | medium | No verified-boot keys in U-Boot control DTB |
| `BL-DTB-002` | medium | Verified-boot key required for images only |
| `BL-DTB-003` | high | Verified-boot key not required |
| `BL-DTB-004` | medium | Debug peripheral enabled |
| `BL-DTB-005` | low | Serial UARTs enabled |
| `BL-DTB-006` | low | stdout-path points at a serial console |
| `BL-DTB-007` | low | USB controller in device/OTG mode |
| `BL-DTB-008` | medium | Weak verified-boot key |
| `BL-KCFG-001` | medium | KASLR disabled |
| `BL-KCFG-002` | medium | /dev/mem not restricted |
| `BL-KCFG-003` | low | /dev/mem I/O ranges not restricted |
| `BL-KCFG-004` | low | /dev/mem enabled |
| `BL-KCFG-005` | high | /dev/kmem enabled |
| `BL-KCFG-006` | high | Unsigned kernel modules can be loaded |
| `BL-KCFG-007` | high | Kernel debugger (KGDB) built in |
| `BL-KCFG-008` | medium | KDB shell built in |
| `BL-KCFG-009` | medium | Kernel lockdown not available |
| `BL-KCFG-010` | medium | Strong stack protector disabled |
| `BL-KCFG-011` | medium | Kernel text/rodata not write-protected |
| `BL-KCFG-012` | low | Module memory not write-protected |
| `BL-KCFG-013` | medium | Hardened usercopy disabled |
| `BL-KCFG-014` | medium | FORTIFY_SOURCE disabled |
| `BL-KCFG-015` | low | Slab freelist not randomized |
| `BL-KCFG-016` | low | Slab freelist not hardened |
| `BL-KCFG-017` | low | Heap memory not zeroed on allocation |
| `BL-KCFG-018` | medium | /proc/kcore enabled |
| `BL-KCFG-019` | medium | kexec enabled |
| `BL-KCFG-020` | low | Hibernation enabled |
| `BL-KCFG-021` | low | debugfs enabled |
| `BL-KCFG-022` | low | Magic SysRq enabled |
| `BL-KCFG-023` | low | Unprivileged BPF allowed by default |
| `BL-KCFG-024` | low | seccomp disabled |
| `BL-KCFG-025` | low | dmesg readable by unprivileged users |
| `BL-KCFG-026` | low | Kernel continues after an oops |
| `BL-KCFG-027` | low | Kernel config exposed in /proc/config.gz |
| `BL-KCFG-028` | low | /dev/port enabled |
| `BL-KCFG-029` | low | Kernel stacks lack guard pages |
| `BL-KCFG-030` | low | No major LSM enabled |
| `BL-KCFG-031` | low | dm-verity not available |

Findings may be raised or lowered from the default severity when context
warrants it (for example `bootdelay=0` is medium, `bootdelay=3` is high).

## How the checks work (and their limits)

`bootlint` is a static, heuristic auditor. It tells you where to look; it
does not prove a device is exploitable or secure. Things to keep in mind:

- **Environment vs. build configuration.** Many protections are compile-time
  U-Boot options that leave no trace in the environment:
  `CONFIG_AUTOBOOT_KEYED`, `CONFIG_SILENT_CONSOLE`, `CONFIG_ENV_FLAGS_LIST_STATIC`,
  `CONFIG_ENV_WRITEABLE_LIST`, `CONFIG_FIT_SIGNATURE`, a locked-down command
  set, or a read-only environment. A stop key in the environment only works
  if `CONFIG_AUTOBOOT_KEYED` is enabled. Confirm on the device.
- **Boot path reachability.** Variables are followed from `bootcmd`,
  `preboot`, `altbootcmd` and `bootargs` through `run` and `${var}`
  references (including distro-boot style `run bootcmd_${target}`, which is
  treated as a prefix match). Findings in variables that are never referenced
  are reported one severity lower. Fallback branches (`if ...; else run
  netboot; fi`) count as reachable, because forcing the first branch to fail
  is usually easy with physical access.
- **`bootm` without `#config`** cannot be classified statically: a legacy
  uImage is CRC-only, a FIT is only signature-checked if the control DTB has a
  required key. It is reported as low so you check which one it is.
- **`.flags` and full environments.** Checks that only make sense for a full
  environment (`silent`, `.flags`, missing `bootdelay`) run only when the input
  has `bootcmd` plus `bootdelay` or `baudrate`, so `uEnv.txt` fragments are
  not flagged for them.
- **FIT signing.** Configuration signatures are what U-Boot recommends;
  image-only signatures allow mix-and-match of signed images. Coverage uses
  `hashed-nodes` when present (it is written by mkimage when signing), else
  `sign-images`; if neither exists, mkimage's default (`kernel`, `fdt`,
  `script`) is assumed and the finding says so. Signature values are not
  cryptographically verified (no public key is needed or used); embedded
  `crc32/md5/sha1/sha256/sha384/sha512` hashes are recomputed. External-data
  FITs (`data-offset`/`data-position`) are not hash-verified.
- **Algorithm strength.** `sha1` digests are medium, `md5`/`crc32` high,
  RSA below 2048 bits high, RSA-2048 low (acceptable until about 2030 per
  NIST SP 800-131A), RSA-3072/4096 and ECDSA P-256/P-384 pass.
- **Control DTB detection** uses markers (`/config`, `/binman`,
  `bootph-*`/`u-boot,dm-*` properties, `/signature`). Keys might be in a
  separate DTB appended to U-Boot; audit that file too.
- **Debug peripherals** are recognized by node names and compatibles
  (`jtag`, `coresight`, `etm`, `arm,dcc`, ...). Vendor-specific debug blocks
  with unusual names will be missed. Enabled UARTs are expected on most
  boards and are reported as low so you can map them to header pins.
- **DTS parsing** is best effort: preprocessor macros are not expanded
  (unknown identifiers in cells become 0) and `/incbin/` data is empty. Use
  the compiled `.dtb` when you have it.
- **Kernel config score** is `sum(weight of passed checks) / sum(weight of
  applicable checks)`, with weights high=3, medium=2, low=1. Some options do
  not exist on every architecture or kernel version; KASLR is skipped on
  32-bit ARM, and legacy names (`CC_STACKPROTECTOR_STRONG`, `DEBUG_RODATA`)
  are accepted. `CONFIG_CMDLINE` is audited, at lower severity unless
  `CMDLINE_FORCE`/`CMDLINE_EXTEND` makes it authoritative.
- **Binary environments** are located by CRC32 for the file size, half the
  file size and common `CONFIG_ENV_SIZE` values. If no CRC matches,
  `bootlint` decodes the content heuristically and reports `BL-ENV-010`.
  It does not search a whole flash image for environments; use
  `--env-offset` (for example after locating `bootcmd=` with `strings -t x`).

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Test fixtures are synthesized in code: binary environments are built with
real CRC32 headers and FIT/DTB blobs are produced by the built-in FDT writer
(`bootlint::fdt::write`), so no vendor firmware is needed or included.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Copyright (c) 2026 Reflex Hardware Security.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
