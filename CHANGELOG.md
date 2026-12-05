# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Prebuilt binaries on PyPI: `pip install bootlint` (or `pipx install bootlint`)
  installs the `bootlint` command without a Rust toolchain. Wheels are built with maturin
  for Linux x86_64/aarch64 (manylinux and musllinux), macOS arm64/x86_64 and Windows
  x86_64 by the new `release` workflow, which publishes them to PyPI with Trusted
  Publishing when a `v*` tag is pushed.

## [0.1.0] - 2026-12-03

### Added

- U-Boot environment auditing for text (`fw_printenv`, `uEnv.txt`, `setenv`
  scripts) and binary blobs (CRC32, redundant flag byte, endianness and size
  auto-detection, `--env-size` / `--env-offset`).
- Boot path reachability analysis through `run` and `${var}` references.
- Kernel command line checks shared by bootargs, `/chosen/bootargs` and
  `CONFIG_CMDLINE`.
- FIT image auditing: hash/signature inventory, algorithm strength,
  configuration vs. image signing, `sign-images` / `hashed-nodes` coverage,
  embedded hash verification, unit-address node names, nested DTB and
  IKCONFIG audits; `.its` source support.
- Device tree auditing: control DTB `/signature` keys and `required` mode,
  debug peripherals, UARTs, USB OTG, `/chosen`; `.dts` source support.
- Kernel config hardening checks (31 rules) with a weighted score; `.config`,
  gzip (`/proc/config.gz`) and IKCONFIG-in-kernel inputs.
- Human, JSON and SARIF 2.1.0 output; `--fail-on`, `--min-severity`,
  directory scanning and `--list-rules`.
