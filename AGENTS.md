# AGENTS.md

## Purpose

This repository accepts AI-assisted contributions, but only with **responsible, transparent, and reviewable** use. Humans remain accountable for every change that lands.

These instructions apply to AI coding agents and humans using AI tools when working in this repository.

## Responsible and transparent AI use (required)

- **Disclose AI assistance.** Do not present AI-generated code, analysis, or text as purely manual work when it materially came from an AI tool.
- **Keep a human in the loop.** A human must review, understand, and take responsibility for AI-assisted changes before they are committed or submitted.
- **Do not fabricate results.** Never claim tests, boots, hardware validation, or commands were run if they were not. State what was checked and what was not.
- **Preserve provenance.** When AI is used for a commit, add the AI as a co-author on that commit so the history is auditable.
- **Respect licenses and third-party code.** Do not paste in code with unclear provenance. This project is GPL-2.0-or-later (see `LICENSE`/`NOTICE`) and includes third-party components under `third_party/`.
- **Be careful with destructive/system-level changes.** Stela is a UEFI boot program that touches firmware, PCIe devices, storage, GPU, and network hardware. Prefer minimal, evidence-based changes; avoid untested runtime behavior changes.

### Commit co-author policy (mandatory when AI is used)

Every commit that was authored or materially assisted by an AI **must** include a `Co-authored-by` trailer identifying the AI tool/model. Example:

```text
Co-authored-by: Iceman Free (AI, OpenCode) <noreply@opencode.ai>
```

Rules:
- Use the real tool/model name that assisted (do not attribute to a human).
- Keep the trailer honest and specific; if multiple AI systems were used, add one trailer per system.
- The human committer remains responsible for the commit content and message.
- Do not add an AI co-author trailer to commits that had no AI assistance.

### PR / issue transparency

When AI assistance is used in a PR, issue comment, or log analysis, include a short note describing:
- what the AI did (e.g. "drafted patch", "analyzed boot log", "summarized code"),
- what was verified by a human/tooling,
- what was **not** verified (especially real-hardware boot/install behavior).

## Repository findings (familiarization)

### What this project is

Stela (this fork: `NikNikovsky/Stela-Mods`, upstream lineage: `tylertms/Stela`) is a translation-based Apple Silicon layer for x86-64 PCs. It boots as a UEFI program, translates arm64e code to x86-64, includes a Metal driver for NVIDIA GPUs, and models Apple-silicon hardware (presented as an M2 Mac mini). See `README.md` for supported hardware and user-facing instructions.

### Top-level layout

- `crates/` - Rust workspace crates (main implementation).
- `crates/stela-boot/` - UEFI boot application (excluded from default workspace members; built for its own target). Contains boot/engine, hardware bring-up, install flow, drivers integration.
- `crates/stela-boot-core/` - shared boot-core logic/data structures used by boot code.
- `crates/stela-cli/` - `stela` CLI/installer/update/log tool.
- `crates/stela-drivers/` and `crates/stela-driver-*` - device/driver components (audio, gpu, net, storage, base/core).
- `crates/stela-engine/`, `stela-soc/`, `stela-runtime/`, `stela-compiler/`, `stela-loader/` - translation/runtime/SoC/compiler pieces.
- `crates/stela-mesa/` - Mesa-related component (excluded from default workspace members).
- `guest/` - ARM64e/macOS-side components installed into the guest (e.g. StelaGPU kext / Stela.app packaging inputs).
- `xtask/` - development tasks (`cargo xtask ...`).
- `assets/` - images/icons.
- `third_party/` - vendored third-party sources (e.g. smoltcp; other fetched/built deps may appear during dist builds).
- `LICENSES/`, `LICENSE`, `NOTICE` - licensing.

### Build / dev entry points

From `README.md` and `xtask/src/main.rs`:

- `cargo xtask dist` - build release `stela` with matching `stela.efi` embedded (heavy; fetches/builds large deps on first run).
- `cargo xtask check [--fix] [--low-memory]` - formatting + strict clippy + tests.
- `cargo xtask boot ...` - build/run/debug UEFI mount in x86 QEMU.
- `cargo xtask guest` - build ARM64e guest components (StelaGPU kext objects, etc.).
- `cargo xtask app [--mac ...]` - build Stela.app.

Notes observed locally:
- `rust-toolchain.toml` pins the Rust toolchain (`channel = "nightly"`; components include rust-src/llvm-tools/clippy/rustfmt; UEFI target `x86_64-unknown-uefi`).
- On this Windows machine, `cargo`/`rustc` were not installed natively, but WSL (`FedoraLinux-44`, WSL2) had `cargo`/`rustc`/`python3`/`clang` available (`lld` not found on PATH). Full dist builds also require LLVM/Clang/LLD per README.

### Relevant areas for network issues

- `crates/stela-boot/src/engine/network.rs` - guest network engine/beat reporting.
- `crates/stela-driver-net/` - network driver implementations.
- `crates/stela-boot-core/src/` - boot-core helpers (new helpers should be placed here when shared/testable, with unit tests when practical).

## PR #12 (reece-builds/Stela-Mods) testability note (local hardware)

PR checked: https://github.com/reece-builds/Stela-Mods/pull/12 ("fix(network): log the host adapter's state when the guest's frames stop", commit `c59ea3d`).

What it changes (from patch): adds `stela-boot-core/src/guest_network.rs` (`starved()` based on counter deltas) with unit tests, exports it from `stela-boot-core/src/lib.rs`, and updates `crates/stela-boot/src/engine/network.rs` to log adapter state when the guest sends but receives nothing since the last report. **Logging-only; receive path unchanged.**

Local hardware relevance (observed on this machine):
- NIC: **Killer E2600 Gigabit Ethernet Controller** (PCI `VEN_10EC&DEV_2600&SUBSYS_157E1025&REV_21`, Realtek, link up) - this matches the PR/issue hardware family (RTL8168H / Killer E2600, DEV_2600).
- System: Windows 11 IoT Enterprise LTSC (10.0.26100), Intel i7-12700F, 48 GB RAM, NVIDIA RTX 3070 (RTX 30-series is a supported GPU class per README), NVMe disks.
- WSL2 available; native Windows Rust toolchain not installed.

Conclusion:
- **Hardware match: yes** (the target NIC is present).
- **Static/unit-test verification: plausible** (the PR adds pure Rust unit tests in `stela-boot-core`; running them requires a Rust toolchain/appropriate target setup).
- **End-to-end runtime validation of the reported macOS DHCP stall: only possible by booting this machine into Stela with the patched build and a macOS guest setup.** This session did not reboot or run Stela; no boot/runtime test was performed. Before any boot test, confirm Secure Boot is off, back up important data, and follow the project's normal install/log collection flow.
