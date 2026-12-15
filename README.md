# defender — ransomware / spyware defender MVP

Cross-platform Rust CLI (Linux, Windows, macOS). **Zero external crates** — one
binary, nothing to audit but this repo.

## Brutal honesty first

This is a **detection layer, not a full antivirus**, and it does not magically
detect Pegasus. No scanner does.

- Keep Windows Defender / ClamAV / your OS protection ON. This tool adds what
  they are weak at: canary files, mass-encryption watch, persistence audit,
  and explainable heuristic scoring.
- Pegasus-class spyware lives on phones and hides below the OS. For that, use
  Amnesty International's **Mobile Verification Toolkit (MVT)** with current
  indicators of compromise. This tool's job is desktop/laptop defense.
- Heuristics miss brand-new malware and flag some innocent files. Every
  finding shows its reasons and score. **Nothing is ever auto-deleted.**

## Build

You need a Rust toolchain (https://rustup.rs), then:

```bash
cargo build --release
# binary: target/release/defender   (defender.exe on Windows)
cargo test
```

Build on each OS you want to run it on — a Linux binary will not run on Windows.

## Commands

```bash
# Scan a folder recursively (exit code 2 if HIGH/CRITICAL findings)
defender scan ~/Downloads
defender scan C:\Users\me --json report.json
defender scan ~/Downloads --hash-list known-bad-sha256.txt --all

# What auto-starts on this machine? (autostart, systemd, cron, shell rc,
# registry Run keys, Startup folder, scheduled tasks, LaunchAgents)
defender persistence

# Suspicious running processes (deleted binaries, temp-folder binaries,
# reverse-shell style command lines)
defender processes

# Canary decoys: plant them in folders ransomware would hit first
defender canary init ~/Documents
defender canary check ~/Documents

# Watch a folder: alert on canary tamper or mass file changes (encryption)
defender watch ~/Documents
defender watch ~/Documents --seconds 3600 --threshold 25

# Move a suspect file into a vault (renamed so it cannot run), never delete
defender quarantine ~/Downloads/suspicious.exe --vault ~/quarantine

defender hash somefile.bin
```

## How scoring works

Each file earns points for independent signals; the verdict is the total:

| Signal | Points |
|---|---|
| Known-malware SHA-256 hash match | +100 |
| Script that deletes shadow copies / backups / recovery | +55–60 |
| Ransom-note filename or text | +40–60 |
| Ransomware-style extension (`.locked`, `.encrypted`, …) | +50 |
| Double extension (`invoice.pdf.exe`) | +45 |
| Executable binary disguised as a document | +40 |
| Executable in Downloads/temp/cache | +30 |
| Hidden executable | +25 |
| High-entropy (packed) executable or obfuscated script | +20–25 |
| Reverse-shell / download-and-run patterns in scripts | +15–45 |
| Plain executable file type | +10 |

Verdicts: **CRITICAL** ≥ 80, **HIGH** ≥ 50, **SUSPICIOUS** ≥ 30, **LOW** ≥ 1.

By default the scanner skips `.git`, `node_modules`, and `target` (dev noise
and huge). Use `--include-dev-dirs` to scan everything. Files over 64 MB are
name-checked but not hashed (`--max-file-mb` to change).

## Hash list

`--hash-list` takes one SHA-256 per line. Good public sources to build one
from: MalwareBazaar (abuse.ch), VirusShare, and your own incident notes.
Only use hashes from sources you trust — a poisoned list flags innocent files.

## Roadmap (in order of actual value)

1. **YARA rules** support (thousands of public rules exist) — biggest
   detection jump for the effort.
2. **Real-time file events** instead of 2s polling (fanotify on Linux, ETW on
   Windows, FSEvents on macOS), with automatic process kill on canary tamper.
3. **Network audit**: map processes to outbound connections, flag unknown
   destinations and beaconing intervals.
4. **Tauri GUI** (Rust core + TypeScript UI) with scheduled scans and alerts.
5. **Signed hash-feed updates** so the known-bad list stays fresh.
6. **Android companion** that checks installed-app permissions, accessibility
   services, and device-admin apps (the usual spyware footholds), and points
   Pegasus worries at MVT.

## License

MIT. Defensive use only — this tool detects and quarantines; it contains no
malware, no exploits, and no evasion code.
