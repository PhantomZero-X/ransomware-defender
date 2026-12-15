# defender — ransomware / spyware defender

[![CI](https://github.com/PhantomZero-X/ransomware-defender/actions/workflows/ci.yml/badge.svg)](https://github.com/PhantomZero-X/ransomware-defender/actions/workflows/ci.yml)

Cross-platform Rust CLI (Linux, Windows, macOS). One binary. Two
dependencies earn their keep: [yara-x](https://github.com/VirusTotal/yara-x),
VirusTotal's pure-Rust YARA engine (writing a half-assed YARA clone would be
worse than useless), and [notify](https://github.com/notify-rs/notify) for
real-time OS file events (inotify / ReadDirectoryChangesW / FSEvents).
Everything else is std.

## Brutal honesty first

This is a **detection layer, not a full antivirus**, and it does not magically
detect Pegasus. No scanner does.

- Keep Windows Defender / ClamAV / your OS protection ON. This tool adds what
  they are weak at: canary files, mass-encryption watch, persistence audit,
  YARA rules you control, and explainable scoring.
- Pegasus-class spyware lives on phones and hides below the OS. For that, use
  Amnesty International's **Mobile Verification Toolkit (MVT)** with current
  indicators of compromise. This tool's job is desktop/laptop defense.
- Heuristics and rules miss brand-new malware and flag some innocent files.
  Every finding shows its reasons and score. **Nothing is ever auto-deleted.**

## Build

You need Rust **1.95+** (https://rustup.rs), then:

```bash
cargo build --release
# binary: target/release/defender   (defender.exe on Windows)
cargo test
```

Build on each OS you want to run it on — a Linux binary will not run on Windows.
Or grab a prebuilt binary from the latest
[CI run's artifacts](https://github.com/PhantomZero-X/ransomware-defender/actions/workflows/ci.yml)
(Linux, Windows, macOS — built and smoke-tested on every push).

## Commands

```bash
# Scan a folder recursively (exit code 2 if HIGH/CRITICAL findings)
# Built-in YARA rules are ON by default.
defender scan ~/Downloads
defender scan C:\Users\me --json report.json
defender scan ~/Downloads --hash-list known-bad-sha256.txt --all

# Add your own YARA rules (files or directories, repeatable)
defender scan ~/Downloads --yara ~/rules/signature-base
defender scan ~/Downloads --yara extra.yar --yara ~/more-rules
defender scan ~/Downloads --no-builtin-yara --yara ~/rules/only-mine

# Validate a rule set and list what compiled (with scores)
defender yara check
defender yara check ~/rules/signature-base

# What auto-starts on this machine? (autostart, systemd, cron, shell rc,
# registry Run keys, Startup folder, scheduled tasks, LaunchAgents)
defender persistence

# Suspicious running processes (deleted binaries, temp-folder binaries,
# reverse-shell style command lines)
defender processes

# Canary decoys: plant them in folders ransomware would hit first
defender canary init ~/Documents
defender canary check ~/Documents

# Watch a folder in real time (inotify / ReadDirectoryChangesW / FSEvents):
# alert the instant a canary is touched, or >=threshold distinct files
# change within the window (mass-encryption pattern). On Linux the alert
# names processes holding files open in the folder; --kill-suspects
# SIGTERMs them (opt-in, never default). --poll forces the old snapshot
# polling for network filesystems where OS events do not fire.
defender watch ~/Documents
defender watch ~/Documents --seconds 3600 --threshold 25 --window-secs 2
defender watch ~/Documents --kill-suspects
defender watch ~/Documents --poll

# Network audit: who is talking to the internet, on what ports, from where?
# Flags public destinations on C2/backdoor ports, processes running from
# temp/downloads folders phoning home, all-interfaces listeners on nasty
# ports, and one process fanning out to 20+ public IPs. Linux reads
# /proc/net + /proc/*/fd (sudo for full attribution), Windows parses
# netstat -ano, macOS parses lsof. No reverse DNS: attacker-controlled
# and a privacy leak.
defender network
defender network --all --json net.json
# Beacon watch: sample for 10 minutes, flag metronome-regular check-ins
# (the classic C2 heartbeat). Slow beacons need long samples.
defender network --watch-seconds 600 --interval 5

# Move a suspect file into a vault (renamed so it cannot run), never delete
defender quarantine ~/Downloads/suspicious.exe --vault ~/quarantine

defender hash somefile.bin
```

## YARA support

Powered by yara-x (99% compatible with classic YARA rules). Enabled modules:
`pe`, `elf`, `macho`, `hash`, `math`, `string`, `time` — the ones public
rules actually use. Rules importing other modules (crx, dex, dotnet, lnk,
vt, zip, …) will fail to compile; see below.

- **Built-in rules** (`rules/builtin.yar`, embedded in the binary): 8
  behavior rules — shadow-copy/backup deletion, ransom-note language,
  reverse shells, download-and-execute, hidden/encoded PowerShell, crypto
  miners, PE process-injection imports, PE keylogger imports. Disable with
  `--no-builtin-yara`.
- **Your rules**: `--yara <file-or-dir>` (repeatable). Directories are walked
  recursively for `.yar`/`.yara` files; `include` statements resolve
  relative to the rule files. A 10s per-file scan timeout keeps pathological
  rules from hanging a scan.
- **Scoring**: a match adds the rule's `meta.score` points (default 50, or
  from `meta.severity`: critical 80 / high 60 / medium 40 / low 20), capped
  at 100 YARA points per file so 40 overlapping rules don't produce a score
  of 2000. Matches appear in the console output, in JSON as `yara_matches`,
  and in the reasons with the matched pattern identifiers.
- **Broken rules fail loud**: if any rule source fails to compile, the scan
  stops and shows the error instead of silently scanning with half a rule
  set. `--yara-allow-errors` uses the subset that compiled — useful with big
  public sets that assume modules we don't ship.
- Rule files (`.yar`/`.yara`) are not YARA-scanned themselves; they contain
  the patterns by design. Scanning this repo's own source will flag
  `src/main.rs` and the rule strings — signature tools always flag their own
  signatures. That's expected, not an infection.

Good public rule sources (check each license before redistributing):
YARA Forge, Neo23x0's signature-base, Elastic's protections-artifacts,
ReversingLabs' yara-rules. Only load rules from sources you trust — a
poisoned rule set flags innocent files, and rules are code-adjacent input.

## How scoring works

Each file earns points for independent signals; the verdict is the total:

| Signal | Points |
|---|---|
| Known-malware SHA-256 hash match | +100 |
| YARA rule match | rule's `meta.score` (default +50, max +100/file) |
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
name-checked but not hashed or YARA-scanned (`--max-file-mb` to change).

## Hash list

`--hash-list` takes one SHA-256 per line. Good public sources to build one
from: MalwareBazaar (abuse.ch), VirusShare, and your own incident notes.
Only use hashes from sources you trust — a poisoned list flags innocent files.

## Roadmap (in order of actual value)

1. **Tauri GUI** (Rust core + TypeScript UI) with scheduled scans and alerts.
2. **Signed hash/rule feed updates** so detection data stays fresh.
3. **Android companion** that checks installed-app permissions, accessibility
   services, and device-admin apps (the usual spyware footholds), and points
   Pegasus worries at MVT.

## License

MIT. Defensive use only — this tool detects and quarantines; it contains no
malware, no exploits, and no evasion code.
