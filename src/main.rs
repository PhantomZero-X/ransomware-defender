//! defender — cross-platform ransomware / spyware defender MVP.
//!
//! One binary for Linux, Windows, macOS. The only dependency is yara-x
//! (VirusTotal's pure-Rust YARA engine) and notify (OS file events).
//! Everything else is std.
//! It is a detection layer, NOT a full antivirus. It never deletes anything
//! on its own; quarantine only happens when you explicitly run that command.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{exit, Command};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- SHA-256

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
            (state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g; g = f; f = e;
            e = d.wrapping_add(t1);
            d = c; c = b; b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = std::cmp::min(64 - self.buf_len, data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            Self::compress(&mut self.state, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> String {
        let bit_len = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append length without inflating `total` further in a harmful way:
        // update() already ran, so feed the 8 length bytes manually.
        let len_bytes = bit_len.to_be_bytes();
        self.buf[56..64].copy_from_slice(&len_bytes);
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        self.state.iter().map(|v| format!("{:08x}", v)).collect()
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Hash a file by streaming. Also returns byte histogram + first 8 bytes.
fn hash_file(path: &Path) -> io::Result<(String, [u64; 256], Vec<u8>)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut counts = [0u64; 256];
    let mut head: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let data = &chunk[..n];
        if head.len() < 8 {
            head.extend_from_slice(&data[..std::cmp::min(8 - head.len(), n)]);
        }
        for &b in data {
            counts[b as usize] += 1;
        }
        hasher.update(data);
    }
    Ok((hasher.finalize(), counts, head))
}

fn entropy(counts: &[u64; 256]) -> f64 {
    let total: u64 = counts.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let mut e = 0.0f64;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / total as f64;
            e -= p * p.log2();
        }
    }
    e
}

// ---------------------------------------------------------------- helpers

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn home_dir() -> PathBuf {
    if let Ok(h) = env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    if let Ok(h) = env::var("USERPROFILE") {
        return PathBuf::from(h);
    }
    PathBuf::from(".")
}

fn verdict(score: u32) -> &'static str {
    match score {
        80..=u32::MAX => "CRITICAL",
        50..=79 => "HIGH",
        30..=49 => "SUSPICIOUS",
        1..=29 => "LOW",
        _ => "CLEAN",
    }
}

#[derive(Clone)]
struct Finding {
    path: String,
    score: u32,
    size: u64,
    sha256: String,
    entropy: f64,
    reasons: Vec<String>,
    yara_matches: Vec<String>,
}

impl Finding {
    fn to_json(&self) -> String {
        let reasons: Vec<String> = self
            .reasons
            .iter()
            .map(|r| format!("\"{}\"", json_escape(r)))
            .collect();
        let yara: Vec<String> = self
            .yara_matches
            .iter()
            .map(|r| format!("\"{}\"", json_escape(r)))
            .collect();
        format!(
            "{{\"path\":\"{}\",\"score\":{},\"verdict\":\"{}\",\"size\":{},\"sha256\":\"{}\",\"entropy\":{:.3},\"yara_matches\":[{}],\"reasons\":[{}]}}",
            json_escape(&self.path),
            self.score,
            verdict(self.score),
            self.size,
            self.sha256,
            self.entropy,
            yara.join(","),
            reasons.join(",")
        )
    }
}

fn usage() -> ! {
    eprintln!(
        "defender {} — ransomware / spyware defender MVP (detection layer, not a full AV)\n\
\n\
USAGE:\n\
  defender scan <path> [--yara <rules-file-or-dir>]... [--no-builtin-yara] [--yara-allow-errors]\n\
                       [--json <report.json>] [--hash-list <file>] [--max-file-mb <n>] [--include-dev-dirs] [--all]\n\
  defender yara check [rules-file-or-dir]... [--no-builtin-yara] [--yara-allow-errors]\n\
  defender persistence [--json <report.json>]\n\
  defender processes [--json <report.json>]\n\
  defender canary init <dir>\n\
  defender canary check <dir>\n\
  defender watch <dir> [--seconds <n>] [--threshold <n>] [--window-secs <n>] [--kill-suspects] [--poll]\n\
  defender network [--all] [--json <report.json>] [--watch-seconds <n>] [--interval <n>]\n\
  defender quarantine <file> [--vault <dir>]\n\
  defender hash <file>\n\
\n\
Exit codes: 0 = nothing serious, 2 = HIGH/CRITICAL finding or canary tamper, 1 = error.\n\
Nothing is ever deleted automatically. Quarantine only moves a file you name.",
        env!("CARGO_PKG_VERSION")
    );
    exit(1);
}

fn opt_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

fn opt_values(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].clone())
        .collect()
}

/// Positional arguments, skipping values of options that take a value.
fn positional_args(args: &[String]) -> Vec<String> {
    const VALUE_OPTS: &[&str] = &[
        "--yara", "--json", "--hash-list", "--max-file-mb", "--seconds",
        "--threshold", "--vault", "--window-secs", "--watch-seconds", "--interval",
    ];
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if VALUE_OPTS.contains(&args[i].as_str()) {
            i += 2;
        } else if args[i].starts_with("--") {
            i += 1;
        } else {
            out.push(args[i].clone());
            i += 1;
        }
    }
    out
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let code = match args[0].as_str() {
        "scan" => cmd_scan(&args[1..]),
        "yara" => cmd_yara(&args[1..]),
        "persistence" => cmd_persistence(&args[1..]),
        "processes" => cmd_processes(&args[1..]),
        "canary" => cmd_canary(&args[1..]),
        "watch" => cmd_watch(&args[1..]),
        "network" => cmd_network(&args[1..]),
        "quarantine" => cmd_quarantine(&args[1..]),
        "hash" => cmd_hash(&args[1..]),
        "-h" | "--help" | "help" => usage(),
        other => {
            eprintln!("unknown command: {}", other);
            usage();
        }
    };
    exit(code);
}

fn cmd_hash(args: &[String]) -> i32 {
    let Some(path) = args.first() else { usage() };
    match hash_file(Path::new(path)) {
        Ok((hex, counts, _)) => {
            println!("{}  {}  entropy={:.3}", hex, path, entropy(&counts));
            0
        }
        Err(e) => {
            eprintln!("hash failed: {}", e);
            1
        }
    }
}

// ---------------------------------------------------------------- scan

const EXEC_EXTS: &[&str] = &[
    "exe", "dll", "scr", "com", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "hta", "jar", "apk", "dmg", "pkg", "deb", "rpm", "appimage", "elf", "so", "dylib",
    "sh", "bash", "zsh", "run", "bin",
];
const SCRIPT_EXTS: &[&str] = &["bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sh", "bash", "zsh", "py", "pl", "rb"];
const DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt",
    "mp3", "mp4", "zip", "rar", "7z",
];
const RANSOM_EXTS: &[&str] = &[
    "locked", "encrypted", "crypted", "crypt", "enc", "ransom", "locky", "cerber", "zepto",
    "odin", "thor", "aesir", "wncry", "wncrypt", "wcry", "petya", "ryk", "conti", "lockbit",
];
/// Strings that almost never appear in innocent scripts. Detection only.
const BAD_STRINGS: &[(&str, u32, &str)] = &[
    ("vssadmin delete shadows", 60, "deletes shadow copies (classic ransomware move)"),
    ("vssadmin.exe delete", 60, "deletes shadow copies (classic ransomware move)"),
    ("bcdedit /set {default} recoveryenabled no", 55, "disables Windows recovery"),
    ("wbadmin delete catalog", 55, "deletes Windows backups"),
    ("cipher /w:", 40, "wipes free space to block file recovery"),
    ("shadowcopy delete", 55, "deletes shadow copies"),
    ("invoke-expression", 25, "PowerShell dynamic code execution"),
    ("downloadstring", 35, "downloads and runs remote code"),
    ("downloadfile", 25, "downloads a remote file"),
    ("frombase64string", 20, "decodes hidden base64 payload"),
    ("-enc ", 20, "encoded PowerShell command"),
    ("curl -s http", 15, "silent remote download"),
    ("wget -q http", 15, "silent remote download"),
    ("| sh\n", 30, "pipes remote content straight into a shell"),
    ("| sh -", 30, "pipes remote content straight into a shell"),
    ("| bash\n", 30, "pipes remote content straight into a shell"),
    ("| bash -", 30, "pipes remote content straight into a shell"),
    ("chmod +x /tmp", 25, "makes a temp file executable"),
    ("nc -e ", 40, "netcat reverse shell pattern"),
    ("bash -i >& /dev/tcp", 45, "bash reverse shell pattern"),
    ("your files have been encrypted", 60, "ransom-note text"),
    ("all your files are encrypted", 60, "ransom-note text"),
    ("decrypt your files", 40, "ransom-note text"),
    ("pay the ransom", 50, "ransom-note text"),
    ("bitcoin wallet", 20, "ransom payment text"),
];

fn extension_of(name: &str) -> String {
    name.rsplit('.').next().unwrap_or("").to_lowercase()
}

fn is_hidden(path: &Path, name: &str) -> bool {
    if name.starts_with('.') && name.len() > 1 {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if let Ok(m) = fs::metadata(path) {
            return m.file_attributes() & 0x2 != 0; // FILE_ATTRIBUTE_HIDDEN
        }
    }
    let _ = path;
    false
}

fn is_executable_perm(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = fs::metadata(path) {
            return m.permissions().mode() & 0o111 != 0;
        }
    }
    let _ = path;
    false
}

fn in_risky_location(path_str: &str) -> bool {
    let p = path_str.to_lowercase().replace('\\', "/");
    [
        "/tmp/", "/var/tmp/", "/dev/shm/", "/downloads/", "/download/", "/appdata/",
        "/temp/", "/users/public/", "/programdata/", "/.cache/",
    ]
    .iter()
    .any(|needle| p.contains(needle))
}

// ---------------------------------------------------------------- YARA

const BUILTIN_YARA: &str = include_str!("../rules/builtin.yar");

struct YaraEngine {
    rules: yara_x::Rules,
    rule_count: usize,
    source_count: usize,
}

/// Compile YARA sources: (origin label, source text) pairs.
/// Fails loud on compile errors unless `allow_errors`, in which case the
/// successfully compiled subset is used and the errors are printed.
fn compile_yara(
    sources: &[(String, String)],
    include_dirs: &[PathBuf],
    allow_errors: bool,
) -> Result<YaraEngine, String> {
    let mut compiler = yara_x::Compiler::new();
    for dir in include_dirs {
        compiler.add_include_dir(dir);
    }
    let mut errors: Vec<String> = Vec::new();
    for (origin, text) in sources {
        let src = yara_x::SourceCode::from(text.as_str()).with_origin(origin.clone());
        if let Err(e) = compiler.add_source(src) {
            errors.push(format!("{}: {}", origin, e));
        }
    }
    let warnings = compiler.warnings().len();
    if warnings > 0 {
        eprintln!("YARA: {} compile warning(s) in rule set", warnings);
    }
    if !errors.is_empty() {
        if allow_errors {
            for e in &errors {
                eprintln!("YARA: SKIPPING broken rule source — {}", e);
            }
        } else {
            return Err(format!(
                "YARA compile failed ({} source(s)). Fix the rules or rerun with --yara-allow-errors to use the rest.\n{}",
                errors.len(),
                errors.join("\n")
            ));
        }
    }
    let rules = compiler.build();
    let rule_count = rules.iter().count();
    Ok(YaraEngine {
        rules,
        rule_count,
        source_count: sources.len(),
    })
}

/// Collect .yar/.yara files from files/dirs given on the command line.
fn collect_yara_sources(
    paths: &[String],
    include_builtin: bool,
) -> Result<(Vec<(String, String)>, Vec<PathBuf>), String> {
    let mut sources: Vec<(String, String)> = Vec::new();
    let mut include_dirs: Vec<PathBuf> = Vec::new();
    if include_builtin {
        sources.push(("builtin.yar (embedded)".to_string(), BUILTIN_YARA.to_string()));
    }
    for path_arg in paths {
        let path = PathBuf::from(path_arg);
        if !path.exists() {
            return Err(format!("YARA rules path does not exist: {}", path_arg));
        }
        let mut files: Vec<PathBuf> = Vec::new();
        if path.is_file() {
            files.push(path.clone());
            if let Some(parent) = path.parent() {
                include_dirs.push(parent.to_path_buf());
            }
        } else {
            include_dirs.push(path.clone());
            let mut stack = vec![path.clone()];
            while let Some(dir) = stack.pop() {
                let entries = fs::read_dir(&dir)
                    .map_err(|e| format!("cannot read {}: {}", dir.display(), e))?;
                for entry in entries.flatten() {
                    let p = entry.path();
                    match entry.file_type() {
                        Ok(t) if t.is_dir() => stack.push(p),
                        Ok(t) if t.is_file() => {
                            let ext = p
                                .extension()
                                .map(|e| e.to_string_lossy().to_lowercase())
                                .unwrap_or_default();
                            if ext == "yar" || ext == "yara" {
                                files.push(p);
                            }
                        }
                        _ => {}
                    }
                }
            }
            if files.is_empty() {
                return Err(format!(
                    "no .yar/.yara files found under {}",
                    path.display()
                ));
            }
        }
        files.sort();
        // Rule sets often ship an index file that `include`s the rest.
        // Loading both the index and the included files would compile every
        // rule twice and die on duplicate declarations, so drop files that
        // another collected file includes.
        if !path.is_file() {
            let mut included: HashSet<PathBuf> = HashSet::new();
            for f in &files {
                if let Ok(text) = fs::read_to_string(f) {
                    for line in text.lines() {
                        let t = line.trim();
                        if let Some(rest) = t.strip_prefix("include") {
                            let rest = rest.trim();
                            if let Some(q) = rest.strip_prefix('"') {
                                if let Some(end) = q.find('"') {
                                    let inc = f
                                        .parent()
                                        .map(|d| d.join(&q[..end]))
                                        .unwrap_or_else(|| PathBuf::from(&q[..end]));
                                    if let Ok(canon) = fs::canonicalize(&inc) {
                                        included.insert(canon);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !included.is_empty() {
                files.retain(|f| {
                    fs::canonicalize(f)
                        .map(|c| !included.contains(&c))
                        .unwrap_or(true)
                });
            }
        }
        for f in files {
            let text = fs::read_to_string(&f)
                .map_err(|e| format!("cannot read YARA rules {}: {}", f.display(), e))?;
            if let Some(parent) = f.parent() {
                let parent = parent.to_path_buf();
                if !include_dirs.contains(&parent) {
                    include_dirs.push(parent);
                }
            }
            sources.push((f.display().to_string(), text));
        }
    }
    Ok((sources, include_dirs))
}

fn build_yara_engine(
    paths: &[String],
    include_builtin: bool,
    allow_errors: bool,
) -> Result<Option<YaraEngine>, String> {
    if !include_builtin && paths.is_empty() {
        return Ok(None);
    }
    let (sources, include_dirs) = collect_yara_sources(paths, include_builtin)?;
    Ok(Some(compile_yara(&sources, &include_dirs, allow_errors)?))
}

fn yara_rule_score(rule: &yara_x::Rule) -> (u32, String) {
    let mut score: Option<u32> = None;
    let mut severity: Option<String> = None;
    let mut description = String::new();
    for (key, value) in rule.metadata() {
        match (key, value) {
            ("score", yara_x::MetaValue::Integer(n)) => {
                score = Some(n.clamp(0, 100) as u32);
            }
            ("severity", yara_x::MetaValue::String(s)) => {
                severity = Some(s.to_lowercase());
            }
            ("description", yara_x::MetaValue::String(s)) => {
                description = s.to_string();
            }
            _ => {}
        }
    }
    let pts = score.unwrap_or_else(|| match severity.as_deref() {
        Some("critical") => 80,
        Some("high") => 60,
        Some("medium") => 40,
        Some("low") => 20,
        _ => 50,
    });
    (pts, description)
}

fn cmd_yara(args: &[String]) -> i32 {
    let Some(action) = args.first() else { usage() };
    if action != "check" {
        usage();
    }
    let rest = &args[1..];
    let paths: Vec<String> = rest
        .iter()
        .filter(|a| !a.starts_with("--"))
        .cloned()
        .collect();
    let include_builtin = !rest.iter().any(|a| a == "--no-builtin-yara");
    let allow_errors = rest.iter().any(|a| a == "--yara-allow-errors");
    match build_yara_engine(&paths, include_builtin, allow_errors) {
        Ok(Some(engine)) => {
            println!(
                "YARA OK: {} rules compiled from {} source(s){}",
                engine.rule_count,
                engine.source_count,
                if include_builtin { " (including built-in)" } else { "" }
            );
            for rule in engine.rules.iter() {
                let (pts, desc) = yara_rule_score(&rule);
                if desc.is_empty() {
                    println!("  {} (+{})", rule.identifier(), pts);
                } else {
                    println!("  {} (+{}) — {}", rule.identifier(), pts, desc);
                }
            }
            0
        }
        Ok(None) => {
            eprintln!("nothing to check: no rule paths given and --no-builtin-yara set");
            1
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn score_file(
    path: &Path,
    size: u64,
    max_bytes: u64,
    bad_hashes: &HashSet<String>,
    yara: Option<&mut yara_x::Scanner>,
) -> Finding {
    let path_str = path.display().to_string();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let ext = extension_of(&name);
    let mut score: u32 = 0;
    let mut reasons: Vec<String> = Vec::new();
    let add = |pts: u32, why: &str, score: &mut u32, reasons: &mut Vec<String>| {
        *score += pts;
        reasons.push(format!("+{} {}", pts, why));
    };

    // --- name-based heuristics (cheap, run even on huge files) ---
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() >= 3 {
        let prev = parts[parts.len() - 2];
        if DOC_EXTS.contains(&prev) && EXEC_EXTS.contains(&ext.as_str()) {
            add(45, "double extension disguising an executable as a document", &mut score, &mut reasons);
        }
    }
    if RANSOM_EXTS.contains(&ext.as_str()) {
        add(50, "extension associated with ransomware-encrypted files", &mut score, &mut reasons);
    }
    let ransom_note_names = [
        "readme_decrypt", "how_to_decrypt", "how to decrypt", "decrypt_instructions",
        "recover_files", "restore_files", "your_files_are_encrypted", "ransom_note",
        "how_to_recover", "help_decrypt", "attention!!!",
    ];
    if ransom_note_names.iter().any(|n| name.contains(n)) {
        add(50, "filename matches a ransom note", &mut score, &mut reasons);
    }
    let is_exec_ext = EXEC_EXTS.contains(&ext.as_str());
    let is_script = SCRIPT_EXTS.contains(&ext.as_str());
    if is_exec_ext {
        add(10, "executable/script file type", &mut score, &mut reasons);
        if in_risky_location(&path_str) {
            add(30, "executable in a download/temp/cache location", &mut score, &mut reasons);
        }
    }
    if is_hidden(path, &name) && (is_exec_ext || is_executable_perm(path)) {
        add(25, "hidden executable", &mut score, &mut reasons);
    }
    if is_executable_perm(path) && ext.is_empty() && in_risky_location(&path_str) {
        add(25, "extensionless executable in a risky location", &mut score, &mut reasons);
    }

    // --- content heuristics ---
    let mut sha = String::new();
    let mut ent = 0.0f64;
    let mut yara_matches: Vec<String> = Vec::new();
    if size <= max_bytes {
        if let Ok((hex, counts, head)) = hash_file(path) {
            ent = entropy(&counts);
            if bad_hashes.contains(&hex) {
                add(100, "SHA-256 matches your known-malware hash list", &mut score, &mut reasons);
            }
            sha = hex;

            let is_pe = head.starts_with(b"MZ");
            let is_elf = head.starts_with(&[0x7f, b'E', b'L', b'F']);
            let is_macho = head.len() >= 4
                && (head[..4] == [0xfe, 0xed, 0xfa, 0xce]
                    || head[..4] == [0xcf, 0xfa, 0xed, 0xfe]
                    || head[..4] == [0xca, 0xfe, 0xba, 0xbe]);
            let claims_doc = DOC_EXTS.contains(&ext.as_str());
            if (is_pe || is_elf || is_macho) && claims_doc {
                add(40, "executable binary disguised with a document/media extension", &mut score, &mut reasons);
            }
            if (is_pe || is_elf || is_macho) && ent > 7.2 && size > 4096 {
                add(25, "high-entropy executable (packed/encrypted payload?)", &mut score, &mut reasons);
            }
            if is_script && ent > 6.5 && size > 1024 {
                add(20, "high-entropy script (obfuscated payload?)", &mut score, &mut reasons);
            }
        }
        // YARA scan. Rule files themselves are skipped: they contain the
        // patterns by design, so matching them proves nothing.
        if let Some(scanner) = yara {
            if ext != "yar" && ext != "yara" {
                match fs::read(path) {
                    Ok(bytes) => match scanner.scan(&bytes) {
                        Ok(results) => {
                            let mut yara_points: u32 = 0;
                            for rule in results.matching_rules() {
                                let (pts, desc) = yara_rule_score(&rule);
                                // Cap total YARA contribution per file.
                                let applied = pts.min(100u32.saturating_sub(yara_points));
                                yara_points += applied;
                                yara_matches.push(rule.identifier().to_string());
                                let patterns: Vec<&str> = rule
                                    .patterns()
                                    .filter(|pat| pat.matches().next().is_some())
                                    .map(|pat| pat.identifier())
                                    .collect();
                                let mut why = format!(
                                    "YARA rule {} matched",
                                    rule.identifier()
                                );
                                if !desc.is_empty() {
                                    why.push_str(&format!(": {}", desc));
                                }
                                if !patterns.is_empty() {
                                    why.push_str(&format!(
                                        " [{}]",
                                        patterns.join(", ")
                                    ));
                                }
                                if applied < pts {
                                    why.push_str(" (capped at 100 YARA points/file)");
                                }
                                add(applied, &why, &mut score, &mut reasons);
                            }
                        }
                        Err(e) => {
                            add(
                                10,
                                &format!("YARA scan failed/timed out on this file: {}", e),
                                &mut score,
                                &mut reasons,
                            );
                        }
                    },
                    Err(_) => {}
                }
            }
        }
        // Text scan for scripts and small text files.
        if size <= 2 * 1024 * 1024 && (is_script || ext == "txt" || ext == "md" || ext == "html" || ext.is_empty()) {
            if let Ok(bytes) = fs::read(path) {
                // Skip obvious binaries.
                if !bytes.iter().take(4096).any(|&b| b == 0) {
                    let text = String::from_utf8_lossy(&bytes).to_lowercase();
                    for (needle, pts, why) in BAD_STRINGS {
                        if text.contains(needle) {
                            add(*pts, why, &mut score, &mut reasons);
                        }
                    }
                    // Very long base64 blob inside a script = hidden payload.
                    if is_script {
                        let longest = text
                            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='))
                            .map(|t| t.len())
                            .max()
                            .unwrap_or(0);
                        if longest > 2000 {
                            add(25, "very long base64-looking blob inside a script", &mut score, &mut reasons);
                        }
                    }
                }
            }
        }
    } else {
        reasons.push(format!("content not hashed: larger than {} MB limit", max_bytes / 1024 / 1024));
    }

    Finding {
        path: path_str,
        score,
        size,
        sha256: sha,
        entropy: ent,
        reasons,
        yara_matches,
    }
}

fn cmd_scan(args: &[String]) -> i32 {
    let Some(root_arg) = positional_args(args).into_iter().next() else {
        usage()
    };
    let root = PathBuf::from(&root_arg);
    if !root.exists() {
        eprintln!("path does not exist: {}", root_arg);
        return 1;
    }
    let max_mb: u64 = opt_value(args, "--max-file-mb")
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    let include_dev = args.iter().any(|a| a == "--include-dev-dirs");
    let show_all = args.iter().any(|a| a == "--all");

    let mut bad_hashes: HashSet<String> = HashSet::new();
    if let Some(list_path) = opt_value(args, "--hash-list") {
        match fs::read_to_string(&list_path) {
            Ok(content) => {
                for line in content.lines() {
                    let h = line.trim().to_lowercase();
                    if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                        bad_hashes.insert(h);
                    }
                }
                println!("loaded {} known-bad hashes from {}", bad_hashes.len(), list_path);
            }
            Err(e) => {
                eprintln!("cannot read hash list {}: {}", list_path, e);
                return 1;
            }
        }
    }

    // YARA engine: built-in rules by default, plus any --yara sources.
    let yara_paths = opt_values(args, "--yara");
    let include_builtin_yara = !args.iter().any(|a| a == "--no-builtin-yara");
    let yara_allow_errors = args.iter().any(|a| a == "--yara-allow-errors");
    let yara_engine = match build_yara_engine(&yara_paths, include_builtin_yara, yara_allow_errors) {
        Ok(engine) => engine,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let yara_rule_count = yara_engine.as_ref().map(|e| e.rule_count).unwrap_or(0);
    if let Some(engine) = &yara_engine {
        println!(
            "YARA: {} rules from {} source(s){}",
            engine.rule_count,
            engine.source_count,
            if include_builtin_yara { " (including built-in)" } else { "" }
        );
    }
    let mut yara_scanner = yara_engine.as_ref().map(|engine| {
        let mut scanner = yara_x::Scanner::new(&engine.rules);
        scanner.set_timeout(Duration::from_secs(10));
        scanner.max_matches_per_pattern(20);
        scanner.fast_scan(true);
        scanner
    });

    let skip_dirs: HashSet<&str> = if include_dev {
        HashSet::new()
    } else {
        [".git", "node_modules", "target"].into_iter().collect()
    };

    let started = now_secs();
    let mut scanned: u64 = 0;
    let mut skipped: u64 = 0;
    let mut findings: Vec<Finding> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![root.clone()];

    while let Some(dir) = stack.pop() {
        let meta = match fs::symlink_metadata(&dir) {
            Ok(m) => m,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            skipped += 1;
            continue;
        }
        if meta.is_file() {
            scanned += 1;
            let f = score_file(
                &dir,
                meta.len(),
                max_mb * 1024 * 1024,
                &bad_hashes,
                yara_scanner.as_mut(),
            );
            if f.score > 0 {
                findings.push(f);
            }
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            match entry.file_type() {
                Ok(t) if t.is_dir() => {
                    if skip_dirs.contains(name.as_str()) {
                        skipped += 1;
                    } else {
                        stack.push(p);
                    }
                }
                Ok(t) if t.is_file() => stack.push(p),
                _ => skipped += 1,
            }
        }
    }

    findings.sort_by(|a, b| b.score.cmp(&a.score));
    let critical = findings.iter().filter(|f| f.score >= 80).count();
    let high = findings.iter().filter(|f| (50..80).contains(&f.score)).count();
    let suspicious = findings.iter().filter(|f| (30..50).contains(&f.score)).count();
    let low = findings.iter().filter(|f| (1..30).contains(&f.score)).count();

    println!(
        "scanned {} files under {} ({} skipped, {}s)",
        scanned,
        root.display(),
        skipped,
        now_secs().saturating_sub(started)
    );
    println!(
        "findings: {} CRITICAL, {} HIGH, {} SUSPICIOUS, {} LOW",
        critical, high, suspicious, low
    );
    let shown: Vec<&Finding> = findings
        .iter()
        .filter(|f| show_all || f.score >= 30)
        .take(100)
        .collect();
    for f in &shown {
        println!("\n[{} {}] {}", verdict(f.score), f.score, f.path);
        if !f.sha256.is_empty() {
            println!("  sha256={} size={} entropy={:.2}", f.sha256, f.size, f.entropy);
        }
        for r in &f.reasons {
            println!("  {}", r);
        }
    }
    if shown.is_empty() && low > 0 {
        println!("only LOW findings (normal executables etc.) — rerun with --all to see them");
    }
    if critical + high == 0 && suspicious == 0 {
        println!("nothing serious found. That is NOT proof the machine is clean — heuristics miss new malware.");
    }

    if let Some(report) = opt_value(args, "--json") {
        let items: Vec<String> = findings.iter().map(|f| f.to_json()).collect();
        let json = format!(
            "{{\"tool\":\"defender\",\"version\":\"{}\",\"scanned\":{},\"skipped\":{},\"yara_rules\":{},\"root\":\"{}\",\"findings\":[{}]}}\n",
            env!("CARGO_PKG_VERSION"),
            scanned,
            skipped,
            yara_rule_count,
            json_escape(&root.display().to_string()),
            items.join(",")
        );
        match fs::write(&report, json) {
            Ok(_) => println!("\nreport written to {}", report),
            Err(e) => eprintln!("cannot write report {}: {}", report, e),
        }
    }

    if critical + high > 0 {
        2
    } else {
        0
    }
}

// ---------------------------------------------------------------- persistence

fn audit_entry(location: &str, detail: &str, findings: &mut Vec<Finding>) {
    let lower = detail.to_lowercase();
    let mut score = 10u32;
    let mut reasons = vec!["+10 auto-start / persistence entry".to_string()];
    let bump = |pts: u32, why: &str, score: &mut u32, reasons: &mut Vec<String>| {
        *score += pts;
        reasons.push(format!("+{} {}", pts, why));
    };
    if in_risky_location(&lower) {
        bump(35, "runs from a temp/download/cache location", &mut score, &mut reasons);
    }
    for (needle, pts, why) in BAD_STRINGS {
        if lower.contains(needle) {
            bump(*pts, why, &mut score, &mut reasons);
        }
    }
    if lower.contains("powershell") && (lower.contains("-w hidden") || lower.contains("-windowstyle hidden")) {
        bump(35, "hidden PowerShell window", &mut score, &mut reasons);
    }
    if lower.contains("base64") || lower.contains("-enc ") {
        bump(20, "encoded/obfuscated command", &mut score, &mut reasons);
    }
    findings.push(Finding {
        path: format!("{} :: {}", location, detail.trim()),
        score,
        size: 0,
        sha256: String::new(),
        entropy: 0.0,
        reasons,
        yara_matches: Vec::new(),
    });
}

fn audit_dir_files(dir: &Path, label: &str, findings: &mut Vec<Finding>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let content = fs::read_to_string(&p).unwrap_or_default();
        // Pull the interesting lines; fall back to the filename.
        let mut lines: Vec<String> = content
            .lines()
            .filter(|l| {
                let l = l.trim();
                l.starts_with("Exec=")
                    || l.starts_with("ExecStart=")
                    || l.contains("<string>/")
                    || l.starts_with("Program")
            })
            .map(|l| l.trim().to_string())
            .collect();
        if lines.is_empty() {
            lines.push(p.display().to_string());
        }
        for line in lines {
            audit_entry(&format!("{} {}", label, p.display()), &line, findings);
        }
    }
}

fn audit_text_file(path: &Path, label: &str, findings: &mut Vec<Finding>) {
    let Ok(content) = fs::read_to_string(path) else { return };
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let lower = t.to_lowercase();
        // Only surface lines that look like they fetch/run/hide something,
        // otherwise every shell rc and crontab becomes noise.
        let interesting = [
            "curl", "wget", "/tmp/", "/dev/shm", "base64", "nc -", "python -c",
            "powershell", "chmod +x", "| sh", "| bash", "nohup", "socat",
        ]
        .iter()
        .any(|n| lower.contains(n));
        if interesting {
            audit_entry(&format!("{} {}", label, path.display()), t, findings);
        }
    }
}

fn run_capture(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

fn cmd_persistence(args: &[String]) -> i32 {
    let home = home_dir();
    let mut findings: Vec<Finding> = Vec::new();

    if cfg!(target_os = "linux") {
        audit_dir_files(&home.join(".config/autostart"), "autostart", &mut findings);
        audit_dir_files(&home.join(".config/systemd/user"), "systemd-user", &mut findings);
        audit_dir_files(Path::new("/etc/systemd/system"), "systemd-system", &mut findings);
        audit_dir_files(Path::new("/etc/cron.d"), "cron.d", &mut findings);
        audit_text_file(Path::new("/etc/crontab"), "crontab", &mut findings);
        for rc in [".bashrc", ".zshrc", ".profile", ".bash_profile"] {
            audit_text_file(&home.join(rc), "shell-rc", &mut findings);
        }
        let user = env::var("USER").unwrap_or_default();
        if !user.is_empty() {
            audit_text_file(
                &PathBuf::from(format!("/var/spool/cron/crontabs/{}", user)),
                "user-crontab",
                &mut findings,
            );
        }
    } else if cfg!(target_os = "macos") {
        audit_dir_files(&home.join("Library/LaunchAgents"), "LaunchAgents", &mut findings);
        audit_dir_files(Path::new("/Library/LaunchAgents"), "LaunchAgents-system", &mut findings);
        audit_dir_files(Path::new("/Library/LaunchDaemons"), "LaunchDaemons", &mut findings);
        for rc in [".zshrc", ".bash_profile", ".profile"] {
            audit_text_file(&home.join(rc), "shell-rc", &mut findings);
        }
    } else if cfg!(target_os = "windows") {
        for key in [
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ] {
            let out = run_capture("reg", &["query", key]);
            for line in out.lines() {
                let t = line.trim();
                if t.contains("REG_") {
                    audit_entry(key, t, &mut findings);
                }
            }
        }
        if let Ok(appdata) = env::var("APPDATA") {
            audit_dir_files(
                &PathBuf::from(appdata).join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
                "startup-folder",
                &mut findings,
            );
        }
        let out = run_capture("schtasks", &["/query", "/fo", "LIST"]);
        for line in out.lines() {
            let t = line.trim();
            if let Some(name) = t.strip_prefix("TaskName:") {
                let name = name.trim();
                // Skip the huge built-in Microsoft task tree; it is noise.
                if !name.starts_with("\\Microsoft\\") {
                    audit_entry("scheduled-task", name, &mut findings);
                }
            }
        }
    }

    findings.sort_by(|a, b| b.score.cmp(&a.score));
    println!("persistence entries found: {}", findings.len());
    println!("LOW entries are usually legitimate apps. Investigate SUSPICIOUS and above.");
    for f in findings.iter().take(100) {
        println!("\n[{} {}] {}", verdict(f.score), f.score, f.path);
        for r in &f.reasons {
            println!("  {}", r);
        }
    }
    write_json_report(args, "persistence", &findings);
    if findings.iter().any(|f| f.score >= 50) {
        2
    } else {
        0
    }
}

fn write_json_report(args: &[String], kind: &str, findings: &[Finding]) {
    if let Some(report) = opt_value(args, "--json") {
        let items: Vec<String> = findings.iter().map(|f| f.to_json()).collect();
        let json = format!(
            "{{\"tool\":\"defender\",\"kind\":\"{}\",\"findings\":[{}]}}\n",
            kind,
            items.join(",")
        );
        match fs::write(&report, json) {
            Ok(_) => println!("\nreport written to {}", report),
            Err(e) => eprintln!("cannot write report {}: {}", report, e),
        }
    }
}

// ---------------------------------------------------------------- processes

fn cmd_processes(args: &[String]) -> i32 {
    let mut findings: Vec<Finding> = Vec::new();
    let mut total = 0u64;

    if cfg!(target_os = "linux") {
        let Ok(entries) = fs::read_dir("/proc") else {
            eprintln!("cannot read /proc");
            return 1;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            total += 1;
            let base = entry.path();
            let exe = fs::read_link(base.join("exe"))
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let cmdline = fs::read(base.join("cmdline"))
                .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
                .unwrap_or_default();
            let comm = fs::read_to_string(base.join("comm"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let mut score = 0u32;
            let mut reasons = Vec::new();
            if exe.ends_with(" (deleted)") {
                score += 40;
                reasons.push("+40 running from a deleted binary (classic hiding trick)".to_string());
            }
            if in_risky_location(&exe) {
                score += 35;
                reasons.push("+35 process binary lives in temp/download/cache".to_string());
            }
            let lower_cmd = cmdline.to_lowercase();
            for (needle, pts, why) in BAD_STRINGS {
                if lower_cmd.contains(needle) {
                    score += pts;
                    reasons.push(format!("+{} {}", pts, why));
                }
            }
            if score > 0 {
                findings.push(Finding {
                    path: format!("pid={} comm={} exe={} cmd={}", name, comm, exe, cmdline.trim()),
                    score,
                    size: 0,
                    sha256: String::new(),
                    entropy: 0.0,
                    reasons,
                    yara_matches: Vec::new(),
                });
            }
        }
    } else {
        // Windows / macOS fallback: parse the OS process listing.
        let out = if cfg!(target_os = "windows") {
            run_capture("tasklist", &["/v", "/fo", "csv"])
        } else {
            run_capture("ps", &["aux"])
        };
        for line in out.lines() {
            total += 1;
            let lower = line.to_lowercase();
            let mut score = 0u32;
            let mut reasons = Vec::new();
            if in_risky_location(&lower) {
                score += 35;
                reasons.push("+35 process appears to run from temp/download/cache".to_string());
            }
            for (needle, pts, why) in BAD_STRINGS {
                if lower.contains(needle) {
                    score += pts;
                    reasons.push(format!("+{} {}", pts, why));
                }
            }
            if score > 0 {
                findings.push(Finding {
                    path: line.trim().to_string(),
                    score,
                    size: 0,
                    sha256: String::new(),
                    entropy: 0.0,
                    reasons,
                    yara_matches: Vec::new(),
                });
            }
        }
    }

    findings.sort_by(|a, b| b.score.cmp(&a.score));
    println!("processes inspected: {}", total);
    println!("suspicious processes: {}", findings.len());
    for f in &findings {
        println!("\n[{} {}] {}", verdict(f.score), f.score, f.path);
        for r in &f.reasons {
            println!("  {}", r);
        }
    }
    if findings.is_empty() {
        println!("no process matched the heuristics. Kernel-level spyware will not show up here — that needs OS-level tooling.");
    }
    write_json_report(args, "processes", &findings);
    if findings.iter().any(|f| f.score >= 50) {
        2
    } else {
        0
    }
}

// ---------------------------------------------------------------- canary

const CANARY_NAMES: &[&str] = &[
    "!000_defender_canary.docx",
    "!001_defender_canary.xlsx",
    "!002_defender_canary.pdf",
    "AAA_defender_canary.txt",
    "ZZZ_defender_canary.docx",
];
const MANIFEST_NAME: &str = ".defender-canary.manifest";

fn canary_content(name: &str) -> String {
    format!(
        "DEFENDER CANARY FILE: {}\n\
         This is a decoy. If this file changes, something is modifying files it should not touch —\n\
         exactly what ransomware does. Do not edit or delete it.\n\
         marker={}\n",
        name,
        sha256_hex(name.as_bytes())
    )
}

fn cmd_canary(args: &[String]) -> i32 {
    let (Some(action), Some(dir_arg)) = (args.first(), args.get(1)) else {
        usage()
    };
    let dir = PathBuf::from(dir_arg);
    match action.as_str() {
        "init" => {
            if let Err(e) = fs::create_dir_all(&dir) {
                eprintln!("cannot create {}: {}", dir.display(), e);
                return 1;
            }
            let mut manifest = String::new();
            for name in CANARY_NAMES {
                let content = canary_content(name);
                let p = dir.join(name);
                if let Err(e) = fs::write(&p, &content) {
                    eprintln!("cannot write {}: {}", p.display(), e);
                    return 1;
                }
                manifest.push_str(&format!("{}|{}\n", name, sha256_hex(content.as_bytes())));
            }
            if let Err(e) = fs::write(dir.join(MANIFEST_NAME), manifest) {
                eprintln!("cannot write manifest: {}", e);
                return 1;
            }
            println!(
                "planted {} canary files in {}. Run `defender canary check {}` regularly, or `defender watch {}`.",
                CANARY_NAMES.len(),
                dir.display(),
                dir.display(),
                dir.display()
            );
            0
        }
        "check" => check_canary(&dir, true),
        _ => usage(),
    }
}

/// Returns 0 intact, 2 tampered/missing, 1 no manifest.
fn check_canary(dir: &Path, verbose: bool) -> i32 {
    let manifest_path = dir.join(MANIFEST_NAME);
    let Ok(manifest) = fs::read_to_string(&manifest_path) else {
        if verbose {
            eprintln!(
                "no canary manifest in {} — run `defender canary init {}` first",
                dir.display(),
                dir.display()
            );
        }
        return 1;
    };
    let mut bad = 0;
    for line in manifest.lines() {
        let Some((name, expected)) = line.split_once('|') else { continue };
        let p = dir.join(name);
        match hash_file(&p) {
            Ok((actual, _, _)) if actual == expected => {
                if verbose {
                    println!("ok      {}", name);
                }
            }
            Ok(_) => {
                bad += 1;
                println!("TAMPERED {} — content changed. Possible ransomware activity.", name);
            }
            Err(_) => {
                bad += 1;
                println!("MISSING  {} — canary deleted or renamed. Possible ransomware activity.", name);
            }
        }
    }
    if bad > 0 {
        println!(
            "\n{} canary file(s) compromised. Disconnect from the network, do NOT pay anything, and scan from a clean machine.",
            bad
        );
        2
    } else {
        if verbose {
            println!("all canaries intact");
        }
        0
    }
}

// ---------------------------------------------------------------- watch

fn snapshot(dir: &Path, depth: u32, out: &mut HashMap<PathBuf, (u64, u64)>) {
    if depth > 6 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        match entry.file_type() {
            Ok(t) if t.is_dir() => {
                let name = entry.file_name().to_string_lossy().to_string();
                if name != ".git" && name != "node_modules" && name != "target" {
                    snapshot(&p, depth + 1, out);
                }
            }
            Ok(t) if t.is_file() => {
                if let Ok(m) = entry.metadata() {
                    let modified = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    out.insert(p, (m.len(), modified));
                }
            }
            _ => {}
        }
    }
}

/// Distinct changed paths inside one time window. Ransomware touches many
/// files fast; a human editing documents does not.
struct ChangeWindow {
    started: std::time::Instant,
    paths: HashSet<PathBuf>,
    examples: Vec<String>,
}

impl ChangeWindow {
    fn new() -> Self {
        ChangeWindow {
            started: std::time::Instant::now(),
            paths: HashSet::new(),
            examples: Vec::new(),
        }
    }
    fn add(&mut self, path: &Path, label: &str) {
        if self.paths.insert(path.to_path_buf()) && self.examples.len() < 5 {
            self.examples.push(format!("{} {}", label, path.display()));
        }
    }
}

fn is_mutating(kind: notify::EventKind) -> bool {
    use notify::EventKind::*;
    // Access (open/close/read) is noise. Any = imprecise backend, count it.
    matches!(kind, Create(_) | Modify(_) | Remove(_) | Any)
}

fn kind_label(kind: notify::EventKind) -> &'static str {
    use notify::EventKind::*;
    match kind {
        Create(_) => "created",
        Modify(_) => "modified",
        Remove(_) => "removed",
        _ => "changed",
    }
}

/// Linux only: processes holding open file descriptors under `dir`.
/// Filesystem events do not carry a PID, so this is best-effort attribution
/// at alert time — the culprit may already have closed its files.
#[cfg(target_os = "linux")]
fn suspect_processes(dir: &Path, skip_pid: Option<u32>) -> Vec<(u32, String)> {
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<u32>() else { continue };
        if Some(pid) == skip_pid || pid <= 1 {
            continue;
        }
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else { continue };
        let mut hit = false;
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                let target = PathBuf::from(
                    target
                        .display()
                        .to_string()
                        .trim_end_matches(" (deleted)")
                        .to_string(),
                );
                if target.starts_with(&canon) {
                    hit = true;
                    break;
                }
            }
        }
        if hit {
            let comm = fs::read_to_string(entry.path().join("comm"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let cmdline = fs::read(entry.path().join("cmdline"))
                .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
                .unwrap_or_default();
            out.push((pid, format!("{} {}", comm, cmdline.trim())));
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn suspect_processes(_dir: &Path, _skip_pid: Option<u32>) -> Vec<(u32, String)> {
    Vec::new()
}

fn report_alert(dir: &Path, kill_suspects: bool, headline: &str, examples: &[String]) {
    println!("[ALERT] {}", headline);
    for e in examples {
        println!("  {}", e);
    }
    let suspects = suspect_processes(dir, Some(std::process::id()));
    if suspects.is_empty() {
        if cfg!(target_os = "linux") {
            println!(
                "suspect processes: none found holding files open under {} (culprit may have already closed them)",
                dir.display()
            );
        } else {
            println!(
                "suspect processes: filesystem events carry no PID on this OS; check Task Manager/Activity Monitor for unknown processes"
            );
        }
    } else {
        println!("suspect processes holding files open under {}:", dir.display());
        for (pid, desc) in &suspects {
            println!("  pid={} {}", pid, desc);
        }
        if kill_suspects {
            for (pid, _) in &suspects {
                // Explicit opt-in only (--kill-suspects). SIGTERM, not -9:
                // give the process a chance to die cleanly, and never
                // touch pid <= 1 or ourselves (filtered above).
                let status = Command::new("kill")
                    .arg("-TERM")
                    .arg(pid.to_string())
                    .status();
                match status {
                    Ok(s) if s.success() => println!("  sent SIGTERM to pid {}", pid),
                    _ => println!("  FAILED to signal pid {} (permissions?)", pid),
                }
            }
        } else {
            println!("(not killing anything — rerun with --kill-suspects to SIGTERM these on alert)");
        }
    }
    println!("Disconnect from the network, do NOT pay anything, and scan from a clean machine.");
}

fn snapshot_diff_count(
    prev: &HashMap<PathBuf, (u64, u64)>,
    cur: &HashMap<PathBuf, (u64, u64)>,
) -> (usize, Vec<String>) {
    let mut changed = 0usize;
    let mut examples = Vec::new();
    for (p, v) in cur {
        match prev.get(p) {
            Some(old) if old != v => {
                changed += 1;
                if examples.len() < 5 {
                    examples.push(format!("modified {}", p.display()));
                }
            }
            None => {
                changed += 1;
                if examples.len() < 5 {
                    examples.push(format!("created {}", p.display()));
                }
            }
            _ => {}
        }
    }
    for p in prev.keys() {
        if !cur.contains_key(p) {
            changed += 1;
            if examples.len() < 5 {
                examples.push(format!("deleted {}", p.display()));
            }
        }
    }
    (changed, examples)
}

/// Old polling loop, kept as fallback for network filesystems and other
/// places where OS events do not fire (NFS, WSL2 /mnt, inotify limits).
fn watch_poll(
    dir: &Path,
    seconds: u64,
    threshold: usize,
    window_secs: u64,
    kill_suspects: bool,
) -> i32 {
    let mut prev: HashMap<PathBuf, (u64, u64)> = HashMap::new();
    snapshot(dir, 0, &mut prev);
    println!(
        "polling {} ({} files) every {}s. Alert if >={} files change per interval{}",
        dir.display(),
        prev.len(),
        window_secs,
        threshold,
        if seconds > 0 {
            format!(", for {}s", seconds)
        } else {
            ". Ctrl-C to stop.".to_string()
        }
    );
    let deadline = if seconds > 0 {
        Some(std::time::Instant::now() + Duration::from_secs(seconds))
    } else {
        None
    };
    loop {
        std::thread::sleep(Duration::from_secs(window_secs.max(1)));
        if check_canary(dir, false) == 2 {
            report_alert(
                dir,
                kill_suspects,
                &format!("canary tamper detected in {}", dir.display()),
                &[],
            );
            return 2;
        }
        let mut cur: HashMap<PathBuf, (u64, u64)> = HashMap::new();
        snapshot(dir, 0, &mut cur);
        let (changed, examples) = snapshot_diff_count(&prev, &cur);
        if changed >= threshold {
            report_alert(
                dir,
                kill_suspects,
                &format!(
                    "{} files changed within {}s in {} — mass-encryption pattern. Examples:",
                    changed,
                    window_secs,
                    dir.display()
                ),
                &examples,
            );
            return 2;
        }
        prev = cur;
        if let Some(d) = deadline {
            if std::time::Instant::now() >= d {
                break;
            }
        }
    }
    println!("watch finished, no alert");
    0
}

fn cmd_watch(args: &[String]) -> i32 {
    let Some(dir_arg) = positional_args(args).into_iter().next() else {
        usage()
    };
    let dir = PathBuf::from(&dir_arg);
    if !dir.is_dir() {
        eprintln!("not a directory: {}", dir_arg);
        return 1;
    }
    let seconds: u64 = opt_value(args, "--seconds")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let threshold: usize = opt_value(args, "--threshold")
        .and_then(|v| v.parse().ok())
        .unwrap_or(25);
    let window_secs: u64 = opt_value(args, "--window-secs")
        .and_then(|v| v.parse().ok())
        .unwrap_or(2)
        .max(1);
    let kill_suspects = args.iter().any(|a| a == "--kill-suspects");
    let force_poll = args.iter().any(|a| a == "--poll");

    // Already tampered before we even start? Say so immediately.
    match check_canary(&dir, false) {
        2 => {
            report_alert(
                &dir,
                kill_suspects,
                &format!("canary already tampered in {} before watch started", dir.display()),
                &[],
            );
            return 2;
        }
        1 => println!(
            "note: no canary files in {} — plant some with `defender canary init {}` for a much stronger signal",
            dir.display(),
            dir.display()
        ),
        _ => {}
    }

    if force_poll {
        return watch_poll(&dir, seconds, threshold, window_secs, kill_suspects);
    }

    use notify::Watcher;
    let (tx, rx) = std::sync::mpsc::channel::<notify::Result<notify::Event>>();
    let mut watcher = match notify::recommended_watcher(tx) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("real-time watcher unavailable ({}), falling back to polling", e);
            return watch_poll(&dir, seconds, threshold, window_secs, kill_suspects);
        }
    };
    if let Err(e) = watcher.watch(&dir, notify::RecursiveMode::Recursive) {
        eprintln!(
            "cannot watch {} in real time ({}), falling back to polling",
            dir.display(),
            e
        );
        return watch_poll(&dir, seconds, threshold, window_secs, kill_suspects);
    }

    let mut baseline: HashMap<PathBuf, (u64, u64)> = HashMap::new();
    snapshot(&dir, 0, &mut baseline);
    println!(
        "watching {} in real time ({} backend, {} files). Alert if >={} distinct files change within {}s, or a canary is touched{}",
        dir.display(),
        if cfg!(target_os = "linux") {
            "inotify"
        } else if cfg!(target_os = "windows") {
            "ReadDirectoryChangesW"
        } else if cfg!(target_os = "macos") {
            "FSEvents"
        } else {
            "OS"
        },
        baseline.len(),
        threshold,
        window_secs,
        if seconds > 0 {
            format!(", for {}s", seconds)
        } else {
            ". Ctrl-C to stop.".to_string()
        }
    );

    let deadline = if seconds > 0 {
        Some(std::time::Instant::now() + Duration::from_secs(seconds))
    } else {
        None
    };
    let mut window: Option<ChangeWindow> = None;
    let mut last_canary_check = std::time::Instant::now();
    let mut watch_errors = 0u32;

    loop {
        if let Some(d) = deadline {
            if std::time::Instant::now() >= d {
                break;
            }
        }
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Ok(event)) => {
                if event.need_rescan() {
                    // Kernel queue overflowed or backend lost track: diff
                    // against baseline instead of trusting the event stream.
                    eprintln!("watch event overflow — rescanning {} to diff against baseline", dir.display());
                    if check_canary(&dir, false) == 2 {
                        report_alert(
                            &dir,
                            kill_suspects,
                            &format!("canary tamper detected in {}", dir.display()),
                            &[],
                        );
                        return 2;
                    }
                    let mut cur: HashMap<PathBuf, (u64, u64)> = HashMap::new();
                    snapshot(&dir, 0, &mut cur);
                    let (changed, examples) = snapshot_diff_count(&baseline, &cur);
                    baseline = cur;
                    if changed >= threshold {
                        report_alert(
                            &dir,
                            kill_suspects,
                            &format!(
                                "{} files changed in {} (found on rescan) — mass-encryption pattern. Examples:",
                                changed,
                                dir.display()
                            ),
                            &examples,
                        );
                        return 2;
                    }
                    continue;
                }
                if !is_mutating(event.kind) {
                    continue;
                }
                for path in &event.paths {
                    // Canary touched: verify immediately, do not wait for
                    // the mass-change threshold.
                    let is_canary = path
                        .file_name()
                        .map(|n| CANARY_NAMES.contains(&n.to_string_lossy().as_ref()))
                        .unwrap_or(false);
                    if is_canary && check_canary(&dir, false) == 2 {
                        report_alert(
                            &dir,
                            kill_suspects,
                            &format!("canary tamper detected in {}", dir.display()),
                            &[format!("{} {}", kind_label(event.kind), path.display())],
                        );
                        return 2;
                    }
                    let w = window.get_or_insert_with(ChangeWindow::new);
                    w.add(path, kind_label(event.kind));
                }
                if let Some(w) = &window {
                    if w.paths.len() >= threshold {
                        report_alert(
                            &dir,
                            kill_suspects,
                            &format!(
                                "{} distinct files changed within {}s in {} — mass-encryption pattern. Examples:",
                                w.paths.len(),
                                window_secs,
                                dir.display()
                            ),
                            &w.examples.clone(),
                        );
                        return 2;
                    }
                }
            }
            Ok(Err(e)) => {
                watch_errors += 1;
                eprintln!("watch error ({}): {}", watch_errors, e);
                if watch_errors >= 10 {
                    eprintln!("too many watch errors, falling back to polling");
                    let remaining = deadline
                        .map(|d| d.saturating_duration_since(std::time::Instant::now()).as_secs())
                        .unwrap_or(0);
                    return watch_poll(&dir, remaining, threshold, window_secs, kill_suspects);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                eprintln!("watch channel disconnected, falling back to polling");
                let remaining = deadline
                    .map(|d| d.saturating_duration_since(std::time::Instant::now()).as_secs())
                    .unwrap_or(0);
                return watch_poll(&dir, remaining, threshold, window_secs, kill_suspects);
            }
        }

        // Expire a quiet window; slow drip below threshold is not an alert
        // (the canary is the backstop for that).
        if let Some(w) = &window {
            if w.started.elapsed() >= Duration::from_secs(window_secs) {
                window = None;
            }
        }
        // Belt and braces: verify canaries periodically even if the OS
        // event stream silently drops something (network FS, WSL2, ...).
        if last_canary_check.elapsed() >= Duration::from_secs(5) {
            last_canary_check = std::time::Instant::now();
            if check_canary(&dir, false) == 2 {
                report_alert(
                    &dir,
                    kill_suspects,
                    &format!("canary tamper detected in {}", dir.display()),
                    &[],
                );
                return 2;
            }
        }
    }
    println!("watch finished, no alert");
    0
}


// ---------------------------------------------------------------- network

#[derive(Clone, Debug)]
struct Conn {
    proto: &'static str, // "tcp" | "udp"
    local_ip: std::net::IpAddr,
    local_port: u16,
    remote_ip: std::net::IpAddr,
    remote_port: u16,
    state: String, // ESTABLISHED, LISTEN, SYN_SENT, ... ("" for udp)
    pid: Option<u32>,
    process: String, // name or exe path when known
}

impl Conn {
    fn is_listen(&self) -> bool {
        self.state == "LISTEN" || self.state == "LISTENING"
    }
    fn is_outbound(&self) -> bool {
        !self.is_listen() && self.remote_port != 0 && !self.remote_ip.is_unspecified()
    }
}

/// Public = routable internet address. Private/loopback/link-local/CGNAT/
/// multicast/reserved are not "unknown destination on the internet".
fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    use std::net::IpAddr::*;
    match ip {
        V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0/24
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
                || o[0] >= 240)
        }
        V6(v6) => {
            let seg = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80) // link local fe80::/10
        }
    }
}

/// Ports with a long history in C2 / backdoor / abuse tooling. A hit is a
/// flag to investigate, not proof — plenty of legit software is weird.
fn suspicious_port(port: u16) -> Option<&'static str> {
    Some(match port {
        23 | 2323 => "telnet (Mirai-class botnets)",
        135 | 139 | 445 => "SMB/NetBIOS to the internet (worms, ransomware spread)",
        1080 => "SOCKS proxy",
        1337 | 31337 => "classic backdoor port",
        3389 => "RDP to the internet",
        4444 | 5555 | 6666 | 12345 | 27374 => "common reverse-shell / RAT port",
        5900 | 5901 => "VNC to the internet",
        6667 | 6697 => "IRC (old-school botnet C2)",
        9001 | 9030 | 9050 => "Tor",
        _ => return None,
    })
}

fn risky_process_path(process: &str) -> bool {
    let p = process.to_lowercase().replace('\\', "/");
    p.contains("/tmp/")
        || p.contains("/var/tmp/")
        || p.contains("/downloads/")
        || p.contains("/download/")
        || p.contains("/appdata/local/temp/")
        || p.contains("/.cache/")
        || p.ends_with(" (deleted)")
}

/// Score one connection. Returns (score, reasons). >=50 is HIGH.
fn score_conn(c: &Conn) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut reasons = Vec::new();
    if c.is_outbound() && is_public_ip(&c.remote_ip) {
        if let Some(why) = suspicious_port(c.remote_port) {
            score += 50;
            reasons.push(format!("public destination on port {}: {}", c.remote_port, why));
        }
        if risky_process_path(&c.process) {
            score += 50;
            reasons.push(format!("process runs from a risky location: {}", c.process));
        }
        if c.pid.is_none() {
            score += 10;
            reasons.push("owning process unknown (run elevated for full attribution)".to_string());
        }
    }
    if c.is_listen() && c.local_ip.is_unspecified() {
        if let Some(why) = suspicious_port(c.local_port) {
            score += 50;
            reasons.push(format!("listening on all interfaces, port {}: {}", c.local_port, why));
        }
        if risky_process_path(&c.process) {
            score += 50;
            reasons.push(format!("listener runs from a risky location: {}", c.process));
        }
    }
    (score, reasons)
}

/// Beacon regularity: malware C2 check-ins are metronomes. Given connection
/// event times (secs), return Some(mean_interval) if they look periodic.
fn beacon_interval(events: &[f64]) -> Option<f64> {
    if events.len() < 4 {
        return None;
    }
    let intervals: Vec<f64> = events.windows(2).map(|w| w[1] - w[0]).collect();
    let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
    if !(3.0..=3600.0).contains(&mean) {
        return None;
    }
    let var = intervals.iter().map(|i| (i - mean).powi(2)).sum::<f64>() / intervals.len() as f64;
    let cv = var.sqrt() / mean; // coefficient of variation
    if cv < 0.25 {
        Some(mean)
    } else {
        None
    }
}

// --- Linux: /proc/net/* + inode -> pid via /proc/*/fd ---------------------

#[cfg(target_os = "linux")]
fn parse_proc_hex_addr(s: &str) -> Option<(std::net::IpAddr, u16)> {
    let (ip_hex, port_hex) = s.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = if ip_hex.len() == 8 {
        let v = u32::from_str_radix(ip_hex, 16).ok()?;
        std::net::IpAddr::V4(std::net::Ipv4Addr::from(v.to_le_bytes()))
    } else if ip_hex.len() == 32 {
        // Four little-endian 32-bit words.
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(bytes))
    } else {
        return None;
    };
    Some((ip, port))
}

#[cfg(target_os = "linux")]
fn tcp_state_name(hex: &str) -> &'static str {
    match hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

#[cfg(target_os = "linux")]
fn collect_connections_linux() -> Vec<Conn> {
    let mut raw: Vec<(Conn, u64)> = Vec::new(); // (conn, socket inode)
    for (file, proto) in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp"),
    ] {
        let Ok(text) = fs::read_to_string(file) else { continue };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            let (Some((local_ip, local_port)), Some((remote_ip, remote_port))) =
                (parse_proc_hex_addr(f[1]), parse_proc_hex_addr(f[2]))
            else {
                continue;
            };
            let inode: u64 = f[9].parse().unwrap_or(0);
            raw.push((
                Conn {
                    proto,
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                    state: if proto == "tcp" {
                        tcp_state_name(f[3]).to_string()
                    } else {
                        String::new()
                    },
                    pid: None,
                    process: String::new(),
                },
                inode,
            ));
        }
    }
    // inode -> (pid, exe)
    let wanted: HashSet<u64> = raw.iter().map(|(_, i)| *i).filter(|i| *i != 0).collect();
    let mut owners: HashMap<u64, (u32, String)> = HashMap::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(pid) = name.parse::<u32>() else { continue };
            let Ok(fds) = fs::read_dir(entry.path().join("fd")) else { continue };
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else { continue };
                let t = target.display().to_string();
                if let Some(inode) = t
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    if wanted.contains(&inode) && !owners.contains_key(&inode) {
                        let exe = fs::read_link(entry.path().join("exe"))
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|_| {
                                fs::read_to_string(entry.path().join("comm"))
                                    .unwrap_or_default()
                                    .trim()
                                    .to_string()
                            });
                        owners.insert(inode, (pid, exe));
                    }
                }
            }
        }
    }
    raw.into_iter()
        .map(|(mut c, inode)| {
            if let Some((pid, exe)) = owners.get(&inode) {
                c.pid = Some(*pid);
                c.process = exe.clone();
            }
            c
        })
        .collect()
}

// --- Windows: netstat -ano -------------------------------------------------

#[allow(dead_code)] // used on Windows/macOS + in tests
fn parse_ip_port(s: &str) -> Option<(std::net::IpAddr, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (ip, port) = rest.split_once("]:")?;
        Some((ip.parse().ok()?, port.parse().ok()?))
    } else {
        let (ip, port) = s.rsplit_once(':')?;
        let ip = if ip == "*" {
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        } else {
            ip.parse().ok()?
        };
        let port = if port == "*" { 0 } else { port.parse().ok()? };
        Some((ip, port))
    }
}

#[allow(dead_code)] // used on Windows/macOS + in tests
fn parse_netstat(text: &str) -> Vec<Conn> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let proto = match f[0] {
            "TCP" => "tcp",
            "UDP" => "udp",
            _ => continue,
        };
        let (Some((local_ip, local_port)), Some((remote_ip, remote_port))) =
            (parse_ip_port(f[1]), parse_ip_port(f[2]))
        else {
            continue;
        };
        let (state, pid) = if proto == "tcp" && f.len() >= 5 {
            (f[3].to_string(), f[4].parse().ok())
        } else {
            (String::new(), f[3].parse().ok())
        };
        out.push(Conn {
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state,
            pid,
            process: String::new(),
        });
    }
    out
}

// --- macOS: lsof -nP -iTCP -iUDP -------------------------------------------

#[allow(dead_code)] // used on Windows/macOS + in tests
fn parse_lsof(text: &str) -> Vec<Conn> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        // COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME [(STATE)]
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 9 {
            continue;
        }
        let proto = match f[7] {
            "TCP" => "tcp",
            "UDP" => "udp",
            _ => continue,
        };
        let pid: Option<u32> = f[1].parse().ok();
        let name = f[8];
        let state = if f.len() >= 10 {
            f[9].trim_matches(|c| c == '(' || c == ')').to_string()
        } else {
            String::new()
        };
        let (local, remote) = match name.split_once("->") {
            Some((l, r)) => (l, Some(r)),
            None => (name, None),
        };
        let Some((local_ip, local_port)) = parse_ip_port(local) else {
            continue;
        };
        let (remote_ip, remote_port) = match remote.and_then(parse_ip_port) {
            Some((ip, port)) => (ip, port),
            None => (std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
        };
        out.push(Conn {
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state,
            pid,
            process: f[0].to_string(),
        });
    }
    out
}

fn collect_connections() -> Result<Vec<Conn>, String> {
    #[cfg(target_os = "linux")]
    {
        Ok(collect_connections_linux())
    }
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("netstat")
            .args(["-ano"])
            .output()
            .map_err(|e| format!("netstat failed: {}", e))?;
        Ok(parse_netstat(&String::from_utf8_lossy(&out.stdout)))
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("lsof")
            .args(["-nP", "-iTCP", "-iUDP"])
            .output()
            .map_err(|e| format!("lsof failed: {}", e))?;
        Ok(parse_lsof(&String::from_utf8_lossy(&out.stdout)))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err("network audit not supported on this OS".to_string())
    }
}

fn fmt_conn(c: &Conn) -> String {
    format!(
        "{} {}:{} -> {}:{} {} pid={} {}",
        c.proto,
        c.local_ip,
        c.local_port,
        c.remote_ip,
        c.remote_port,
        if c.state.is_empty() { "-" } else { &c.state },
        c.pid.map(|p| p.to_string()).unwrap_or_else(|| "?".to_string()),
        c.process
    )
}

fn cmd_network(args: &[String]) -> i32 {
    let show_all = args.iter().any(|a| a == "--all");
    let watch_secs: u64 = opt_value(args, "--watch-seconds")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let interval: u64 = opt_value(args, "--interval")
        .and_then(|v| v.parse().ok())
        .unwrap_or(5)
        .max(1);
    let json_path = opt_value(args, "--json");

    let conns = match collect_connections() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };

    let outbound: Vec<&Conn> = conns.iter().filter(|c| c.is_outbound()).collect();
    let public: Vec<&&Conn> = outbound
        .iter()
        .filter(|c| is_public_ip(&c.remote_ip))
        .collect();
    let listeners: Vec<&Conn> = conns.iter().filter(|c| c.is_listen()).collect();
    let public_listeners: Vec<&&Conn> = listeners
        .iter()
        .filter(|c| c.local_ip.is_unspecified())
        .collect();

    println!(
        "network audit: {} sockets, {} outbound ({} to public IPs), {} listening ({} on all interfaces)",
        conns.len(),
        outbound.len(),
        public.len(),
        listeners.len(),
        public_listeners.len()
    );
    if cfg!(target_os = "linux") {
        println!("note: without root you only see your own processes' sockets attributed; run with sudo for the full picture");
    }

    let mut worst = 0u32;
    let mut flagged: Vec<(u32, &Conn, Vec<String>)> = Vec::new();
    for c in &conns {
        let (score, reasons) = score_conn(c);
        if score > 0 {
            worst = worst.max(score);
            flagged.push((score, c, reasons));
        }
    }
    // One process fanning out to many public IPs = scanning / P2P / botnet-ish.
    let mut by_pid: HashMap<u32, HashSet<std::net::IpAddr>> = HashMap::new();
    let mut pid_process: HashMap<u32, String> = HashMap::new();
    for c in &public {
        if let Some(pid) = c.pid {
            by_pid.entry(pid).or_default().insert(c.remote_ip);
            pid_process.insert(pid, c.process.clone());
        }
    }
    let mut fanout: Vec<(u32, usize, String)> = by_pid
        .iter()
        .filter(|(_, ips)| ips.len() >= 20)
        .map(|(pid, ips)| (*pid, ips.len(), pid_process.get(pid).cloned().unwrap_or_default()))
        .collect();
    fanout.sort_by_key(|f| std::cmp::Reverse(f.1));

    if flagged.is_empty() && fanout.is_empty() {
        println!("no suspicious connections flagged");
    }
    flagged.sort_by_key(|f| std::cmp::Reverse(f.0));
    for (score, c, reasons) in &flagged {
        println!("[{} {}] {}", if *score >= 50 { "HIGH" } else { "SUSPICIOUS" }, score, fmt_conn(c));
        for r in reasons {
            println!("    {}", r);
        }
    }
    for (pid, count, process) in &fanout {
        println!(
            "[SUSPICIOUS] pid={} {} talks to {} distinct public IPs (scanning/P2P/botnet pattern, or a browser)",
            pid, process, count
        );
        worst = worst.max(30);
    }

    println!("\noutbound to public IPs ({}):", public.len());
    let mut shown: Vec<&&Conn> = public.clone();
    shown.sort_by_key(|c| (c.pid.unwrap_or(0), c.remote_port));
    for c in shown.iter().take(if show_all { usize::MAX } else { 50 }) {
        println!("  {}", fmt_conn(c));
    }
    if !show_all && public.len() > 50 {
        println!("  ... and {} more (--all to show everything)", public.len() - 50);
    }
    if show_all {
        println!("\nall other sockets:");
        for c in conns.iter().filter(|c| !(c.is_outbound() && is_public_ip(&c.remote_ip))) {
            println!("  {}", fmt_conn(c));
        }
    } else if !public_listeners.is_empty() {
        println!("\nlistening on all interfaces:");
        for c in &public_listeners {
            println!("  {}", fmt_conn(c));
        }
    }

    if let Some(path) = &json_path {
        let mut items = String::new();
        for c in &conns {
            let (score, reasons) = score_conn(c);
            if !items.is_empty() {
                items.push_str(",\n");
            }
            items.push_str(&format!(
                "    {{\"proto\": \"{}\", \"local\": \"{}:{}\", \"remote\": \"{}:{}\", \"state\": \"{}\", \"pid\": {}, \"process\": \"{}\", \"public\": {}, \"score\": {}, \"reasons\": [{}]}}",
                c.proto,
                c.local_ip,
                c.local_port,
                c.remote_ip,
                c.remote_port,
                json_escape(&c.state),
                c.pid.map(|p| p.to_string()).unwrap_or_else(|| "null".to_string()),
                json_escape(&c.process),
                c.is_outbound() && is_public_ip(&c.remote_ip),
                score,
                reasons
                    .iter()
                    .map(|r| format!("\"{}\"", json_escape(r)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let doc = format!(
            "{{\n  \"tool\": \"defender network\",\n  \"connections\": [\n{}\n  ]\n}}\n",
            items
        );
        match fs::write(path, doc) {
            Ok(()) => println!("\nJSON report written to {}", path),
            Err(e) => eprintln!("cannot write {}: {}", path, e),
        }
    }

    // Beacon watch: sample repeatedly, look for metronome check-ins.
    if watch_secs > 0 {
        println!(
            "\nbeacon watch: sampling every {}s for {}s ({} destinations)...",
            interval,
            watch_secs,
            if show_all { "all" } else { "public" }
        );
        type Key = (String, String, u16); // (process/pid, remote ip, remote port)
        let mut events: HashMap<Key, Vec<f64>> = HashMap::new();
        let mut present: HashSet<Key> = HashSet::new();
        let start = std::time::Instant::now();
        loop {
            let elapsed = start.elapsed().as_secs_f64();
            if elapsed >= watch_secs as f64 {
                break;
            }
            if let Ok(sample) = collect_connections() {
                let mut now_present: HashSet<Key> = HashSet::new();
                for c in sample.iter().filter(|c| c.is_outbound()) {
                    if !show_all && !is_public_ip(&c.remote_ip) {
                        continue;
                    }
                    if c.proto == "tcp" && c.state != "ESTABLISHED" && c.state != "SYN_SENT" {
                        continue;
                    }
                    let who = match c.pid {
                        Some(pid) => format!("pid={} {}", pid, c.process),
                        None => "unknown process".to_string(),
                    };
                    now_present.insert((who, c.remote_ip.to_string(), c.remote_port));
                }
                for key in &now_present {
                    if !present.contains(key) {
                        events.entry(key.clone()).or_default().push(elapsed);
                    }
                }
                present = now_present;
            }
            std::thread::sleep(Duration::from_secs(interval));
        }
        let mut beacons = 0;
        for ((who, ip, port), times) in &events {
            if let Some(mean) = beacon_interval(times) {
                beacons += 1;
                worst = worst.max(60);
                println!(
                    "[HIGH beacon] {} -> {}:{} connected {} times, every ~{:.0}s like a metronome (C2 check-in pattern)",
                    who,
                    ip,
                    port,
                    times.len(),
                    mean
                );
            }
        }
        if beacons == 0 {
            println!(
                "no beaconing detected ({} distinct destinations tracked; short samples miss slow beacons — try --watch-seconds 1800)",
                events.len()
            );
        }
    }

    if worst >= 50 {
        2
    } else {
        0
    }
}


// ---------------------------------------------------------------- quarantine

fn cmd_quarantine(args: &[String]) -> i32 {
    let Some(file_arg) = args.iter().find(|a| !a.starts_with("--")).cloned() else {
        usage()
    };
    let src = PathBuf::from(&file_arg);
    if !src.is_file() {
        eprintln!("not a file: {}", file_arg);
        return 1;
    }
    let vault = PathBuf::from(
        opt_value(args, "--vault").unwrap_or_else(|| "quarantine".to_string()),
    );
    if let Err(e) = fs::create_dir_all(&vault) {
        eprintln!("cannot create vault {}: {}", vault.display(), e);
        return 1;
    }
    let (hex, _, _) = match hash_file(&src) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("cannot hash {}: {}", src.display(), e);
            return 1;
        }
    };
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    // Neutralise the extension so nothing double-clicks it back to life.
    let dest = vault.join(format!("{}_{}.quarantined", &hex[..16], name));
    let moved = fs::rename(&src, &dest).or_else(|_| {
        fs::copy(&src, &dest).and_then(|_| fs::remove_file(&src))
    });
    if let Err(e) = moved {
        eprintln!("quarantine failed: {}", e);
        return 1;
    }
    let meta = format!(
        "{{\"original_path\":\"{}\",\"sha256\":\"{}\",\"quarantined_at\":{},\"stored_as\":\"{}\"}}\n",
        json_escape(&src.display().to_string()),
        hex,
        now_secs(),
        json_escape(&dest.display().to_string())
    );
    let _ = fs::write(vault.join(format!("{}_{}.json", &hex[..16], name)), meta);
    println!("quarantined {} -> {}", src.display(), dest.display());
    println!("sha256={}", hex);
    println!("It is moved, not deleted. Restore by renaming it back only if you are sure it is safe.");
    0
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // 1,000,000 x 'a' — exercises multi-block + padding edge cases.
        let big = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&big),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn entropy_bounds() {
        let mut counts = [0u64; 256];
        counts[b'a' as usize] = 1000;
        assert!(entropy(&counts) < 0.01);
        let mut uniform = [0u64; 256];
        for c in uniform.iter_mut() {
            *c = 100;
        }
        assert!((entropy(&uniform) - 8.0).abs() < 0.01);
    }

    #[test]
    fn double_extension_scores_high() {
        let dir = env::temp_dir().join(format!("defender-test-{}", now_secs()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("invoice.pdf.exe");
        fs::write(&p, b"MZ fake").unwrap();
        let f = score_file(&p, 7, 64 * 1024 * 1024, &HashSet::new(), None);
        assert!(f.score >= 50, "score was {}", f.score);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_text_scores_zero() {
        let dir = env::temp_dir().join(format!("defender-test-clean-{}", now_secs()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("notes.txt");
        fs::write(&p, b"buy milk, call mom, ship the thing").unwrap();
        let f = score_file(&p, 35, 64 * 1024 * 1024, &HashSet::new(), None);
        assert_eq!(f.score, 0, "reasons: {:?}", f.reasons);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn builtin_yara_compiles_and_matches() {
        let engine = build_yara_engine(&[], true, false)
            .unwrap()
            .expect("builtin engine");
        assert!(engine.rule_count >= 8, "rules: {}", engine.rule_count);
        let mut scanner = yara_x::Scanner::new(&engine.rules);

        let hit = scanner
            .scan(b"run vssadmin delete shadows /all /quiet now")
            .unwrap();
        let names: Vec<&str> = hit.matching_rules().map(|r| r.identifier()).collect();
        assert!(
            names.contains(&"Defender_Ransomware_ShadowCopyDeletion"),
            "matched: {:?}",
            names
        );

        let clean = scanner.scan(b"buy milk, call mom, ship the thing").unwrap();
        assert_eq!(clean.matching_rules().len(), 0);
    }

    #[test]
    fn custom_yara_meta_score_applies() {
        let sources = vec![(
            "test.yar".to_string(),
            "rule Marker { meta: score = 42 description = \"test marker\" strings: $m = \"DEFENDER_YARA_TEST_MARKER\" condition: $m }"
                .to_string(),
        )];
        let engine = compile_yara(&sources, &[], false).unwrap();
        let mut scanner = yara_x::Scanner::new(&engine.rules);

        let dir = env::temp_dir().join(format!("defender-test-yara-{}", now_secs()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("notes.txt");
        let content = b"hello DEFENDER_YARA_TEST_MARKER world";
        fs::write(&p, content).unwrap();
        let f = score_file(
            &p,
            content.len() as u64,
            64 * 1024 * 1024,
            &HashSet::new(),
            Some(&mut scanner),
        );
        assert_eq!(f.score, 42, "reasons: {:?}", f.reasons);
        assert_eq!(f.yara_matches, vec!["Marker".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn yara_dir_include_dedupes() {
        let dir = env::temp_dir().join(format!("defender-test-yara-inc-{}", now_secs()));
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(
            sub.join("inner.yar"),
            "rule Inner { strings: $m = \"INNER_MARKER\" condition: $m }",
        )
        .unwrap();
        fs::write(dir.join("main.yar"), "include \"sub/inner.yar\"\n").unwrap();
        let (sources, _) =
            collect_yara_sources(&[dir.display().to_string()], false).unwrap();
        // Only main.yar is loaded directly; inner.yar comes via include.
        assert_eq!(sources.len(), 1, "sources: {:?}", sources.iter().map(|s| &s.0).collect::<Vec<_>>());
        let engine = compile_yara(&sources, &[dir.clone()], false).unwrap();
        assert_eq!(engine.rule_count, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn change_window_counts_distinct_paths() {
        let mut w = ChangeWindow::new();
        w.add(Path::new("/x/a.txt"), "modified");
        w.add(Path::new("/x/a.txt"), "modified");
        w.add(Path::new("/x/b.txt"), "created");
        assert_eq!(w.paths.len(), 2);
        assert_eq!(w.examples.len(), 2);
    }

    #[test]
    fn mutating_event_kinds() {
        use notify::event::{AccessKind, CreateKind, ModifyKind, RemoveKind};
        use notify::EventKind::*;
        assert!(is_mutating(Create(CreateKind::Any)));
        assert!(is_mutating(Modify(ModifyKind::Any)));
        assert!(is_mutating(Remove(RemoveKind::Any)));
        assert!(!is_mutating(Access(AccessKind::Any)));
        assert!(!is_mutating(Other));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn suspect_processes_finds_open_files() {
        let dir = env::temp_dir().join(format!("defender-test-suspect-{}", now_secs()));
        fs::create_dir_all(&dir).unwrap();
        let f = File::create(dir.join("held.txt")).unwrap();
        let suspects = suspect_processes(&dir, None);
        assert!(
            suspects.iter().any(|(pid, _)| *pid == std::process::id()),
            "suspects: {:?}",
            suspects
        );
        drop(f);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn public_ip_classification() {
        let pub_ip: std::net::IpAddr = "93.184.216.34".parse().unwrap();
        assert!(is_public_ip(&pub_ip));
        for s in ["192.168.1.1", "10.0.0.5", "172.16.0.1", "127.0.0.1",
                  "169.254.1.1", "100.64.0.1", "224.0.0.1", "0.0.0.0",
                  "::1", "fe80::1", "fd00::1"] {
            assert!(!is_public_ip(&s.parse().unwrap()), "{}", s);
        }
        assert!(is_public_ip(&"2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn beacon_detection() {
        assert!(beacon_interval(&[0.0, 60.0, 121.0, 179.0, 240.0]).is_some());
        assert!(beacon_interval(&[0.0, 5.0, 90.0, 95.0, 400.0]).is_none());
        assert!(beacon_interval(&[0.0, 60.0, 120.0]).is_none()); // too few
        assert!(beacon_interval(&[0.0, 0.5, 1.0, 1.5]).is_none()); // too fast
    }

    #[test]
    fn netstat_parsing() {
        let text = "Active Connections\n\n  Proto  Local Address          Foreign Address        State           PID\n  TCP    192.168.1.5:54321      93.184.216.34:4444     ESTABLISHED     4242\n  TCP    0.0.0.0:8080           0.0.0.0:0              LISTENING       1234\n  UDP    0.0.0.0:53             *:*                                    999\n  TCP    [::1]:9000             [2606:4700:4700::1111]:443  ESTABLISHED     4242\n";
        let conns = parse_netstat(text);
        assert_eq!(conns.len(), 4);
        assert_eq!(conns[0].remote_port, 4444);
        assert_eq!(conns[0].pid, Some(4242));
        assert!(conns[1].is_listen());
        assert_eq!(conns[2].proto, "udp");
        assert!(is_public_ip(&conns[3].remote_ip));
        let (score, _) = score_conn(&conns[0]);
        assert!(score >= 50, "4444 to public IP must be HIGH, got {}", score);
    }

    #[test]
    fn lsof_parsing() {
        let text = "COMMAND  PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME\nSafari   555 nabila  30u  IPv4 0x1234      0t0  TCP 192.168.1.5:54321->93.184.216.34:443 (ESTABLISHED)\nnode     777 nabila  20u  IPv4 0x5678      0t0  TCP *:4444 (LISTEN)\n";
        let conns = parse_lsof(text);
        assert_eq!(conns.len(), 2);
        assert_eq!(conns[0].process, "Safari");
        assert_eq!(conns[0].remote_port, 443);
        assert!(conns[1].is_listen());
        let (score, _) = score_conn(&conns[1]);
        assert!(score >= 50, "4444 listener on all interfaces, got {}", score);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_hex_addr_parsing() {
        let (ip, port) = parse_proc_hex_addr("0101A8C0:01BB").unwrap();
        assert_eq!(ip.to_string(), "192.168.1.1");
        assert_eq!(port, 443);
        let (ip6, _) = parse_proc_hex_addr("00000000000000000000000001000000:0050").unwrap();
        assert_eq!(ip6.to_string(), "::1");
    }

    #[test]
    fn broken_yara_fails_loud() {
        let sources = vec![(
            "broken.yar".to_string(),
            "rule Broken { condition: this_is_not_valid }".to_string(),
        )];
        assert!(compile_yara(&sources, &[], false).is_err());
        // With allow_errors the (empty) rest still compiles.
        assert!(compile_yara(&sources, &[], true).is_ok());
    }
}
