use regex::Regex;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

/// Result of processing a chunk of raw terminal output bytes.
pub struct ProcessedOutput {
    pub bytes: Vec<u8>,
    pub detected_cwd: Option<String>,
}

/// Stateful per-session stream processor:
/// 1. Tracks Alternate Screen Buffer (\x1b[?1049h / \x1b[?1049l) so full-screen TUI apps
///    like vim/htop/tmux are never disturbed by syntax highlighting.
/// 2. Extracts OSC 7 & OSC 9;9 working directory notifications + fallback shell prompt CWD
///    to drive native SFTP "Follow Terminal Folder".
/// 3. Applies native regex ANSI syntax highlighting to uncolored terminal output.
/// 4. Optionally appends raw/clean session transcripts to a log file.
pub struct TerminalPipeline {
    syntax_highlight: bool,
    in_alt_screen: bool,
    last_cwd: Option<String>,
    log_file: Option<File>,
}

struct HighlightRules {
    osc7: Regex,
    osc99: Regex,
    prompt_cwd: Regex,
    ansi_seq: Regex,
    ipv4: Regex,
    url: Regex,
    error_kw: Regex,
    warn_kw: Regex,
    ok_kw: Regex,
}

fn rules() -> &'static HighlightRules {
    static RULES: OnceLock<HighlightRules> = OnceLock::new();
    RULES.get_or_init(|| HighlightRules {
        // OSC 7: ESC ] 7 ; file://host/path BEL or ESC \
        osc7: Regex::new(r"\x1b\]7;file://[^/\x07\x1b]*(/[^\x07\x1b]*)(?:\x07|\x1b\\)").unwrap(),
        // OSC 9;9 (Windows Terminal / ConPTY CWD): ESC ] 9 ; 9 ; path BEL or ESC \
        osc99: Regex::new(r"\x1b\]9;9;([^\x07\x1b]+)(?:\x07|\x1b\\)").unwrap(),
        // Fallback Unix prompt pattern e.g. user@host:/var/log$ or [root@srv /etc/nginx]#
        prompt_cwd: Regex::new(r"(?:[a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+[:\s]+)((?:/[^\s\x1b\]$#]*|~(?:/[^\s\x1b\]$#]*)?))[\]\s]*[$#%]\s*$").unwrap(),
        // Any ANSI CSI or OSC sequence
        ansi_seq: Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))").unwrap(),
        ipv4: Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b").unwrap(),
        url: Regex::new(r"\bhttps?://[^\s<>()\[\]]+").unwrap(),
        error_kw: Regex::new(r"(?i)\b(error|failed|fatal|exception|panic|denied|refused|critical|err)\b").unwrap(),
        warn_kw: Regex::new(r"(?i)\b(warn|warning|deprecated|timeout|retry|caution)\b").unwrap(),
        ok_kw: Regex::new(r"(?i)\b(ok|success|succeeded|active|running|listening|connected|ready|passed)\b").unwrap(),
    })
}

impl TerminalPipeline {
    pub fn new(syntax_highlight: bool) -> Self {
        Self {
            syntax_highlight,
            in_alt_screen: false,
            last_cwd: None,
            log_file: None,
        }
    }

    pub fn set_syntax_highlight(&mut self, enabled: bool) {
        self.syntax_highlight = enabled;
    }

    pub fn enable_logging(&mut self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        self.log_file = Some(f);
        Ok(())
    }

    pub fn disable_logging(&mut self) {
        self.log_file = None;
    }

    pub fn process(&mut self, raw: &[u8]) -> ProcessedOutput {
        if let Some(ref mut f) = self.log_file {
            let _ = f.write_all(raw);
        }

        let text = String::from_utf8_lossy(raw);
        let r = rules();

        // Track Alternate Screen Buffer enter/exit
        if text.contains("\x1b[?1049h") || text.contains("\x1b[?47h") || text.contains("\x1b[?1047h")
        {
            self.in_alt_screen = true;
        }
        if text.contains("\x1b[?1049l") || text.contains("\x1b[?47l") || text.contains("\x1b[?1047l")
        {
            self.in_alt_screen = false;
        }

        // Detect CWD via OSC 7 -> OSC 9;9 -> fallback prompt regex
        let mut detected_cwd = None;
        if let Some(cap) = r.osc7.captures(&text) {
            if let Some(m) = cap.get(1) {
                detected_cwd = Some(percent_decode(m.as_str()));
            }
        } else if let Some(cap) = r.osc99.captures(&text) {
            if let Some(m) = cap.get(1) {
                detected_cwd = Some(m.as_str().to_string());
            }
        } else if !self.in_alt_screen {
            let stripped = r.ansi_seq.replace_all(&text, "");
            if let Some(last_line) = stripped.lines().last() {
                if let Some(cap) = r.prompt_cwd.captures(last_line) {
                    if let Some(m) = cap.get(1) {
                        detected_cwd = Some(m.as_str().to_string());
                    }
                }
            }
        }

        let cwd_event = match detected_cwd {
            Some(c) if self.last_cwd.as_deref() != Some(c.as_str()) => {
                self.last_cwd = Some(c.clone());
                Some(c)
            }
            _ => None,
        };

        // Syntax highlighting: skip when disabled, inside TUI alt screen, or huge binary burst
        if !self.syntax_highlight || self.in_alt_screen || raw.len() > 32_768 {
            return ProcessedOutput {
                bytes: raw.to_vec(),
                detected_cwd: cwd_event,
            };
        }

        let highlighted = highlight_uncolored_segments(&text, r);
        ProcessedOutput {
            bytes: highlighted.into_bytes(),
            detected_cwd: cwd_event,
        }
    }
}

/// Applies syntax highlighting ONLY to plain text segments outside existing ANSI SGR color spans.
fn highlight_uncolored_segments(input: &str, r: &HighlightRules) -> String {
    let mut out = String::with_capacity(input.len() + 64);
    let mut last_idx = 0;
    let mut active_sgr_color = false;

    for m in r.ansi_seq.find_iter(input) {
        let plain = &input[last_idx..m.start()];
        if !plain.is_empty() {
            if active_sgr_color {
                out.push_str(plain);
            } else {
                out.push_str(&colorize_plain_chunk(plain, r));
            }
        }

        let seq = m.as_str();
        out.push_str(seq);
        if seq.starts_with("\x1b[") && seq.ends_with('m') {
            let params = &seq[2..seq.len() - 1];
            active_sgr_color = !(params.is_empty() || params == "0" || params == "00");
        }
        last_idx = m.end();
    }

    let tail = &input[last_idx..];
    if !tail.is_empty() {
        if active_sgr_color {
            out.push_str(tail);
        } else {
            out.push_str(&colorize_plain_chunk(tail, r));
        }
    }
    out
}

fn colorize_plain_chunk(chunk: &str, r: &HighlightRules) -> String {
    // Skip very short interactive echo bursts (1-2 chars typed by user)
    if chunk.len() < 3 {
        return chunk.to_string();
    }
    let s = r.url.replace_all(chunk, "\x1b[38;5;75;4m$0\x1b[0m");
    let s = r.ipv4.replace_all(&s, "\x1b[38;5;117m$0\x1b[0m");
    let s = r.error_kw.replace_all(&s, "\x1b[1;38;5;203m$0\x1b[0m");
    let s = r.warn_kw.replace_all(&s, "\x1b[1;38;5;221m$0\x1b[0m");
    let s = r.ok_kw.replace_all(&s, "\x1b[1;38;5;114m$0\x1b[0m");
    s.into_owned()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_osc7_cwd() {
        let mut p = TerminalPipeline::new(true);
        let res = p.process(b"\x1b]7;file://ubuntu/var/log/nginx\x07user@ubuntu:/var/log/nginx$ ");
        assert_eq!(res.detected_cwd.as_deref(), Some("/var/log/nginx"));
    }

    #[test]
    fn highlights_ip_and_errors_outside_tui() {
        let mut p = TerminalPipeline::new(true);
        let res = p.process(b"Connection error from 192.168.1.10\n");
        let s = String::from_utf8(res.bytes).unwrap();
        assert!(s.contains("\x1b[1;38;5;203merror\x1b[0m"));
        assert!(s.contains("\x1b[38;5;117m192.168.1.10\x1b[0m"));
    }

    #[test]
    fn pauses_highlight_in_alt_screen() {
        let mut p = TerminalPipeline::new(true);
        let _ = p.process(b"\x1b[?1049h");
        let res = p.process(b"error 10.0.0.1");
        assert_eq!(res.bytes, b"error 10.0.0.1");
    }
}
