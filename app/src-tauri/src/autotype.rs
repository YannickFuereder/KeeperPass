//! Auto-Type (SPEC §6.4): KeePass-style sequences, window matching, and typing with SendInput.
//!
//! Secrets are resolved by the caller just before typing, held as `Zeroizing` buffers, and
//! dropped (zeroed) right after. Typing stops at once if the target window loses the focus.

use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE,
};
use zeroize::Zeroizing;

pub const DEFAULT_SEQUENCE: &str = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
pub const SEQUENCE_FIELD: &str = "keeperpass:autotype";
pub const WINDOW_FIELD: &str = "keeperpass:autotype-window";

const KEY_DELAY: Duration = Duration::from_millis(4);

#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Mods {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
}

impl Mods {
    fn any(self) -> bool {
        self.shift || self.ctrl || self.alt
    }
}

/// Values an entry can supply.
#[derive(Debug, PartialEq)]
pub enum Field {
    Username,
    Password,
    Totp,
    Url,
    Title,
    Notes,
    Custom(String),
}

/// A parsed sequence element.
#[derive(Debug, PartialEq)]
pub enum Token {
    Text(String),
    Field(Field),
    Key { vk: u16, count: u32, mods: Mods },
    Char { ch: char, mods: Mods },
    Delay(u32),
    KeyDelay(u32),
    ClearField,
}

/// A resolved step, ready to type.
pub enum Act {
    Text(Zeroizing<String>),
    Key { vk: u16, count: u32, mods: Mods },
    Char { ch: char, mods: Mods },
    Delay(u32),
    KeyDelay(u32),
}

// ---------------------------------------------------------------------------------------------
// Parsing

pub fn parse(seq: &str) -> Result<Vec<Token>, String> {
    let mut out = Vec::new();
    let mut text = String::new();
    let mut mods = Mods::default();
    let chars: Vec<char> = seq.chars().collect();
    let mut i = 0;

    let flush = |text: &mut String, out: &mut Vec<Token>| {
        if !text.is_empty() {
            out.push(Token::Text(std::mem::take(text)));
        }
    };

    while i < chars.len() {
        let c = chars[i];
        match c {
            '+' => mods.shift = true,
            '^' => mods.ctrl = true,
            '%' => mods.alt = true,
            '~' => {
                flush(&mut text, &mut out);
                out.push(Token::Key { vk: VK_RETURN, count: 1, mods });
                mods = Mods::default();
            }
            '{' => {
                // "{{}" and "{}}" are the literal braces.
                let close = if chars.get(i + 1) == Some(&'}') && chars.get(i + 2) == Some(&'}') {
                    i + 2
                } else {
                    (i + 1..chars.len()).find(|&j| chars[j] == '}').ok_or("Missing '}' in the sequence.")?
                };
                let inner: String = chars[i + 1..close].iter().collect();
                i = close;
                let token = brace(&inner)?;
                match token {
                    Token::Text(t) if !mods.any() => text.push_str(&t),
                    Token::Text(t) => {
                        flush(&mut text, &mut out);
                        let ch = t.chars().next().unwrap_or(' ');
                        out.push(Token::Char { ch, mods });
                    }
                    Token::Key { vk, count, .. } => {
                        flush(&mut text, &mut out);
                        out.push(Token::Key { vk, count, mods });
                    }
                    other => {
                        flush(&mut text, &mut out);
                        out.push(other);
                    }
                }
                mods = Mods::default();
            }
            _ if mods.any() => {
                flush(&mut text, &mut out);
                out.push(Token::Char { ch: c, mods });
                mods = Mods::default();
            }
            _ => text.push(c),
        }
        i += 1;
    }
    flush(&mut text, &mut out);
    Ok(out)
}

fn brace(inner: &str) -> Result<Token, String> {
    if inner.chars().count() == 1 {
        // {+} {^} {%} {~} {{} {}} {(} {)} and any other single character: literal.
        return Ok(Token::Text(inner.to_string()));
    }
    if let Some(label) = inner.strip_prefix("S:").or_else(|| inner.strip_prefix("s:")) {
        return Ok(Token::Field(Field::Custom(label.to_string())));
    }

    let (name, arg) = match inner.split_once(|c: char| c == ' ' || c == '=') {
        Some((n, a)) => (n.to_ascii_uppercase(), Some(a.trim())),
        None => (inner.to_ascii_uppercase(), None),
    };
    let number = |a: Option<&str>| -> Result<u32, String> {
        a.ok_or(format!("{{{name}}} needs a number."))?
            .parse::<u32>()
            .map_err(|_| format!("Invalid number in {{{inner}}}."))
    };
    let count = arg.map(|a| a.parse::<u32>().map_err(|_| format!("Invalid count in {{{inner}}}."))).transpose()?.unwrap_or(1);

    Ok(match name.as_str() {
        "USERNAME" | "USER" | "LOGIN" => Token::Field(Field::Username),
        "PASSWORD" => Token::Field(Field::Password),
        "TOTP" | "OTP" => Token::Field(Field::Totp),
        "URL" => Token::Field(Field::Url),
        "TITLE" => Token::Field(Field::Title),
        "NOTES" => Token::Field(Field::Notes),
        "CLEARFIELD" => Token::ClearField,
        "DELAY" if inner.contains('=') => Token::KeyDelay(number(arg)?.min(1000)),
        "DELAY" => Token::Delay(number(arg)?.min(60_000)),
        "VKEY" => Token::Key { vk: number(arg)?.min(0xFE) as u16, count: 1, mods: Mods::default() },
        _ => match key_code(&name) {
            Some(vk) => Token::Key { vk, count: count.min(100), mods: Mods::default() },
            None => return Err(format!("Unknown placeholder {{{inner}}}.")),
        },
    })
}

fn key_code(name: &str) -> Option<u16> {
    Some(match name {
        "TAB" => VK_TAB,
        "ENTER" => VK_RETURN,
        "SPACE" => VK_SPACE,
        "BS" | "BKSP" | "BACKSPACE" => VK_BACK,
        "DEL" | "DELETE" => VK_DELETE,
        "INS" | "INSERT" => VK_INSERT,
        "HOME" => VK_HOME,
        "END" => VK_END,
        "PGUP" => VK_PRIOR,
        "PGDN" => VK_NEXT,
        "UP" => VK_UP,
        "DOWN" => VK_DOWN,
        "LEFT" => VK_LEFT,
        "RIGHT" => VK_RIGHT,
        "ESC" => VK_ESCAPE,
        "WIN" | "LWIN" => VK_LWIN,
        "RWIN" => VK_RWIN,
        "APPS" => VK_APPS,
        "CAPSLOCK" => VK_CAPITAL,
        "NUMLOCK" => VK_NUMLOCK,
        "PRTSC" => VK_SNAPSHOT,
        "BREAK" => VK_CANCEL,
        "ADD" => VK_ADD,
        "SUBTRACT" => VK_SUBTRACT,
        "MULTIPLY" => VK_MULTIPLY,
        "DIVIDE" => VK_DIVIDE,
        _ => {
            if let Some(n) = name.strip_prefix('F').and_then(|n| n.parse::<u16>().ok()) {
                if (1..=24).contains(&n) {
                    return Some(VK_F1 + n - 1);
                }
            }
            if let Some(n) = name.strip_prefix("NUMPAD").and_then(|n| n.parse::<u16>().ok()) {
                if n <= 9 {
                    return Some(VK_NUMPAD0 + n);
                }
            }
            return None;
        }
    })
}

// ---------------------------------------------------------------------------------------------
// Window matching

pub fn window_title(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; len as usize + 1];
        let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..n.max(0) as usize])
    }
}

pub fn foreground() -> HWND {
    unsafe { GetForegroundWindow() }
}

/// Entries from `vault.tree` that match a window title: explicit window patterns win; without
/// them, the URL host or the entry title contained in the window title counts.
pub fn matching_records(tree: &Value, title: &str) -> Vec<String> {
    let title_lc = title.to_lowercase();
    let Some(records) = tree["records"].as_array() else { return Vec::new() };
    let mut out = Vec::new();
    for r in records {
        let ty = r["type"].as_str().unwrap_or("");
        if ty == "file" || ty == "application" {
            continue;
        }
        let fields = r["fields"].as_array().map(|v| v.as_slice()).unwrap_or(&[]);
        let patterns: Vec<String> = fields
            .iter()
            .filter(|f| f["label"].as_str().is_some_and(|l| l.eq_ignore_ascii_case(WINDOW_FIELD)))
            .flat_map(|f| values(f))
            .flat_map(|v| v.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect::<Vec<_>>())
            .collect();

        let hit = if !patterns.is_empty() {
            patterns.iter().any(|p| pattern_matches(p, title))
        } else {
            let host_hit = fields
                .iter()
                .filter(|f| f["type"] == "url")
                .flat_map(|f| values(f))
                .filter_map(|u| host_of(&u))
                .any(|h| h.len() >= 4 && title_lc.contains(&h));
            let entry_title = r["title"].as_str().unwrap_or("").trim().to_lowercase();
            host_hit || (entry_title.chars().count() >= 3 && title_lc.contains(&entry_title))
        };
        if hit {
            if let Some(uid) = r["uid"].as_str() {
                out.push(uid.to_string());
            }
        }
    }
    out
}

fn values(field: &Value) -> Vec<String> {
    field["values"]
        .as_array()
        .map(|vs| vs.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    (!host.is_empty()).then_some(host)
}

/// `//regex//` (KeePass syntax) or a wildcard pattern with `*` and `?`, case-insensitive.
pub fn pattern_matches(pattern: &str, title: &str) -> bool {
    if pattern.len() > 4 && pattern.starts_with("//") && pattern.ends_with("//") {
        return regex::RegexBuilder::new(&pattern[2..pattern.len() - 2])
            .case_insensitive(true)
            .size_limit(1 << 16)
            .build()
            .map(|re| re.is_match(title))
            .unwrap_or(false);
    }
    glob(&pattern.to_lowercase().chars().collect::<Vec<_>>(), &title.to_lowercase().chars().collect::<Vec<_>>())
}

fn glob(p: &[char], s: &[char]) -> bool {
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ---------------------------------------------------------------------------------------------
// Typing

/// Brings `target` to the front and types `acts`. Fails if the focus moves away.
pub fn run(target: HWND, acts: &[Act]) -> Result<(), String> {
    wait_for_modifiers();
    unsafe {
        if IsIconic(target) != 0 {
            ShowWindow(target, SW_RESTORE);
        }
        SetForegroundWindow(target);
    }
    let deadline = Instant::now() + Duration::from_millis(1500);
    while foreground() != target {
        if Instant::now() > deadline {
            return Err("The target window could not be activated.".into());
        }
        sleep(Duration::from_millis(20));
    }
    sleep(Duration::from_millis(80));

    let mut delay = KEY_DELAY;
    for act in acts {
        if foreground() != target {
            return Err("Auto-Type stopped: the window lost the focus.".into());
        }
        match act {
            Act::Text(t) => {
                for ch in t.chars() {
                    if foreground() != target {
                        return Err("Auto-Type stopped: the window lost the focus.".into());
                    }
                    type_char(ch, delay);
                }
            }
            Act::Char { ch, mods } => with_mods(*mods, || type_char(*ch, delay)),
            Act::Key { vk, count, mods } => with_mods(*mods, || {
                for _ in 0..*count {
                    key(*vk, false);
                    key(*vk, true);
                    sleep(delay);
                }
            }),
            Act::Delay(ms) => sleep(Duration::from_millis(*ms as u64)),
            Act::KeyDelay(ms) => delay = Duration::from_millis(*ms as u64),
        }
    }
    Ok(())
}

/// The user may still hold Ctrl/Alt from the hotkey; typing then would trigger shortcuts.
fn wait_for_modifiers() {
    const MODS: [u16; 7] = [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN, VK_LCONTROL, VK_RCONTROL];
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let held: Vec<u16> = MODS.iter().copied().filter(|&vk| unsafe { GetAsyncKeyState(vk as i32) } < 0).collect();
        if held.is_empty() {
            return;
        }
        if Instant::now() > deadline {
            for vk in held {
                key(vk, true);
            }
            return;
        }
        sleep(Duration::from_millis(20));
    }
}

fn with_mods(mods: Mods, f: impl FnOnce()) {
    let list: Vec<u16> = [(mods.ctrl, VK_CONTROL), (mods.alt, VK_MENU), (mods.shift, VK_SHIFT)]
        .into_iter()
        .filter_map(|(on, vk)| on.then_some(vk))
        .collect();
    for &vk in &list {
        key(vk, false);
    }
    f();
    for &vk in list.iter().rev() {
        key(vk, true);
    }
}

fn type_char(ch: char, delay: Duration) {
    match ch {
        '\n' => {
            key(VK_RETURN, false);
            key(VK_RETURN, true);
        }
        '\r' => return,
        '\t' => {
            key(VK_TAB, false);
            key(VK_TAB, true);
        }
        _ => {
            let mut buf = [0u16; 2];
            for &unit in ch.encode_utf16(&mut buf).iter() {
                send(0, unit, KEYEVENTF_UNICODE);
                send(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP);
            }
            buf.fill(0);
        }
    }
    sleep(delay);
}

fn key(vk: u16, up: bool) {
    let extended = matches!(
        vk,
        VK_UP | VK_DOWN | VK_LEFT | VK_RIGHT | VK_HOME | VK_END | VK_PRIOR | VK_NEXT | VK_INSERT | VK_DELETE | VK_LWIN | VK_RWIN | VK_APPS | VK_DIVIDE
    );
    let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) } as u16;
    let mut flags = if up { KEYEVENTF_KEYUP } else { 0 };
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    send(vk, scan, flags);
}

fn send(vk: u16, scan: u16, flags: KEYBD_EVENT_FLAGS) {
    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT { wVk: vk, wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: 0 },
        },
    };
    unsafe {
        SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_sequence() {
        let t = parse(DEFAULT_SEQUENCE).unwrap();
        assert_eq!(
            t,
            vec![
                Token::Field(Field::Username),
                Token::Key { vk: VK_TAB, count: 1, mods: Mods::default() },
                Token::Field(Field::Password),
                Token::Key { vk: VK_RETURN, count: 1, mods: Mods::default() },
            ]
        );
    }

    #[test]
    fn parses_literals_modifiers_and_args() {
        let t = parse("a{+}b^v{TAB 2}{DELAY 100}{S:Domain}{{}~").unwrap();
        assert_eq!(t[0], Token::Text("a+b".into()));
        assert_eq!(t[1], Token::Char { ch: 'v', mods: Mods { ctrl: true, ..Mods::default() } });
        assert_eq!(t[2], Token::Key { vk: VK_TAB, count: 2, mods: Mods::default() });
        assert_eq!(t[3], Token::Delay(100));
        assert_eq!(t[4], Token::Field(Field::Custom("Domain".into())));
        assert_eq!(t[5], Token::Text("{".into()));
        assert_eq!(t[6], Token::Key { vk: VK_RETURN, count: 1, mods: Mods::default() });
        assert!(parse("{NOPE}").is_err());
        assert!(parse("{TAB").is_err());
    }

    #[test]
    fn matches_windows() {
        assert!(pattern_matches("*Remote Desktop*", "server01 - Remote Desktop Connection"));
        assert!(pattern_matches("//^Login - .*$//", "login - Example"));
        assert!(!pattern_matches("Login*", "Logout"));
        assert_eq!(host_of("https://www.example.com:8443/path").as_deref(), Some("example.com"));

        let tree = serde_json::json!({ "records": [
            { "uid": "a", "type": "login", "title": "GitHub", "fields": [] },
            { "uid": "b", "type": "login", "title": "x", "fields": [{ "type": "url", "values": ["https://portal.example.org/login"] }] },
            { "uid": "c", "type": "login", "title": "GitHub", "fields": [{ "type": "text", "label": WINDOW_FIELD, "values": ["Only this*"] }] },
        ]});
        assert_eq!(matching_records(&tree, "Sign in to GitHub - Edge"), vec!["a".to_string()]);
        assert_eq!(matching_records(&tree, "portal.example.org - Chrome"), vec!["b".to_string()]);
        assert_eq!(matching_records(&tree, "Only this window"), vec!["c".to_string()]);
    }
}
