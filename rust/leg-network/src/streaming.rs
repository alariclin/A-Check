//! Streaming unlock probes aligned with baseline acheck.py (pre-Rust baseline) test_*:
//! five states incl. Unknown; challenge/truncated/429/5xx/3xx residue and
//! foreign final hosts are Unknown; lock phrases count only in visible
//! text or title/h1 structure, not script/JSON mentions.
use crate::transport::{Family, HttpRequest, Transport};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlock {
    Unlocked,
    Reachable,
    Blocked,
    Failed,
    Unknown,
}
impl Unlock {
    pub fn key(&self) -> &'static str {
        match self {
            Unlock::Unlocked => "unlocked",
            Unlock::Reachable => "reachable",
            Unlock::Blocked => "blocked",
            Unlock::Failed => "failed",
            Unlock::Unknown => "unknown",
        }
    }
}
#[derive(Debug, Clone)]
pub struct Service {
    pub key: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub url2: Option<&'static str>,
    pub reachable_only: bool,
    pub unlock_host: &'static str,
}
macro_rules! svc {
    ($k:expr,$n:expr,$u:expr,$r:expr,$h:expr) => {
        Service {
            key: $k,
            name: $n,
            url: $u,
            url2: None,
            reachable_only: $r,
            unlock_host: $h,
        }
    };
}
pub const SERVICES: &[Service] = &[
    svc!(
        "tiktok",
        "TikTok",
        "https://www.tiktok.com/",
        false,
        "www.tiktok.com"
    ),
    svc!(
        "disney",
        "Disney+",
        "https://www.disneyplus.com/",
        false,
        "www.disneyplus.com"
    ),
    Service {
        key: "netflix",
        name: "Netflix",
        url: "https://www.netflix.com/title/70143836",
        url2: Some("https://www.netflix.com/title/80018499"),
        reachable_only: false,
        unlock_host: "www.netflix.com",
    },
    svc!(
        "youtube",
        "YouTube",
        "https://www.youtube.com/premium",
        false,
        "www.youtube.com"
    ),
    svc!(
        "primevideo",
        "AmazonPV",
        "https://www.primevideo.com/",
        true,
        ""
    ),
    svc!(
        "reddit",
        "Reddit",
        "https://www.reddit.com/",
        false,
        "www.reddit.com"
    ),
    Service {
        key: "chatgpt",
        name: "ChatGPT",
        url: "https://chatgpt.com/cdn-cgi/trace",
        url2: Some("https://api.openai.com/v1/models"),
        reachable_only: false,
        unlock_host: "chatgpt.com",
    },
    svc!(
        "gemini",
        "Gemini",
        "https://gemini.google.com/app",
        false,
        "gemini.google.com"
    ),
    svc!(
        "claude",
        "Claude",
        "https://claude.ai/login",
        false,
        "claude.ai"
    ),
    svc!("grok", "Grok", "https://grok.com/", false, "grok.com"),
    svc!(
        "instagram",
        "Instagram",
        "https://www.instagram.com/",
        false,
        "www.instagram.com"
    ),
    svc!(
        "facebook",
        "Facebook",
        "https://www.facebook.com/",
        false,
        "www.facebook.com"
    ),
    svc!("x", "X", "https://x.com/", false, "x.com"),
    svc!("line", "Line", "https://www.line.me/", true, ""),
    svc!(
        "whatsapp",
        "WhatsApp",
        "https://www.whatsapp.com/",
        false,
        "www.whatsapp.com"
    ),
    svc!(
        "github",
        "GitHub",
        "https://github.com/",
        false,
        "github.com"
    ),
    svc!(
        "deepseek",
        "DeepSeek",
        "https://www.deepseek.com/",
        true,
        ""
    ),
    svc!("appletv", "AppleTV+", "https://tv.apple.com/", true, ""),
];
#[derive(Debug, Clone)]
pub struct Probe {
    pub status: Option<u16>,
    pub final_url: String,
    pub body: String,
    pub complete: bool,
    pub headers: Vec<(String, String)>,
    /// SUPP-07: transport refused the redirect chain itself
    /// (missing Location, cross-scheme, >5 hops, SSRF-refused
    /// target). That is a policy verdict on an answering server,
    /// not a network failure: classify Unknown, never Failed.
    pub redirect_rejected: bool,
}
impl Probe {
    pub fn failed() -> Self {
        Probe {
            status: None,
            final_url: String::new(),
            body: String::new(),
            complete: false,
            headers: vec![],
            redirect_rejected: false,
        }
    }
}
/// Redirect-policy refusal texts from the transports (integration
/// reqwest leg + leg-network residue). Network failures (timeout,
/// connect, DNS, TLS) deliberately do not match: they stay Failed.
pub fn is_redirect_policy_error(err: &str) -> bool {
    err.contains("redirect without Location")
        || err.contains("too many redirects")
        || err.contains("bad redirect location")
        || err.contains("cross-scheme redirect")
        || err.contains("redirect not followed")
        // H5: reqwest wraps resolver refusals inside its error
        // chain ("error sending request ...: refusing non-public
        // address ..."), so starts_with never matched in
        // production and policy refusals classified Failed.
        || err.contains("refusing non-public address")
        || err.contains("refusing scheme")
        || err.contains("refusing cross-origin redirect via proxy")
}
#[derive(Debug, Clone)]
pub struct StreamResult {
    pub key: String,
    pub name: String,
    pub status: Unlock,
    pub region: String,
    pub unlock_type: Option<String>,
}

fn strip_hidden_html(body: &str) -> String {
    let lower = body.to_ascii_lowercase();
    let mut out = String::with_capacity(body.len());
    let mut pos = 0usize;
    // Tag-name boundary: <script-widget> is a custom element, not
    // a script; a "<script>" inside another tag's quoted attribute
    // is not an element either. Scan tag by tag (quote-aware via
    // find_tag_end), dropping only real script/style/comment spans.
    let boundary = |at: usize, tok: &str| -> bool {
        lower[at + tok.len()..]
            .chars()
            .next()
            .map(|c| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(true)
    };
    while pos < body.len() {
        let Some(rel) = lower[pos..].find('<') else {
            out.push_str(&body[pos..]);
            break;
        };
        let at = pos + rel;
        let tok = ["<!--", "<script", "<style"]
            .into_iter()
            .find(|t| lower[at..].starts_with(t) && (*t == "<!--" || boundary(at, t)));
        let Some(tok) = tok else {
            // Ordinary tag (or bare '<'): copy through its
            // quote-aware end so attribute text is never scanned
            // for hidden-element openers; visible_text strips it.
            let next_ok = lower[at + 1..]
                .chars()
                .next()
                .map(|c| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
                .unwrap_or(false);
            if next_ok {
                match find_tag_end(&lower, at + 1) {
                    Some(gt) => {
                        out.push_str(&body[pos..=gt]);
                        pos = gt + 1;
                        continue;
                    }
                    None => {
                        out.push_str(&body[pos..]);
                        break;
                    }
                }
            }
            out.push_str(&body[pos..=at]);
            pos = at + 1;
            continue;
        };
        out.push_str(&body[pos..at]);
        if tok == "<!--" {
            match lower[at + 4..].find("-->") {
                Some(e) => pos = at + 4 + e + 3,
                None => break,
            }
        } else {
            let close = if tok == "<script" {
                "</script"
            } else {
                "</style"
            };
            let Some(open_end) = find_tag_end(&lower, at + tok.len()) else {
                break;
            };
            // Close tag needs the same name boundary
            // (</script-widget> does not close a script).
            let mut search = open_end;
            let mut closed = None;
            while let Some(c) = lower[search..].find(close) {
                let cpos = search + c;
                if boundary(cpos, close) {
                    closed = Some(cpos);
                    break;
                }
                search = cpos + close.len();
            }
            match closed {
                Some(cpos) => match lower[cpos..].find('>') {
                    Some(g) => pos = cpos + g + 1,
                    None => break,
                },
                None => break,
            }
        }
    }
    out
}
fn strip_tags_linear(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    loop {
        match rest.find('<') {
            None => {
                out.push_str(rest);
                break;
            }
            Some(lt) => {
                out.push_str(&rest[..lt]);
                match find_tag_end(rest, lt + 1) {
                    Some(gt) => {
                        out.push(' ');
                        rest = &rest[gt + 1..];
                    }
                    None => {
                        out.push_str(&rest[lt..]);
                        break;
                    }
                }
            }
        }
    }
    out
}
pub(crate) fn unescape_basic(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        let mut win = tail.len().min(12);
        while win > 0 && !tail.is_char_boundary(win) {
            win -= 1;
        }
        let Some(semi) = tail[..win].find(';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..semi];
        let dec: Option<String> = match ent {
            "nbsp" => Some(" ".into()),
            "amp" => Some("&".into()),
            "lt" => Some("<".into()),
            "gt" => Some(">".into()),
            "quot" => Some("\"".into()),
            "apos" | "#39" => Some("'".into()),
            _ => {
                let num = if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X"))
                {
                    // from_str_radix/parse accept a leading '+':
                    // "&#x+41;" is not an entity.
                    if !h.is_empty() && h.bytes().all(|c| c.is_ascii_hexdigit()) {
                        u32::from_str_radix(h, 16).ok()
                    } else {
                        None
                    }
                } else if let Some(d) = ent.strip_prefix('#') {
                    if !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) {
                        d.parse::<u32>().ok()
                    } else {
                        None
                    }
                } else {
                    None
                };
                num.and_then(char::from_u32).map(|c| c.to_string())
            }
        };
        match dec {
            Some(s) => {
                out.push_str(&s);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}
pub fn visible_text(body: &str) -> String {
    unescape_basic(&strip_tags_linear(&strip_hidden_html(body)))
        .replace('\u{a0}', " ")
        .to_lowercase()
}
const STRONG: &[&str] = &[
    "just a moment",
    "cf-chl",
    "cf_chl",
    "challenge-platform",
    "enable javascript and cookies to continue",
];
const WEAK: &[&str] = &["captcha", "turnstile"];
pub fn headers_is_challenge(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("cf-mitigated")
            && v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("challenge"))
    })
}
/// L-3: single-pass span removal. The old replace_range loop
/// memmoved the tail per span (20k comments / 160KB = 114ms,
/// quadratic). Unterminated span truncates, as before.
fn strip_spans(s: &str, open: &str, close: &str, replacement: &str) -> String {
    if !s.contains(open) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find(open) {
        out.push_str(&rest[..start]);
        let tail = &rest[start + open.len()..];
        match tail.find(close) {
            Some(end) => {
                out.push_str(replacement);
                rest = &tail[end + close.len()..];
            }
            None => return out,
        }
    }
    out.push_str(rest);
    out
}
/// Tag-name boundary after `<name` / `</name`: whitespace, '>' or
/// '/' (custom elements like <title-foo>/<templatex> excluded).
fn tag_boundary(bl: &str, after: usize) -> bool {
    bl[after..]
        .chars()
        .next()
        .map(|c| c.is_ascii_whitespace() || c == '>' || c == '/')
        .unwrap_or(true)
}
/// Remove real <template>...</template> spans (one space each),
/// skipping ordinary tags quote-aware so attribute text is never
/// mistaken for a template element. Unterminated span truncates.
fn strip_template_spans(vis: &str) -> String {
    let mut out = String::with_capacity(vis.len());
    let mut pos = 0usize;
    while pos < vis.len() {
        let Some(rel) = vis[pos..].find('<') else {
            out.push_str(&vis[pos..]);
            break;
        };
        let at = pos + rel;
        if vis[at..].starts_with("<template") && tag_boundary(vis, at + 9) {
            out.push_str(&vis[pos..at]);
            out.push(' ');
            // find bounded close tag
            let mut search = at + 9;
            let mut closed = None;
            while let Some(c) = vis[search..].find("</template") {
                let cpos = search + c;
                if tag_boundary(vis, cpos + 10) {
                    closed = Some(cpos);
                    break;
                }
                search = cpos + 10;
            }
            match closed.and_then(|cpos| vis[cpos..].find('>').map(|g| cpos + g + 1)) {
                Some(end) => pos = end,
                None => return out,
            }
            continue;
        }
        // Ordinary tag: copy through its quote-aware end.
        let next_ok = vis[at + 1..]
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
            .unwrap_or(false);
        if next_ok {
            match find_tag_end(vis, at + 1) {
                Some(gt) => {
                    out.push_str(&vis[pos..=gt]);
                    pos = gt + 1;
                    continue;
                }
                None => {
                    out.push_str(&vis[pos..]);
                    break;
                }
            }
        }
        out.push_str(&vis[pos..=at]);
        pos = at + 1;
    }
    out
}
pub fn body_is_challenge(body: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    let bl = strip_spans(&body.to_lowercase(), "<!--", "-->", "");
    if STRONG.iter().any(|m| bl.contains(m)) {
        return true;
    }
    let weak: Vec<&str> = WEAK.iter().copied().filter(|m| bl.contains(m)).collect();
    if weak.is_empty() {
        return false;
    }
    if weak.len() >= 2 {
        return true;
    }
    // Template spans become one space; the close tag runs to '>'.
    // M5: <templatex> is a custom element, not a template, and a
    // "<template>" inside another tag's quoted attribute is not an
    // element either — scan tag by tag (quote-aware), like
    // strip_hidden_html, instead of bare substring search.
    let vis = strip_hidden_html(&bl);
    let out = strip_template_spans(&vis);
    out.contains(weak[0])
}
pub fn is_challenge(status: Option<u16>, body: &str, headers: &[(String, String)]) -> bool {
    if headers_is_challenge(headers) {
        return true;
    }
    matches!(status, Some(400) | Some(403) | Some(429) | Some(503)) && body_is_challenge(body)
}
fn fallthrough(status: Option<u16>) -> Option<Unlock> {
    match status {
        None => Some(Unlock::Failed),
        Some(429) => Some(Unlock::Unknown),
        Some(c) if (300..=399).contains(&c) || (500..=599).contains(&c) => Some(Unlock::Unknown),
        _ => None,
    }
}
fn find_tag_end(bl: &str, start: usize) -> Option<usize> {
    let b = bl.as_bytes();
    let mut q: Option<u8> = None;
    let mut i = start;
    while i < b.len() {
        let ch = b[i];
        match q {
            None => {
                if ch == b'\'' || ch == b'"' {
                    q = Some(ch);
                } else if ch == b'>' {
                    return Some(i);
                }
            }
            Some(qq) => {
                if ch == qq {
                    q = None;
                }
            }
        }
        i += 1;
    }
    bl[start..].find('>').map(|g| start + g)
}
const BREAK_TAGS: &[&str] = &[
    "br",
    "p",
    "div",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "li",
    "ul",
    "ol",
    "tr",
    "td",
    "th",
    "table",
    "hr",
    "section",
    "article",
    "header",
    "footer",
    "blockquote",
    "pre",
    "dl",
    "dt",
    "dd",
    "figure",
    "figcaption",
];
fn strip_title_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    loop {
        match rest.find('<') {
            None => {
                out.push_str(rest);
                break;
            }
            Some(lt) => {
                out.push_str(&rest[..lt]);
                match find_tag_end(rest, lt + 1) {
                    Some(gt) => {
                        let inner = rest[lt + 1..gt].trim().trim_start_matches('/');
                        let name = inner
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .trim_end_matches('/')
                            .to_ascii_lowercase();
                        if BREAK_TAGS.contains(&name.as_str()) {
                            out.push(' ');
                        }
                        rest = &rest[gt + 1..];
                    }
                    None => break,
                }
            }
        }
    }
    out
}
/// OPT (Neon v4.17.10): one strip_hidden_html + one lowercase +
/// title/h1 extraction per page, shared by every phrase check.
/// Disney previously re-stripped the whole body per phrase
/// (15 phrases x title+h1 = 31 strips); now 1.
struct VisiblePage {
    title: Vec<String>,
    h1: Vec<String>,
}
impl VisiblePage {
    fn new(body: &str) -> Self {
        Self::from_clean(strip_hidden_html(body))
    }
    fn from_clean(clean: String) -> Self {
        let bl = clean.to_lowercase();
        VisiblePage {
            title: title_texts_lower(&bl, "title"),
            h1: title_texts_lower(&bl, "h1"),
        }
    }
    fn title_or_h1_contains(&self, phrase: &str) -> bool {
        self.title
            .iter()
            .chain(self.h1.iter())
            .any(|t| t.contains(phrase))
    }
}
fn title_texts(body: &str, tag: &str) -> Vec<String> {
    let clean = strip_hidden_html(body);
    title_texts_lower(&clean.to_lowercase(), tag)
}
/// `bl` is strip_hidden_html output, lowercased. M5: tag-name
/// boundary (whitespace/'>'/'/' — <title-foo> is not a title) and
/// quoted-attribute awareness (a "<title>" inside another tag's
/// attribute value is not an element): scan tag by tag.
fn title_texts_lower(bl: &str, tag: &str) -> Vec<String> {
    let open_tag = format!("<{tag}");
    let close_tag = format!("</{tag}");
    let mut out = vec![];
    let mut pos = 0usize;
    while pos < bl.len() {
        let Some(rel) = bl[pos..].find('<') else {
            break;
        };
        let at = pos + rel;
        if !(bl[at..].starts_with(&open_tag) && tag_boundary(bl, at + open_tag.len())) {
            // Ordinary tag (or bare '<'): skip quote-aware so a
            // "<title>" in an attribute value never matches.
            let next_ok = bl[at + 1..]
                .chars()
                .next()
                .map(|c| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
                .unwrap_or(false);
            if next_ok {
                match find_tag_end(bl, at + 1) {
                    Some(gt) => {
                        pos = gt + 1;
                        continue;
                    }
                    None => break,
                }
            }
            pos = at + 1;
            continue;
        }
        let after = at + open_tag.len();
        let Some(gt) = find_tag_end(bl, after) else {
            break;
        };
        // Close tag may carry whitespace: </h1 >
        let mut close = None;
        let mut scan = gt + 1;
        while let Some(crel) = bl[scan..].find(&close_tag) {
            let c = scan + crel;
            let rest = &bl[c + close_tag.len()..];
            let ws = rest.len() - rest.trim_start().len();
            if rest[ws..].starts_with('>') {
                close = Some((c, c + close_tag.len() + ws + 1));
                break;
            }
            scan = c + close_tag.len();
        }
        let Some((close, close_end)) = close else {
            break;
        };
        let text = unescape_basic(&strip_title_tags(&bl[gt + 1..close])).replace('\u{a0}', " ");
        out.push(text.split_whitespace().collect::<Vec<_>>().join(" "));
        pos = close_end;
    }
    out
}
pub fn title_or_h1_contains(body: &str, phrase: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    VisiblePage::new(body).title_or_h1_contains(phrase)
}
fn denied_error_page(body: &str) -> bool {
    let b = strip_hidden_html(body);
    if title_texts(&b, "title")
        .iter()
        .any(|t| t.starts_with("access denied"))
    {
        return true;
    }
    b.len() < 16384 && title_or_h1_contains(&b, "access denied")
}
fn url_path(url: &str) -> String {
    let a = url.split("://").nth(1).unwrap_or(url);
    let ps = a.find('/').unwrap_or(a.len());
    let rest = &a[ps..];
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    rest[..end].to_string()
}
fn url_host(url: &str) -> String {
    let a = url.split("://").nth(1).unwrap_or(url);
    let auth = a.split(['/', '?', '#']).next().unwrap_or("");
    let auth = auth.rsplit('@').next().unwrap_or(auth);
    let host = if let Some(r) = auth.strip_prefix('[') {
        r.split(']').next().unwrap_or("")
    } else {
        auth.split(':').next().unwrap_or("")
    };
    host.to_ascii_lowercase()
}
pub fn final_host_ok(final_url: &str, allowed: &[&str]) -> bool {
    let mut host = url_host(final_url);
    if host.is_empty() {
        return false;
    }
    if host.ends_with('.') {
        host.pop();
    }
    allowed
        .iter()
        .any(|a| host == *a || host.ends_with(&format!(".{a}")))
}
fn path_contains(url: &str, needle: &str) -> bool {
    url_path(url).to_ascii_lowercase().contains(needle)
}
fn netflix_region_from_url(final_url: &str) -> String {
    if !final_host_ok(final_url, &["netflix.com"]) {
        return String::new();
    }
    let path = url_path(final_url);
    let Some(seg) = path.split('/').find(|s| !s.is_empty()) else {
        return String::new();
    };
    let seg = seg.to_ascii_lowercase();
    let valid = |c: &str| {
        c.len() == 2
            && c.bytes().all(|b| b.is_ascii_alphabetic())
            && acheck_leg_scoring::tables::geo_cc_ok(&c.to_ascii_uppercase())
    };
    if seg.contains('-') {
        let p: Vec<&str> = seg.split('-').collect();
        if p.len() == 3 {
            if p[0].len() == 2
                && p[0].bytes().all(|b| b.is_ascii_alphabetic())
                && p[1].len() == 4
                && p[1].bytes().all(|b| b.is_ascii_alphabetic())
                && valid(p[2])
            {
                return p[2].to_ascii_uppercase();
            }
            return String::new();
        }
        if p.len() == 2 && p[0].len() == 2 && p[1].len() == 2 {
            if valid(p[0]) && !valid(p[1]) {
                return p[0].to_ascii_uppercase();
            }
            if valid(p[1]) {
                return p[1].to_ascii_uppercase();
            }
        }
        return String::new();
    }
    if valid(&seg) {
        seg.to_ascii_uppercase()
    } else {
        String::new()
    }
}
fn scoped_object_text(body: &str, scope: &str) -> String {
    let needle = format!("\"{scope}\"");
    let mut search = 0usize;
    loop {
        let Some(rel) = body[search..].find(&needle) else {
            return String::new();
        };
        let at = search + rel + needle.len();
        let rest = body[at..].trim_start();
        if let Some(after) = rest.strip_prefix(':') {
            let after = after.trim_start();
            if after.starts_with('{') {
                let start = body.len() - after.len();
                let bytes = body.as_bytes();
                let (mut depth, mut in_str, mut esc) = (0i32, None::<u8>, false);
                let mut i = start;
                while i < bytes.len() {
                    let ch = bytes[i];
                    if let Some(q) = in_str {
                        if esc {
                            esc = false;
                        } else if ch == b'\\' {
                            esc = true;
                        } else if ch == q {
                            in_str = None;
                        }
                    } else if ch == b'"' || ch == b'\'' {
                        in_str = Some(ch);
                    } else if ch == b'{' {
                        depth += 1;
                    } else if ch == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            return body[start..=i].to_string();
                        }
                    }
                    i += 1;
                }
                return String::new();
            }
        }
        search = at;
    }
}
fn field_in(text: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let mut search = 0usize;
    while let Some(rel) = text[search..].find(&needle) {
        let at = search + rel + needle.len();
        let rest = text[at..].trim_start();
        if let Some(after) = rest.strip_prefix(':') {
            let after = after.trim_start();
            if let Some(v) = after.strip_prefix('"') {
                if v.len() >= 3
                    && v.as_bytes()[2] == b'"'
                    && v[..2].bytes().all(|b| b.is_ascii_alphabetic())
                {
                    let cc = v[..2].to_ascii_uppercase();
                    if acheck_leg_scoring::tables::geo_cc_ok(&cc) {
                        return Some(cc);
                    }
                }
            }
        }
        search = at;
    }
    None
}
pub fn scoped_json_field(body: &str, fields: &[&str], extra: &[&str]) -> String {
    if body.is_empty() {
        return String::new();
    }
    for scope in ["viewer", "currentUser", "profile", "account", "user"]
        .iter()
        .chain(extra.iter())
    {
        let obj = scoped_object_text(body, scope);
        if !obj.is_empty() {
            for f in fields {
                if let Some(v) = field_in(&obj, f) {
                    return v;
                }
            }
        }
    }
    for f in fields {
        if let Some(v) = field_in(body, f) {
            return v;
        }
    }
    String::new()
}

// ---------- per-service classification (baseline test_*) ----------
fn region_tag(code: &str) -> String {
    if code.is_empty() {
        String::new()
    } else {
        format!("[{code}]")
    }
}
fn disney_url_blocked(final_url: &str) -> bool {
    let path = url_path(final_url);
    let segs: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(pct_decode_lower)
        .collect();
    if segs.last().map(|s| s.as_str()) != Some("unavailable") {
        return false;
    }
    segs[..segs.len() - 1].iter().all(|s| {
        let p: Vec<&str> = s.split('-').collect();
        let lang = p[0].len() == 2 && p[0].bytes().all(|b| b.is_ascii_lowercase());
        if !lang {
            return false;
        }
        match p.len() {
            1 => true,
            2 => {
                (p[1].len() == 4 && p[1].bytes().all(|b| b.is_ascii_lowercase()))
                    || (p[1].len() == 2 && p[1].bytes().all(|b| b.is_ascii_lowercase()))
                    || (p[1].len() == 3 && p[1].bytes().all(|b| b.is_ascii_digit()))
            }
            3 => {
                p[1].len() == 4
                    && p[1].bytes().all(|b| b.is_ascii_lowercase())
                    && ((p[2].len() == 2 && p[2].bytes().all(|b| b.is_ascii_lowercase()))
                        || (p[2].len() == 3 && p[2].bytes().all(|b| b.is_ascii_digit())))
            }
            _ => false,
        }
    })
}
fn pct_decode_lower(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
            // from_str_radix accepts a leading '+': "%+a" is not
            // percent-encoding and must stay literal.
            if hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_lowercase()
}
const DISNEY_PHRASES: &[&str] = &[
    "not available in your region",
    "not available in your country",
    "in deiner region nicht verfügbar",
    "in ihrer region nicht verfügbar",
    "in deinem land nicht verfügbar",
    "pas disponible dans votre région",
    "pas disponible dans votre pays",
    "n'est pas disponible dans votre région",
    "no está disponible en tu región",
    "no disponible en tu región",
    "no está disponible en tu país",
    "não está disponível na sua região",
    "não disponível na sua região",
    "non è disponibile nella tua regione",
    "non disponibile nella tua regione",
];
fn disney_head_blocked(body: &str) -> bool {
    let b = strip_hidden_html(body);
    let head: String = b.chars().take(8192).collect();
    let hay = visible_text(&head);
    if DISNEY_PHRASES.iter().any(|p| hay.contains(p)) {
        return true;
    }
    // One VisiblePage for all phrases (was one full strip per
    // phrase per tag: 31x).
    let page = VisiblePage::from_clean(b);
    DISNEY_PHRASES.iter().any(|p| page.title_or_h1_contains(p))
}
fn netflix_unavailable(final_url: &str, body: &str) -> bool {
    path_contains(final_url, "nsfw") || title_or_h1_contains(body, "not available")
}
fn chatgpt_loc(body: &str) -> Option<String> {
    if !body.contains("loc=") {
        return None;
    }
    let mut vals = vec![];
    for ln in body.lines() {
        let ln = ln.trim();
        if let Some((k, v)) = ln.split_once('=') {
            if k.trim() == "loc" {
                vals.push(v.trim().to_string());
            }
        }
    }
    if vals.len() != 1 {
        return None;
    }
    let v = &vals[0];
    // ZZ/XX placeholders are not countries: no [ZZ] tag, no
    // second probe burned on a non-answer.
    if v.len() == 2
        && v.bytes().all(|b| b.is_ascii_uppercase())
        && acheck_leg_scoring::tables::geo_cc_ok(v)
    {
        Some(v.clone())
    } else {
        None
    }
}
fn word_present(hay: &str, word: &str) -> Vec<(usize, usize)> {
    let mut out = vec![];
    let mut search = 0usize;
    while let Some(rel) = hay[search..].find(word) {
        let s = search + rel;
        let e = s + word.len();
        let before_ok = s == 0
            || !hay.as_bytes()[s - 1].is_ascii_alphanumeric() && hay.as_bytes()[s - 1] != b'_';
        let after_ok = e >= hay.len()
            || !hay.as_bytes()[e].is_ascii_alphanumeric() && hay.as_bytes()[e] != b'_';
        if before_ok && after_ok {
            out.push((s, e));
        }
        // Advance by one char, not one byte: a multibyte needle
        // would otherwise slice inside a char and panic.
        search = s + hay[s..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    out
}
fn falsy_spans(low: &str, key: &str) -> Vec<(usize, usize)> {
    let needle = format!("\"{key}\"");
    let mut out = vec![];
    let mut search = 0usize;
    while let Some(rel) = low[search..].find(&needle) {
        let s = search + rel;
        let at = s + needle.len();
        let rest = low[at..].trim_start();
        if let Some(after) = rest.strip_prefix(':') {
            let after = after.trim_start();
            let val_end = after
                .find(|c: char| c.is_whitespace() || c == ',' || c == '}')
                .unwrap_or(after.len());
            let val = after[..val_end].trim_matches('"');
            if ["false", "0", "null", ""].contains(&val) {
                out.push((s, low.len() - after.len() + val_end));
            }
        }
        search = at;
    }
    out
}
fn yes_outside(spans: &[(usize, usize)], matches: &[(usize, usize)]) -> bool {
    // Both lists are sorted by start: two-pointer merge instead
    // of O(matches x spans) on attacker-controlled bodies.
    let mut i = 0usize;
    for &(s, e) in matches {
        while i < spans.len() && spans[i].1 <= s {
            i += 1;
        }
        let inside = i < spans.len() && spans[i].0 < e && s < spans[i].1;
        if !inside {
            return true;
        }
    }
    false
}
fn chatgpt_api_blocked_evidence(body: &str) -> bool {
    // error.code exact set / error.message word evidence (JSON first)
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(err) = v.get("error").and_then(|e| e.as_object()) {
            let code = err
                .get("code")
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if code == "unsupported_country" || code == "unsupported_country_region_territory" {
                return true;
            }
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("")
                .to_lowercase();
            if !word_present(&msg, "blocked").is_empty()
                || !word_present(&msg, "unsupported_country").is_empty()
            {
                return true;
            }
        }
    }
    let low = body.to_lowercase();
    let blocked_yes = yes_outside(
        &falsy_spans(&low, "blocked"),
        &word_present(&low, "blocked"),
    );
    // unsupported_country with optional _suffix segments, word-bounded
    let mut unsup_matches = vec![];
    for (s, _) in word_present(&low, "unsupported_country") {
        let mut e = s + "unsupported_country".len();
        loop {
            if low[e..].starts_with('_') {
                let seg: usize = low[e + 1..]
                    .chars()
                    .take_while(|c| c.is_ascii_lowercase())
                    .map(|c| c.len_utf8())
                    .sum();
                if seg > 0 {
                    e += 1 + seg;
                    continue;
                }
            }
            break;
        }
        unsup_matches.push((s, e));
    }
    // word_present required boundary after base; suffix form has '_' there,
    // so also scan raw occurrences for the suffix form.
    {
        let mut search = 0usize;
        while let Some(rel) = low[search..].find("unsupported_country_") {
            let s = search + rel;
            let before_ok = s == 0
                || !low.as_bytes()[s - 1].is_ascii_alphanumeric() && low.as_bytes()[s - 1] != b'_';
            if before_ok {
                unsup_matches.push((s, s + 20));
            }
            search = s + 1;
        }
    }
    unsup_matches.sort_unstable();
    unsup_matches.dedup();
    let unsup_yes = yes_outside(&falsy_spans(&low, "unsupported_country"), &unsup_matches);
    blocked_yes || unsup_yes
}

/// Whether a second probe is needed (Netflix title2 / ChatGPT api).
pub fn needs_second(svc: &Service, p: &Probe) -> bool {
    // A foreign final host (portal/intercept) is not the
    // service's answer; do not spend the second probe on it
    // (classify() already gates the verdict the same way).
    if !p.final_url.is_empty() && !final_host_allowed(svc, &p.final_url) {
        return false;
    }
    match svc.key {
        "netflix" => {
            if p.status.is_none() || is_challenge(p.status, &p.body, &p.headers) {
                return false;
            }
            if p.status == Some(200) && body_is_challenge(&p.body) {
                return false;
            }
            if p.status == Some(200) && !p.complete && !path_contains(&p.final_url, "nsfw") {
                return false;
            }
            if p.status == Some(200) && !netflix_unavailable(&p.final_url, &p.body) {
                return false;
            }
            if matches!(p.status,Some(c) if (300..=399).contains(&c))
                && path_contains(&p.final_url, "nsfw")
            {
                return true;
            }
            fallthrough(p.status).is_none()
        }
        "chatgpt" => {
            if is_challenge(p.status, &p.body, &p.headers) || p.status.is_none() {
                return false;
            }
            if p.status != Some(200) || !p.complete {
                return false;
            }
            match chatgpt_loc(&p.body) {
                Some(loc) => {
                    !["CN", "HK", "MO", "RU", "IR", "KP", "SY", "CU", "BY"].contains(&loc.as_str())
                }
                None => false,
            }
        }
        _ => false,
    }
}

fn reddit_blocked(body: &str) -> bool {
    // Word-boundary "blocked" in title/h1 after removing negated spans
    // (not/never/n't blocked), so "unblocked" and "not blocked" do not
    // count, while a separate real "blocked" still does.
    for text in title_texts(body, "title")
        .into_iter()
        .chain(title_texts(body, "h1"))
    {
        let mut t = format!(" {} ", text.to_lowercase());
        // Linear scan per pattern (find+replace_range in a loop
        // is O(n^2) on a title full of " not blocked "). The
        // trailing space is shared with the next negation
        // ("not blocked not blocked"), so resume one byte before
        // the match end; plain str::replace would leave the
        // second "blocked" standing.
        for neg in [" not blocked ", " never blocked ", "n't blocked "] {
            let mut out = String::with_capacity(t.len());
            let mut rest = t.as_str();
            while let Some(i) = rest.find(neg) {
                out.push_str(&rest[..i]);
                out.push(' ');
                rest = &rest[i + neg.len() - 1..];
            }
            out.push_str(rest);
            t = out;
        }
        if !word_present(&t, "blocked").is_empty() {
            return true;
        }
    }
    false
}
/// Final-host allowlist per service: the service's own domain plus
/// its own identity provider where a sign-in redirect is the normal
/// unlocked outcome. A 200 from any other host (captive portal, ISP
/// intercept, consent wall on a foreign domain) is Unknown, never
/// Unlocked/Blocked — the body is not the service's answer.
fn allowed_final_hosts(key: &str) -> &'static [&'static str] {
    match key {
        "tiktok" => &["tiktok.com"],
        "disney" => &["disneyplus.com"],
        "netflix" => &["netflix.com"],
        "youtube" => &["youtube.com", "accounts.google.com", "consent.google.com"],
        "chatgpt" => &["chatgpt.com"],
        "gemini" => &["gemini.google.com", "accounts.google.com"],
        "claude" => &["claude.ai", "anthropic.com"],
        // F-07: every service gets a final-host allowlist so the
        // Blocked paths are gated too, not only Unlocked.
        "primevideo" => &[
            "primevideo.com",
            "amazon.com",
            "amazon.co.uk",
            "amazon.de",
            "amazon.co.jp",
            "amazon.ca",
            "amazon.com.au",
            "amazon.in",
            "amazon.fr",
            "amazon.it",
            "amazon.es",
            "amazon.com.br",
            "amazon.com.mx",
            "amazon.nl",
            "amazon.se",
            "amazon.pl",
            "amazon.sg",
            "amazon.ae",
            "amazon.sa",
            "amazon.eg",
            "amazon.tr",
            "amazon.co.za",
        ],
        "appletv" => &["apple.com"],
        "reddit" => &["reddit.com", "redditmedia.com"],
        "grok" => &["grok.com", "x.ai"],
        "line" => &["line.me", "linecorp.com"],
        "deepseek" => &["deepseek.com"],
        "instagram" => &["instagram.com"],
        "facebook" => &["facebook.com"],
        "x" => &["x.com", "twitter.com"],
        "whatsapp" => &["whatsapp.com"],
        "github" => &["github.com"],
        _ => &[],
    }
}
fn final_host_allowed(svc: &Service, url: &str) -> bool {
    let allowed = allowed_final_hosts(svc.key);
    allowed.is_empty() || final_host_ok(url, allowed)
}

/// Classify one service. `orig_tag` is the localized Netflix Orig label.
pub fn classify(svc: &Service, p: &Probe, p2: Option<&Probe>, orig_tag: &str) -> (Unlock, String) {
    use Unlock::*;
    let code = p.status;
    if p.redirect_rejected {
        return (Unknown, String::new());
    }
    // ChatGPT checks challenge before None (baseline order).
    if svc.key == "chatgpt" && is_challenge(code, &p.body, &p.headers) {
        return (Unknown, String::new());
    }
    if code.is_none() {
        return (Failed, String::new());
    }
    if is_challenge(code, &p.body, &p.headers) {
        return (Unknown, String::new());
    }
    if code == Some(200) && body_is_challenge(&p.body) {
        return (Unknown, String::new());
    }
    let body = &p.body;
    let url = &p.final_url;
    // F-07: captive-portal / ISP-intercept answers on a foreign
    // final host are Unknown on EVERY path. Previously only the
    // Unlocked branches checked final_host_ok, so a portal page
    // containing "not available"/"blocked" verdicts Blocked.
    if !url.is_empty() && !final_host_allowed(svc, url) {
        return (Unknown, String::new());
    }
    // D-6: branch host checks below only add the empty-url case
    // (foreign non-empty hosts already returned above), so compute
    // once from the single allowlist table instead of re-checking
    // — and re-listing primevideo/amazon etc. — per branch.
    let host_ok = final_host_allowed(svc, url);
    match svc.key {
        "tiktok" => {
            if code == Some(200) && !p.complete && !denied_error_page(body) {
                return (Unknown, String::new());
            }
            if code == Some(200) && !denied_error_page(body) {
                if !host_ok {
                    return (Unknown, String::new());
                }
                return (
                    Unlocked,
                    region_tag(&scoped_json_field(body, &["region"], &[])),
                );
            }
        }
        "disney" => {
            if (code == Some(200) || matches!(code,Some(c) if (300..=399).contains(&c)))
                && disney_url_blocked(url)
                && host_ok
            {
                return (Blocked, String::new());
            }
            if code == Some(200) && !p.complete {
                return (Unknown, String::new());
            }
            if code == Some(200) && disney_head_blocked(body) {
                if !host_ok {
                    return (Unknown, String::new());
                }
                return (Blocked, String::new());
            }
            if code == Some(200) {
                if !host_ok {
                    return (Unknown, String::new());
                }
                return (Unlocked, String::new());
            }
        }
        "netflix" => {
            if code == Some(200) && !p.complete && !path_contains(url, "nsfw") {
                return (Unknown, String::new());
            }
            if code == Some(200) && !netflix_unavailable(url, body) {
                if !host_ok {
                    return (Unknown, String::new());
                }
                let c = scoped_json_field(body, &["country"], &[]);
                let c = if c.is_empty() {
                    netflix_region_from_url(url)
                } else {
                    c
                };
                return (Unlocked, region_tag(&c));
            }
            let go_second = matches!(code,Some(c) if (300..=399).contains(&c))
                && path_contains(url, "nsfw")
                && host_ok;
            if !go_second {
                if let Some(ft) = fallthrough(code) {
                    return (ft, String::new());
                }
            }
            let Some(q) = p2 else {
                return (Unknown, String::new());
            };
            // M1: second-probe redirect-policy refusal is Unknown,
            // same as the first probe (was Failed via status None).
            if q.redirect_rejected {
                return (Unknown, String::new());
            }
            if q.status.is_none() {
                return (Failed, String::new());
            }
            if is_challenge(q.status, &q.body, &q.headers) {
                return (Unknown, String::new());
            }
            if q.status == Some(200) && body_is_challenge(&q.body) {
                return (Unknown, String::new());
            }
            if q.status == Some(200) && !q.complete && !path_contains(&q.final_url, "nsfw") {
                return (Unknown, String::new());
            }
            if q.status == Some(200) && !netflix_unavailable(&q.final_url, &q.body) {
                if !final_host_allowed(svc, &q.final_url) {
                    return (Unknown, String::new());
                }
                let c = scoped_json_field(&q.body, &["country"], &[]);
                let c = if c.is_empty() {
                    netflix_region_from_url(&q.final_url)
                } else {
                    c
                };
                let region = if c.is_empty() {
                    format!("[{orig_tag}]")
                } else {
                    format!("[{c}/{orig_tag}]")
                };
                return (Unlocked, region);
            }
            if matches!(q.status,Some(c) if (300..=399).contains(&c))
                && path_contains(&q.final_url, "nsfw")
                && final_host_allowed(svc, &q.final_url)
            {
                return (Blocked, String::new());
            }
            if let Some(ft) = fallthrough(q.status) {
                return (ft, String::new());
            }
            if !q.final_url.is_empty() && !final_host_allowed(svc, &q.final_url) {
                return (Unknown, String::new());
            }
            return (Blocked, String::new());
        }
        "youtube" => {
            if code == Some(200) {
                if !p.complete {
                    return (Unknown, String::new());
                }
                let vis = visible_text(body);
                // Premium unavailability is NOT YouTube blocked.
                if vis.contains("youtube is not available in your country")
                    || vis.contains("youtube is not available in your region")
                    || title_or_h1_contains(body, "youtube not available")
                    || title_or_h1_contains(body, "youtube is not available")
                    || title_or_h1_contains(body, "youtube is unavailable")
                {
                    return (Blocked, String::new());
                }
                if !host_ok {
                    return (Unknown, String::new());
                }
                let c = scoped_json_field(body, &["countryCode", "GL"], &["player"]);
                return (Unlocked, region_tag(&c));
            }
        }
        "primevideo" | "appletv" => {
            if code == Some(200) && !p.complete {
                return (Unknown, String::new());
            }
            if code == Some(200) {
                let vis = visible_text(body);
                if vis.contains("not available in your region")
                    || vis.contains("not available in your country")
                {
                    return (Blocked, String::new());
                }
                if !host_ok {
                    return (Unknown, String::new());
                }
                if svc.key == "primevideo" {
                    let t = scoped_json_field(body, &["currentTerritory", "territory"], &["main"]);
                    return (Reachable, region_tag(&t));
                }
                return (Reachable, String::new());
            }
        }
        "reddit" => {
            let blocked = reddit_blocked(body);
            if code == Some(200) && !p.complete && !blocked {
                return (Unknown, String::new());
            }
            if code == Some(200) && !blocked {
                if !host_ok {
                    return (Unknown, String::new());
                }
                return (Unlocked, String::new());
            }
        }
        "chatgpt" => {
            if code != Some(200) || !p.complete {
                return (Unknown, String::new());
            }
            if !host_ok {
                return (Unknown, String::new());
            }
            let Some(loc) = chatgpt_loc(body) else {
                return (Unknown, String::new());
            };
            if ["CN", "HK", "MO", "RU", "IR", "KP", "SY", "CU", "BY"].contains(&loc.as_str()) {
                return (Blocked, format!("[{loc}]"));
            }
            let Some(q) = p2 else {
                return (Unknown, String::new());
            };
            if q.redirect_rejected {
                return (Unknown, String::new());
            }
            if is_challenge(q.status, &q.body, &q.headers) {
                return (Unknown, String::new());
            }
            if matches!(q.status, Some(200) | Some(401)) && body_is_challenge(&q.body) {
                return (Unknown, String::new());
            }
            if q.status.is_none() {
                return (Failed, String::new());
            }
            if matches!(q.status, Some(200) | Some(401)) && !q.complete {
                return (Unknown, String::new());
            }
            if matches!(q.status, Some(200) | Some(401)) {
                if !final_host_ok(&q.final_url, &["openai.com"]) {
                    return (Unknown, String::new());
                }
                return (Unlocked, format!("[{loc}]"));
            }
            if q.status == Some(403)
                && final_host_ok(&q.final_url, &["openai.com"])
                && chatgpt_api_blocked_evidence(&q.body)
            {
                return (Blocked, format!("[{loc}]"));
            }
            if q.status == Some(403) {
                return (Unknown, String::new());
            }
            if let Some(ft) = fallthrough(q.status) {
                return (ft, String::new());
            }
            // Final-host gate on the Blocked tail too (400/404/451
            // from a captive portal is Unknown, not Blocked);
            // empty final_url keeps the legacy verdict.
            if !q.final_url.is_empty() && !final_host_ok(&q.final_url, &["openai.com"]) {
                return (Unknown, String::new());
            }
            return (Blocked, String::new());
        }
        "gemini" => {
            if code == Some(200) && !p.complete && !path_contains(url, "faq") {
                return (Unknown, String::new());
            }
            if code == Some(200)
                && !path_contains(url, "faq")
                && !visible_text(body).contains("isn't currently supported")
            {
                if !host_ok {
                    return (Unknown, String::new());
                }
                return (Unlocked, String::new());
            }
            if matches!(code,Some(c) if (300..=399).contains(&c))
                && path_contains(url, "faq")
                && host_ok
            {
                return (Blocked, String::new());
            }
        }
        "claude" => {
            let unavail = title_or_h1_contains(body, "unavailable");
            if code == Some(200)
                && !p.complete
                && !path_contains(url, "app-unavailable")
                && !unavail
            {
                return (Unknown, String::new());
            }
            if code == Some(200) && !path_contains(url, "app-unavailable") && !unavail {
                if !host_ok {
                    return (Unknown, String::new());
                }
                return (Unlocked, String::new());
            }
            if matches!(code,Some(c) if (300..=399).contains(&c))
                && path_contains(url, "app-unavailable")
                && host_ok
            {
                return (Blocked, String::new());
            }
        }
        "grok" => {
            let denied = title_or_h1_contains(body, "access denied");
            if code == Some(200) && !p.complete && !denied {
                return (Unknown, String::new());
            }
            if code == Some(200) && !denied {
                if !host_ok {
                    return (Unknown, String::new());
                }
                return (Unlocked, String::new());
            }
        }
        "line" | "deepseek" => {
            if code == Some(200) && !p.complete {
                return (Unknown, String::new());
            }
            if code == Some(200) {
                if !host_ok {
                    return (Unknown, String::new());
                }
                return (Reachable, String::new());
            }
        }
        "instagram" | "facebook" | "x" | "whatsapp" | "github" => {
            if code == Some(200) && !p.complete {
                return (Unknown, String::new());
            }
            if svc.key == "x" && code == Some(302) {
                return (Unknown, String::new());
            }
            if code == Some(200) {
                if !host_ok {
                    return (Unknown, String::new());
                }
                return (Unlocked, String::new());
            }
        }
        _ => {}
    }
    if let Some(ft) = fallthrough(code) {
        return (ft, String::new());
    }
    (Blocked, String::new())
}

/// from_secs_f64 panics on inf/overflow; NaN/negative floor at 0.1s.
fn clamp_timeout_s(timeout_s: f64) -> f64 {
    if timeout_s.is_nan() {
        0.1
    } else {
        timeout_s.clamp(0.1, 3600.0)
    }
}
pub fn probe_url<T: Transport>(
    transport: &Arc<T>,
    url: &str,
    family: Family,
    timeout_s: f64,
) -> Probe {
    let mut req = HttpRequest::direct(url, family);
    req.timeout = std::time::Duration::from_secs_f64(clamp_timeout_s(timeout_s));
    req.cap_bytes = 2 * 1024 * 1024;
    req.sample_cap = true;
    req.headers.push(("Accept-Language".into(), "en-US".into()));
    match transport.get(&req) {
        Ok(r) => {
            let body = r.text_charset();
            Probe {
                status: Some(r.status),
                final_url: r.final_url,
                body,
                complete: r.complete,
                headers: r.headers,
                redirect_rejected: false,
            }
        }
        Err(e) => {
            let mut p = Probe::failed();
            p.redirect_rejected = is_redirect_policy_error(&e);
            p
        }
    }
}

/// Run all 18 services concurrently (one thread each), results in table order.
/// `unlock_type` resolves DNS-based unlock type for unlocked services.
pub fn run_table<T: Transport + 'static>(
    transport: Arc<T>,
    family: Family,
    timeout_s: f64,
    orig_tag: &str,
    unlock_type: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
) -> Vec<StreamResult> {
    let unlock_type = Arc::new(unlock_type);
    let orig_tag = orig_tag.to_string();
    // Phase 1 deadline: two sequential probes per service at
    // timeout_s each, plus grace. Shared bounded pool (32) instead
    // of 18 fresh threads per table; late results discarded.
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs_f64(clamp_timeout_s(timeout_s) * 2.0 + 0.5);
    let items: Vec<&'static Service> = SERVICES.iter().collect();
    let transport2 = transport.clone();
    let out = crate::pool::map_deadline(items, Some(deadline), move |svc| {
        let p = probe_url(&transport2, svc.url, family, timeout_s);
        let p2 = if needs_second(svc, &p) {
            svc.url2
                .map(|u| probe_url(&transport2, u, family, timeout_s))
        } else {
            None
        };
        let (status, region) = classify(svc, &p, p2.as_ref(), &orig_tag);
        StreamResult {
            key: svc.key.into(),
            name: svc.name.into(),
            status,
            region,
            unlock_type: None,
        }
    });
    let mut results: Vec<StreamResult> = out
        .into_iter()
        .enumerate()
        .map(|(i, o)| {
            o.unwrap_or_else(|| StreamResult {
                key: SERVICES[i].key.into(),
                name: SERVICES[i].name.into(),
                status: Unlock::Failed,
                region: String::new(),
                unlock_type: None,
            })
        })
        .collect();
    // Phase 2: unlock-type callbacks under their own deadline
    // (10s, matching the caller's per-callback budget). A slow
    // callback can only lose the method label, never the probe
    // result: the row stays Unlocked with method unknown.
    let jobs: Vec<(usize, &'static str)> = results
        .iter()
        .enumerate()
        .filter(|(_, r)| r.status == Unlock::Unlocked)
        .filter_map(|(i, r)| {
            let host = SERVICES[i].unlock_host;
            if host.is_empty() || SERVICES[i].key != r.key {
                None
            } else {
                Some((i, host))
            }
        })
        .collect();
    if !jobs.is_empty() {
        let cb_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let cb_out = crate::pool::map_deadline(jobs, Some(cb_deadline), move |(i, host)| {
            (i, unlock_type(host))
        });
        for o in cb_out.into_iter().flatten() {
            let (i, v) = o;
            if v.is_some() {
                results[i].unlock_type = v;
            }
        }
    }
    results
}

#[cfg(test)]
mod neon5_tests {
    use super::word_present;
    #[test]
    fn supp07_redirect_policy_errors_are_unknown_not_failed() {
        for e in [
            "HTTP 302: redirect without Location",
            "too many redirects",
            "bad redirect location",
            "refusing cross-scheme redirect https -> http",
            "HTTP 302: redirect not followed",
            "refusing non-public address 127.0.0.1",
        ] {
            assert!(super::is_redirect_policy_error(e), "{e}");
        }
        for e in [
            "request deadline exceeded",
            "HTTP 503",
            "dns resolution timed out",
        ] {
            assert!(!super::is_redirect_policy_error(e), "{e}");
        }
        let svc = &super::SERVICES[0];
        let mut p = super::Probe::failed();
        p.redirect_rejected = true;
        assert_eq!(super::classify(svc, &p, None, "").0, super::Unlock::Unknown);
        let p = super::Probe::failed();
        assert_eq!(super::classify(svc, &p, None, "").0, super::Unlock::Failed);
    }
    #[test]
    fn word_present_utf8_advance_no_panic() {
        // Multibyte needle: advancing search by 1 byte lands inside
        // the char and slicing panics. Must advance by char.
        assert_eq!(word_present("éyes éyes", "éyes"), vec![(0, 5), (6, 11)]);
        assert_eq!(word_present("éé", "é"), vec![(0, 2), (2, 4)]);
        assert_eq!(word_present("a yes b", "yes"), vec![(2, 5)]);
    }
}

#[cfg(test)]
mod neon41710_a_tests {
    use super::*;
    #[test]
    fn h5_wrapped_refusals_classify() {
        for e in [
            "error sending request for url (https://x.example/): client error (Connect): refusing non-public address 127.0.0.1",
            "error sending request: refusing scheme ftp",
            "refusing cross-origin redirect via proxy: local resolution failed: nxdomain",
        ] {
            assert!(is_redirect_policy_error(e), "{e}");
        }
    }
    #[test]
    fn m1_p2_redirect_rejected_is_unknown() {
        // Netflix: p1 3xx nsfw -> p2 redirect-rejected.
        let svc = SERVICES.iter().find(|s| s.key == "netflix").unwrap();
        let mut p = Probe::failed();
        p.status = Some(302);
        p.final_url = "https://www.netflix.com/nsfw".into();
        p.complete = true;
        let mut q = Probe::failed();
        q.redirect_rejected = true;
        assert_eq!(classify(svc, &p, Some(&q), "").0, Unlock::Unknown);
        // ChatGPT: p1 ok with loc -> p2 redirect-rejected.
        let svc = SERVICES.iter().find(|s| s.key == "chatgpt").unwrap();
        let mut p = Probe::failed();
        p.status = Some(200);
        p.final_url = "https://chatgpt.com/".into();
        p.body = "loc=US\n".into();
        p.complete = true;
        assert_eq!(classify(svc, &p, Some(&q), "").0, Unlock::Unknown);
    }
    #[test]
    fn m5_template_title_boundary_and_quotes() {
        // <templatex> is not a template: weak marker inside counts.
        assert!(body_is_challenge("<templatex>captcha</templatex>"));
        // Real template content does not count.
        assert!(!body_is_challenge(
            "<template>captcha</template><p>hello</p>"
        ));
        // "<template>" inside a quoted attribute is not an element:
        // the captcha after it is visible text.
        assert!(body_is_challenge("<div title=\"<template>\">captcha</div>"));
        // <title-foo> is not a title; attribute "<title>" neither.
        assert!(!title_or_h1_contains(
            "<title-foo>unavailable</title-foo>",
            "unavailable"
        ));
        assert!(!title_or_h1_contains(
            "<div title=\"<title>unavailable</title>\">x</div>",
            "unavailable"
        ));
        assert!(title_or_h1_contains(
            "<title>Unavailable</title>",
            "unavailable"
        ));
        assert!(title_or_h1_contains(
            "<h1 class=\"x\">Unavailable</h1 >",
            "unavailable"
        ));
    }
}
