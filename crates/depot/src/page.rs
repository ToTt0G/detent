//! The status page at `GET /`: one small server-rendered HTML page in
//! Detent's bone palette (warm off-white, near-black ink, one quiet green).
//! No scripts, no external requests; fonts fall back to the system's.

use std::fmt::Write as _;

use detent_core::device::UntrustedText;

use crate::{
    config::upstream_name,
    depot::{PageStatus, PairCode, now, rfc3339},
};

/// A pairing code to show, with the address and the link it goes with.
#[derive(Debug, Clone)]
pub struct ShownCode {
    /// The code.
    pub code: PairCode,
    /// The depot's address, as [`typed_address`] shortens it.
    pub address: String,
    /// `detent://pair?url=…&code=…`.
    pub link: String,
}

/// HTML-escapes text (also safe inside double-quoted attributes).
#[must_use]
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Percent-encodes a URL query value (RFC 3986 unreserved kept).
#[must_use]
pub fn query_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The pairing link Detent opens.
#[must_use]
pub fn pair_link(base_url: &str, code: &str) -> String {
    format!(
        "detent://pair?url={}&code={}",
        query_escape(base_url),
        query_escape(code)
    )
}

/// The depot's address as a person types it in Detent: without the scheme
/// where Detent adds the same one (`http` for this PC and private
/// addresses, else `https`; `PairLink::typed` in `detent-sources`).
#[must_use]
pub fn typed_address(base_url: &str) -> &str {
    let base = base_url.trim_end_matches('/');
    let is_name = |host: &str| {
        host.split(':')
            .next()
            .is_some_and(|h| h != "localhost" && h.parse::<std::net::Ipv4Addr>().is_err())
            && !host.starts_with('[')
    };
    match base.split_once("://") {
        Some(("https", host)) if is_name(host) => host,
        Some(("http", host)) if !is_name(host) => host,
        _ => base,
    }
}

/// `1.2 GB`.
#[must_use]
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    #[allow(clippy::cast_precision_loss, reason = "display only")]
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u + 1 < UNITS.len() {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// `5 min ago`.
#[must_use]
pub fn ago(t: i64, now: i64) -> String {
    let s = now.saturating_sub(t).max(0);
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86_400 => format!("{} h ago", s / 3600),
        _ => format!("{} d ago", s / 86_400),
    }
}

const STYLE: &str = r#"
:root{--bg:#f3f1ea;--plate:#fbfaf6;--ink:#1e2320;--mute:#5c635d;--line:#dcd8cd;--ok:#1e7a57;--warn:#a5620c;--bad:#b3341f;
--num:"Bricolage Grotesque","Bricolage","Segoe UI Variable Display",system-ui,sans-serif;
--sans:"Instrument Sans","Segoe UI Variable Text","Segoe UI",system-ui,sans-serif}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 var(--sans);font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased}
main{max-width:860px;margin:0 auto;padding:40px 24px 64px}
header{display:flex;align-items:baseline;justify-content:space-between;gap:16px;margin-bottom:28px}
h1{font:500 28px/1.1 var(--num);letter-spacing:-.03em;margin:0}
h1 small{font:400 15px var(--sans);color:var(--mute);letter-spacing:0;margin-left:10px}
h2{font:600 12px var(--sans);text-transform:uppercase;letter-spacing:.08em;color:var(--mute);margin:0 0 10px}
section{background:var(--plate);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin-bottom:16px}
table{width:100%;border-collapse:collapse}
td,th{text-align:left;padding:7px 0;border-top:1px solid var(--line);vertical-align:top}
td+td,th+th{padding-left:18px}
th{font-weight:500;color:var(--mute);border-top:0;padding-top:0;font-size:13px}
td.n,th.n{text-align:right}
.mute{color:var(--mute)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
.err{color:var(--bad);font-size:13px;word-break:break-word}
.big{font:500 40px/1 var(--num);letter-spacing:-.04em}
.bar{height:6px;background:var(--line);border-radius:3px;overflow:hidden;margin:10px 0 6px}
.bar i{display:block;height:100%;background:var(--ok)}
button{font:600 14px var(--sans);background:var(--ink);color:var(--plate);border:0;border-radius:999px;padding:10px 18px;cursor:pointer}
button.quiet{background:none;color:var(--mute);border:1px solid var(--line);padding:4px 12px;font-size:13px}
form{margin:0}.acts{display:flex;gap:10px;align-items:center}
input[type=password]{font:15px ui-monospace,monospace;width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:#fff;margin:6px 0 14px}
.pair{display:grid;grid-template-columns:auto 1fr;gap:14px 20px;align-items:baseline;margin:18px 0}
.pair dt{color:var(--mute)}.pair dd{margin:0;min-width:0}
.addr{font:500 22px/1.2 var(--num);letter-spacing:-.01em;word-break:break-all;user-select:all}
.code{font:500 44px/1 var(--num);letter-spacing:.04em;user-select:all}
a.button{display:inline-block;font:600 14px var(--sans);background:var(--ink);color:var(--plate);border-radius:999px;padding:10px 18px;text-decoration:none}
"#;

/// A form posting to `action` with the session's CSRF token, `fields`
/// (already escaped) and a button.
fn form(action: &str, csrf: &str, fields: &str, button: &str, class: &str) -> String {
    format!(
        "<form method=post action={action}><input type=hidden name=csrf value=\"{csrf}\">{fields}\
         <button class=\"{class}\">{button}</button></form>",
        csrf = esc(csrf),
    )
}

fn hidden(name: &str, value: &str) -> String {
    format!("<input type=hidden name={name} value=\"{}\">", esc(value))
}

/// Renders the page for a signed-in session whose CSRF token is `csrf`.
#[must_use]
pub fn render(s: &PageStatus, shown: Option<&ShownCode>, csrf: &str) -> String {
    let t = now();
    let st = &s.status;
    let mut h = String::new();
    let _ = write!(
        h,
        "<!doctype html><html lang=en><head><meta charset=utf-8>\
         <meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <meta name=referrer content=same-origin>\
         <title>{name} · Detent depot</title><style>{STYLE}</style></head><body><main>\
         <header><h1>{name}<small>v{ver}</small></h1><div class=acts>{out}{pair}</div></header>",
        name = esc(&st.name),
        ver = esc(&st.version),
        out = form("/logout", csrf, "", "Sign out", "quiet"),
        pair = form("/pair", csrf, "", "Pair a PC", ""),
    );

    if let Some(c) = shown {
        let mins = (c.code.expires_at - t).max(0) / 60;
        let _ = write!(
            h,
            "<section><h2>Pair a PC</h2>\
             <div>In Detent, open <b>Settings</b>, press <b>Pair</b> and type these:</div>\
             <dl class=pair><dt>Address<dd><div class=addr>{address}</div>\
             <dt>Code<dd><div class=code>{code}</div></dl>\
             <div class=acts><a class=button href=\"{link}\">Open in Detent</a>\
             <span class=mute>if it's on this PC. The code works once, for {mins} more minutes.</span></div>\
             </section>",
            address = esc(&c.address),
            code = esc(&c.code.code),
            link = esc(&c.link),
        );
    }

    // Upstreams.
    h.push_str(
        "<section><h2>Sources</h2><table><tr><th>Source<th class=n>Offers<th>Indexed<th></tr>",
    );
    if st.upstreams.is_empty() {
        h.push_str("<tr><td colspan=4 class=mute>No sources in this build.</tr>");
    }
    for u in &st.upstreams {
        let indexed = u.last_indexed.as_deref().map_or_else(
            || "never".to_owned(),
            |d| {
                time::OffsetDateTime::parse(d, &time::format_description::well_known::Rfc3339)
                    .map_or_else(|_| d.to_owned(), |x| ago(x.unix_timestamp(), t))
            },
        );
        let state = if u.enabled {
            ""
        } else {
            "<span class=mute>off</span>"
        };
        let _ = write!(
            h,
            "<tr><td>{name} {state}{err}<td class=n>{offers}<td class=mute>{indexed}<td class=n>{act}</tr>",
            name = upstream_name(u.upstream),
            act = if u.enabled {
                form(
                    "/reindex",
                    csrf,
                    &hidden("upstream", upstream_name(u.upstream)),
                    "Index now",
                    "quiet",
                )
            } else {
                String::new()
            },
            err = u
                .last_error
                .as_deref()
                .map_or_else(String::new, |e| format!(
                    "<div class=err>{}</div>",
                    esc(UntrustedText::new(e).as_str())
                )),
            offers = u.offers,
        );
    }
    h.push_str("</table></section>");

    // Subscribers.
    h.push_str("<section><h2>PCs</h2><table><tr><th>Name<th>Last seen<th class=n>Ready<th class=n>Fetching<th></tr>");
    if s.subscribers.is_empty() {
        h.push_str("<tr><td colspan=5 class=mute>None paired yet.</tr>");
    }
    for p in &s.subscribers {
        let _ = write!(
            h,
            "<tr><td>{name} <span class=mute>{id}</span><td class=mute>{seen}<td class=\"n ok\">{ready}<td class=n>{pending}<td class=n>{act}</tr>",
            name = esc(&p.name),
            id = esc(&p.id),
            seen = ago(p.last_seen, t),
            ready = p.ready,
            pending = p.pending,
            act = form(
                "/devices/revoke",
                csrf,
                &hidden("id", &p.id),
                "Revoke",
                "quiet"
            ),
        );
    }
    h.push_str("</table></section>");

    // Shelf.
    let quota = st.shelf_quota_bytes.max(1);
    let pct = (u128::from(s.shelf.bytes) * 100 / u128::from(quota)).min(100);
    let _ = write!(
        h,
        "<section><h2>Shelf</h2><div><span class=big>{used}</span> <span class=mute>of {quota}</span></div>\
         <div class=bar><i style=\"width:{pct}%\"></i></div>",
        used = bytes(s.shelf.bytes),
        quota = bytes(st.shelf_quota_bytes),
    );
    if s.shelf.over_quota {
        let _ = write!(
            h,
            "<p class=warn>Drivers your PCs need take {} — more than the quota. \
             Nothing new is fetched until there is room; raise <code>shelf_quota_gb</code>.</p>",
            bytes(s.shelf.pinned_bytes)
        );
    }
    if s.fetching.is_empty() {
        h.push_str("<p class=mute>Not fetching anything.</p>");
    } else {
        let _ = write!(h, "<p>Fetching {}:</p><table>", s.fetching.len());
        for f in &s.fetching {
            let _ = write!(h, "<tr><td class=mute>{}</tr>", esc(f));
        }
        h.push_str("</table>");
    }
    h.push_str("</section>");

    if let Some(tr) = &s.torrent {
        let _ = write!(
            h,
            "<section><h2>Torrent</h2><table><tr><th>Up<th>Down<th class=n>Peers<th class=n>Downloading<th class=n>Seeding<th class=n>Packs on disk</tr>\
             <tr><td>{up}/s<td>{down}/s<td class=n>{peers}<td class=n>{dl}<td class=n>{seed}<td class=n>{held}</tr></table></section>",
            up = bytes(tr.upload_bps),
            down = bytes(tr.download_bps),
            peers = tr.peers,
            dl = tr.downloading,
            seed = tr.seeding,
            held = bytes(tr.bytes_held),
        );
    }
    let _ = write!(
        h,
        "<p class=mute style=\"font-size:13px\">Updated {}.</p></main></body></html>",
        esc(&rfc3339(t))
    );
    h
}

/// The sign-in page, with an optional message (already plain text).
#[must_use]
pub fn login(message: Option<&str>) -> String {
    format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8>\
         <meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <meta name=referrer content=same-origin><title>Detent depot</title>\
         <style>{STYLE}</style></head><body><main style=\"max-width:460px\"><section><h2>Detent depot</h2>\
         {msg}<form method=post action=/login><label for=t>Admin token</label>\
         <input id=t type=password name=token autocomplete=current-password required autofocus>\
         <button>Sign in</button></form>\
         <p class=mute style=\"font-size:13px;margin-bottom:0\">On the server, \
         <code>detent-depot admin-token</code> shows it.</p></section></main></body></html>",
        msg = message.map_or_else(String::new, |m| format!("<p class=bad>{}</p>", esc(m))),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::depot::{ShelfState, SubscriberStatus};
    use detent_depot_proto::{DepotStatus, UpstreamKind, UpstreamStatus};

    #[test]
    fn link_and_escaping() {
        assert_eq!(
            pair_link("http://100.64.0.1:8740", "ABCD-EFGH"),
            "detent://pair?url=http%3A%2F%2F100.64.0.1%3A8740&code=ABCD-EFGH"
        );
        assert_eq!(
            esc("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1_500_000), "1.5 MB");
        assert_eq!(ago(0, 30), "just now");
        assert_eq!(ago(0, 7200), "2 h ago");
    }

    #[test]
    fn addresses_are_shown_as_typed() {
        for (base, shown) in [
            ("https://drivers.example.org", "drivers.example.org"),
            (
                "https://drivers.example.org:8443/",
                "drivers.example.org:8443",
            ),
            ("http://100.64.0.1:8740", "100.64.0.1:8740"),
            ("http://localhost:8740", "localhost:8740"),
            ("http://[fd7a::1]:8740", "[fd7a::1]:8740"),
            // Detent would add the other scheme.
            ("https://100.64.0.1", "https://100.64.0.1"),
            ("http://drivers.lan:8740", "http://drivers.lan:8740"),
        ] {
            assert_eq!(typed_address(base), shown);
        }
    }

    #[test]
    fn page_escapes_untrusted_text() {
        let s = PageStatus {
            status: DepotStatus {
                name: "Home <b>".into(),
                version: "0.1.0".into(),
                upstreams: vec![UpstreamStatus {
                    upstream: UpstreamKind::Sdio,
                    enabled: true,
                    offers: 12,
                    last_indexed: Some("2026-12-21T00:00:00Z".into()),
                    last_error: Some("<script>x</script>".into()),
                }],
                shelf_bytes: 10,
                shelf_quota_bytes: 100,
                subscribers: 1,
            },
            subscribers: vec![SubscriberStatus {
                id: "pc-1".into(),
                name: "<img src=x>".into(),
                last_seen: 0,
                ready: 1,
                pending: 2,
            }],
            shelf: ShelfState {
                bytes: 10,
                pinned_bytes: 10,
                over_quota: false,
            },
            fetching: vec!["sdio:a<b".into()],
            torrent: None,
        };
        let shown = ShownCode {
            code: PairCode {
                code: "ABCD-EFGH".into(),
                expires_at: now() + 600,
            },
            address: "a<b".into(),
            link: pair_link("http://127.0.0.1:8740", "ABCD-EFGH"),
        };
        let html = render(&s, Some(&shown), "c\"srf");
        assert!(html.contains("name=csrf value=\"c&quot;srf\""));
        assert!(html.contains("action=/devices/revoke"));
        assert!(!html.contains("<script>x"));
        assert!(!html.contains("<img src=x>"));
        assert!(!html.contains("Home <b>"));
        assert!(html.contains("ABCD-EFGH"));
        assert!(html.contains("<div class=addr>a&lt;b</div>"));
        assert!(html.contains(
            "href=\"detent://pair?url=http%3A%2F%2F127.0.0.1%3A8740&amp;code=ABCD-EFGH\""
        ));
        let l = login(Some("<b>no</b>"));
        assert!(l.contains("&lt;b&gt;no") && l.contains("type=password"));
    }
}
