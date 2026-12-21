// SPDX-License-Identifier: GPL-3.0-or-later

//! Parsers for the Microsoft Update Catalog's pages. Pure functions over
//! untrusted text, tested against recorded pages in `tests/fixtures/`.
//!
//! - `Search.aspx?q=…` → [`SearchPage`]: the results table
//!   (`#ctl00_catalogBody_updateMatches`), one row per update, newest first.
//! - `ScopedViewInline.aspx?updateid=…` → [`Details`]: architecture,
//!   products, driver provider/version/date, and the hardware ids the update
//!   is published for.
//! - `DownloadDialog.aspx` (POST) → [`DownloadFile`]s: the page's script
//!   assigns `downloadInformation[0].files[N].url/sha256/...`; we read those
//!   assignments from the `<script>` text, not by evaluating anything.

use detent_core::{
    UpdateId,
    ids::HardwareId,
    version::{DriverDate, DriverVersion},
};
use scraper::{ElementRef, Html, Selector};

/// Why a page could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(pub String);

/// The message of a search page the catalog answered without results or a
/// "no results" line: its page frame, the echoed query, and nothing else.
/// It serves that for queries it cannot run (one with braces, for one) and,
/// now and then, under load; it is not a layout change.
pub const UNANSWERED: &str =
    "the catalog showed the search page without results or a \"no results\" line";

impl ParseError {
    /// Whether this is the [`UNANSWERED`] page.
    #[must_use]
    pub fn is_unanswered(&self) -> bool {
        self.0 == UNANSWERED
    }
}

/// Caps on what we take from one page.
const MAX_ROWS: usize = 100;
const MAX_HWIDS: usize = 20_000;
const MAX_FILES: usize = 16;

/// One search result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchRow {
    /// Update id.
    pub update_id: UpdateId,
    /// Title, e.g. `Intel net Driver Update (24.20.2.1)`. Untrusted.
    pub title: String,
    /// Products, one per entry (split as described in [`split_products`]).
    pub products: Vec<String>,
    /// Classification, e.g. `Drivers (Networking)`.
    pub classification: String,
    /// "Last Updated".
    pub last_updated: Option<DriverDate>,
    /// The Version column, or the version at the end of the title.
    pub version: Option<DriverVersion>,
    /// Size in bytes (the hidden exact size).
    pub size_bytes: Option<u64>,
}

/// A page of search results.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SearchPage {
    /// Rows, in the catalog's order (newest first).
    pub rows: Vec<SearchRow>,
    /// The total the catalog reports (it stops counting at 1000).
    pub total: Option<u32>,
}

/// An update's details page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Details {
    /// Title. Untrusted.
    pub title: String,
    /// Architectures, e.g. `["AMD64"]`.
    pub architectures: Vec<String>,
    /// Products.
    pub products: Vec<String>,
    /// Classification.
    pub classification: String,
    /// "Driver Provider".
    pub provider: Option<String>,
    /// "Driver Manufacturer".
    pub manufacturer: Option<String>,
    /// "Driver Class", e.g. `Video`.
    pub driver_class: Option<String>,
    /// "Driver Model".
    pub model: Option<String>,
    /// "Version": the INF's `DriverVer` version.
    pub version: Option<DriverVersion>,
    /// "Version Date": the INF's `DriverVer` date.
    pub version_date: Option<DriverDate>,
    /// "Restart behavior".
    pub restart: Option<String>,
    /// "Supported Hardware IDs", upper case.
    pub hardware_ids: Vec<HardwareId>,
}

/// One file of an update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadFile {
    /// URL (to be checked against the allow-list by the caller).
    pub url: String,
    /// File name.
    pub file_name: Option<String>,
    /// SHA-256, decoded from the page's base64.
    pub sha256: Option<[u8; 32]>,
}

fn sel(s: &str) -> Selector {
    // The selectors are constants of this file; a typo is a bug caught by
    // the fixture tests.
    #[allow(clippy::unwrap_used, reason = "constant selectors")]
    Selector::parse(s).unwrap()
}

/// Whitespace-collapsed text of an element.
fn text_of(e: ElementRef<'_>) -> String {
    e.text()
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

/// `m/d/yyyy` (the catalog's US format).
fn us_date(s: &str) -> Option<DriverDate> {
    DriverDate::parse(s.trim()).ok().filter(|_| s.contains('/'))
}

/// The version at the end of a title: `NVIDIA Driver Update (32.0.15.8163)`
/// or `Realtek Semiconductor Corp. - MEDIA - 6.0.9126.1`.
#[must_use]
pub fn version_from_title(title: &str) -> Option<DriverVersion> {
    let last = title
        .trim()
        .trim_end_matches(')')
        .rsplit([' ', '('])
        .next()?;
    if last.matches('.').count() < 1 {
        return None;
    }
    last.parse().ok()
}

/// Splits the catalog's product list. Product names themselves contain
/// commas (`Windows 10, version 1903 and later, Servicing Drivers`), so a
/// new product starts only at a comma-separated piece that begins with
/// `Windows`; other pieces continue the previous product.
#[must_use]
pub fn split_products(s: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for piece in s.split(',') {
        let p = piece.split_whitespace().collect::<Vec<_>>().join(" ");
        if p.is_empty() {
            continue;
        }
        match out.last_mut() {
            Some(last) if !p.starts_with("Windows") => {
                last.push_str(", ");
                last.push_str(&p);
            }
            _ => out.push(p),
        }
    }
    out
}

/// Parses a `Search.aspx` page. A page that says it found nothing gives an
/// empty page; a page that is neither results nor "no results" is an error
/// (the layout changed, or it's not the catalog).
pub fn parse_search(html: &str) -> Result<SearchPage, ParseError> {
    let doc = Html::parse_document(html);
    let table = doc
        .select(&sel("table#ctl00_catalogBody_updateMatches"))
        .next();
    let Some(table) = table else {
        let none = doc
            .select(&sel("#ctl00_catalogBody_noResultText"))
            .next()
            .is_some();
        if none {
            return Ok(SearchPage::default());
        }
        // The page frame with the query echoed but no update rows at all
        // (`<guid>_R<n>` ids would mean a changed layout with results).
        let echoed = doc
            .select(&sel("#ctl00_catalogBody_searchString"))
            .next()
            .is_some();
        let rows = doc
            .select(&sel("tr[id]"))
            .any(|tr| tr.value().attr("id").is_some_and(|id| id.contains("_R")));
        return Err(ParseError(if echoed && !rows {
            UNANSWERED.into()
        } else {
            let title = doc
                .select(&sel("title"))
                .next()
                .map(text_of)
                .unwrap_or_default();
            format!(
                "no results table and no \"no results\" text (page title {:?})",
                title.chars().take(80).collect::<String>()
            )
        }));
    };
    let total = doc
        .select(&sel("#ctl00_catalogBody_searchDuration"))
        .next()
        .map(text_of)
        .and_then(|t| {
            // "1 - 25 of 1000 (page 1 of 40)"
            let after = t.split(" of ").nth(1)?;
            after.split_whitespace().next()?.parse().ok()
        });
    let td = sel("td");
    let link = sel("a");
    let mut rows = Vec::new();
    for tr in table.select(&sel("tr")) {
        let Some(id) = tr.value().attr("id") else {
            continue;
        };
        let Some((guid, _)) = id.rsplit_once("_R") else {
            continue;
        };
        let Ok(update_id) = UpdateId::new(guid) else {
            continue;
        };
        let cells: Vec<ElementRef<'_>> = tr.select(&td).collect();
        if cells.len() < 7 {
            return Err(ParseError(format!(
                "result row {guid} has {} cells",
                cells.len()
            )));
        }
        let title = cells[1]
            .select(&link)
            .next()
            .map_or_else(|| text_of(cells[1]), text_of);
        let size_bytes = cells[6]
            .select(&sel("span"))
            .find(|s| {
                s.value()
                    .attr("id")
                    .is_some_and(|i| i.ends_with("_originalSize"))
            })
            .and_then(|s| text_of(s).parse().ok());
        let version = text_of(cells[5])
            .parse()
            .ok()
            .or_else(|| version_from_title(&title));
        rows.push(SearchRow {
            update_id,
            products: split_products(&cells[2].text().collect::<String>()),
            classification: text_of(cells[3]),
            last_updated: us_date(&text_of(cells[4])),
            version,
            size_bytes,
            title,
        });
        if rows.len() >= MAX_ROWS {
            break;
        }
    }
    Ok(SearchPage { rows, total })
}

/// The text of a details-page `div` after its label span.
fn after_label(doc: &Html, div_id: &str) -> Option<String> {
    let div = doc.select(&sel(&format!("div#{div_id}"))).next()?;
    let label = div
        .select(&sel("span.labelTitle"))
        .next()
        .map(text_of)
        .unwrap_or_default();
    let all = text_of(div);
    Some(all.strip_prefix(&label).unwrap_or(&all).trim().to_owned())
}

/// Parses a `ScopedViewInline.aspx` page.
pub fn parse_details(html: &str) -> Result<Details, ParseError> {
    let doc = Html::parse_document(html);
    let span = |id: &str| {
        doc.select(&sel(&format!("span#ScopedViewHandler_{id}")))
            .next()
            .map(text_of)
            .filter(|s| !s.is_empty() && s != "n/a")
    };
    let title = span("titleText")
        .or_else(|| {
            doc.select(&sel("#ScopedViewHandler_titleText"))
                .next()
                .map(text_of)
        })
        .ok_or_else(|| ParseError("no update title on the details page".into()))?;
    let architectures = after_label(&doc, "archDiv")
        .map(|a| {
            a.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty() && s != "n/a")
                .collect()
        })
        .unwrap_or_default();
    let products = doc
        .select(&sel("div#productsDiv"))
        .next()
        .map(|div| {
            let label = div
                .select(&sel("span.labelTitle"))
                .next()
                .map(text_of)
                .unwrap_or_default();
            let all: String = div.text().collect();
            let all = all.replacen(&label, "", 1);
            split_products(&all)
        })
        .unwrap_or_default();
    let hardware_ids = doc
        .select(&sel("div#driverhwIDs div"))
        .map(text_of)
        // Real ids have a bus prefix; the page's markup is loose enough that
        // the "Supported Update IDs" list (GUIDs) can parse as nested here.
        .filter(|t| t.contains('\\'))
        .filter_map(|t| HardwareId::new(t).ok())
        .take(MAX_HWIDS)
        .collect();
    Ok(Details {
        title,
        architectures,
        products,
        classification: after_label(&doc, "classificationDiv").unwrap_or_default(),
        provider: span("driverProvider"),
        manufacturer: span("manufacturer"),
        driver_class: span("driverClass"),
        model: span("driverModel"),
        version: span("version").and_then(|v| v.parse().ok()),
        version_date: span("versionDate").and_then(|d| us_date(&d)),
        restart: span("rebootBehavior"),
        hardware_ids,
    })
}

/// One JavaScript single-quoted string literal at the start of `s`.
fn js_string(s: &str) -> Option<String> {
    let s = s.trim_start().strip_prefix('\'')?;
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => return Some(out),
            '\\' => out.push(chars.next()?),
            c => out.push(c),
        }
    }
    None
}

fn decode_sha256(b64: &str) -> Option<[u8; 32]> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?
        .try_into()
        .ok()
}

/// Parses a `DownloadDialog.aspx` answer: the files of the first update.
pub fn parse_download_dialog(html: &str) -> Result<Vec<DownloadFile>, ParseError> {
    let doc = Html::parse_document(html);
    let mut files: Vec<DownloadFile> = Vec::new();
    for script in doc.select(&sel("script")) {
        let code: String = script.text().collect();
        for stmt in code.split([';', '\n']) {
            let stmt = stmt.trim();
            let Some(rest) = stmt.strip_prefix("downloadInformation[0].files[") else {
                continue;
            };
            let Some((idx, rest)) = rest.split_once("].") else {
                continue;
            };
            let Ok(idx) = idx.parse::<usize>() else {
                continue;
            };
            let Some((key, value)) = rest.split_once('=') else {
                continue;
            };
            let Some(value) = js_string(value) else {
                continue;
            };
            if idx >= MAX_FILES {
                continue;
            }
            while files.len() <= idx {
                files.push(DownloadFile {
                    url: String::new(),
                    file_name: None,
                    sha256: None,
                });
            }
            let f = &mut files[idx];
            match key.trim() {
                "url" => f.url = value,
                "fileName" => f.file_name = Some(value),
                "sha256" => f.sha256 = decode_sha256(&value),
                _ => {}
            }
        }
    }
    files.retain(|f| !f.url.is_empty());
    if files.is_empty() {
        return Err(ParseError("the download dialog lists no files".into()));
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn products_split_on_windows_boundaries() {
        let p = split_products(
            "Windows - Client,  version 21H2 and later,  Servicing Drivers, Windows - Client,  version 21H2 and later,  Upgrade &amp; Servicing Drivers",
        );
        assert_eq!(
            p,
            [
                "Windows - Client, version 21H2 and later, Servicing Drivers",
                "Windows - Client, version 21H2 and later, Upgrade &amp; Servicing Drivers"
            ]
        );
        assert_eq!(
            split_products("Windows 10 version 1803 and Later Servicing Drivers"),
            ["Windows 10 version 1803 and Later Servicing Drivers"]
        );
    }

    #[test]
    fn title_versions() {
        assert_eq!(
            version_from_title("NVIDIA Driver Update (32.0.15.8163)")
                .unwrap()
                .to_string(),
            "32.0.15.8163"
        );
        assert_eq!(
            version_from_title("Realtek Semiconductor Corp. - MEDIA - 6.0.9126.1")
                .unwrap()
                .to_string(),
            "6.0.9126.1"
        );
        assert_eq!(version_from_title("Some Update"), None);
        assert_eq!(version_from_title("Update 2021"), None);
    }

    #[test]
    fn js_strings() {
        assert_eq!(js_string(" 'a\\'b';").as_deref(), Some("a'b"));
        assert_eq!(js_string("'unterminated"), None);
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        assert!(parse_search("<html><body>maintenance</body></html>").is_err());
        assert!(parse_details("").is_err());
        assert!(
            parse_download_dialog(
                "<script>downloadInformation[0].files[99999999999999999999].url = 'x';</script>"
            )
            .is_err()
        );
    }
}
