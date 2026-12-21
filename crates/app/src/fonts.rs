//! The two bundled typefaces (SPEC §3), embedded in the binary.
//!
//! Static, Latin-subset instances of Instrument Sans (all text) and Bricolage
//! Grotesque (numerals), both SIL OFL 1.1. `assets/fonts/build-fonts.sh`
//! regenerates them from the Google Fonts sources; the licences sit next to them.

use std::borrow::Cow;

use gpui::{App, Font, FontFallbacks, FontFeatures, FontStyle, FontWeight, SharedString};

/// Family of every piece of text.
pub(crate) const TEXT: &str = "Instrument Sans";
/// Family of numerals (knob count and ETA at opsz 96, queue numbers at opsz 14).
pub(crate) const NUM: &str = "Bricolage Grotesque";
/// Bricolage Grotesque at opsz 22, for the list head's 22 px count: browsers
/// set the optical size to the font size, and opsz 96 there reads too tight.
pub(crate) const NUM_TEXT: &str = "Bricolage Grotesque Text";

const FILES: [&[u8]; 7] = [
    include_bytes!("../assets/fonts/InstrumentSans-Regular.ttf"),
    include_bytes!("../assets/fonts/InstrumentSans-Medium.ttf"),
    include_bytes!("../assets/fonts/InstrumentSans-SemiBold.ttf"),
    include_bytes!("../assets/fonts/BricolageGrotesque-Medium.ttf"),
    include_bytes!("../assets/fonts/BricolageGrotesque-SemiBold.ttf"),
    include_bytes!("../assets/fonts/BricolageGrotesque-Regular.ttf"),
    include_bytes!("../assets/fonts/BricolageGrotesqueText-Medium.ttf"),
];

/// Registers the bundled fonts with GPUI's text system.
pub(crate) fn register(cx: &App) -> anyhow::Result<()> {
    cx.text_system()
        .add_fonts(FILES.iter().map(|b| Cow::Borrowed(*b)).collect())
}

/// Tabular numerals everywhere (SPEC §3).
pub(crate) fn features() -> FontFeatures {
    FontFeatures(std::sync::Arc::new(vec![("tnum".into(), 1)]))
}

/// Segoe UI Variable, then Segoe UI, when a glyph is missing (device names
/// can contain anything).
pub(crate) fn fallbacks() -> FontFallbacks {
    FontFallbacks::from_fonts(vec!["Segoe UI Variable Text".into(), "Segoe UI".into()])
}

/// A font of `family` at `weight` with the app's features and fallbacks.
pub(crate) fn font(family: &'static str, weight: FontWeight) -> Font {
    Font {
        family: SharedString::new_static(family),
        features: features(),
        fallbacks: Some(fallbacks()),
        weight,
        style: FontStyle::Normal,
    }
}
