//! What the app asks the OS directly (GPUI does not expose it).

/// Whether Windows asks for reduced motion ("Show animations in Windows" is
/// off; SPEC §11). Re-read whenever the window is activated, so a change in
/// Settings applies the next time the user comes back to the app.
#[cfg(windows)]
pub(crate) fn reduced_motion() -> bool {
    use windows::Win32::{
        Foundation::BOOL,
        UI::WindowsAndMessaging::{
            SPI_GETCLIENTAREAANIMATION, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
        },
    };
    let mut on = BOOL(1);
    // SAFETY: SPI_GETCLIENTAREAANIMATION writes one BOOL through pvParam, which
    // points at `on`, a live, properly aligned BOOL on this stack frame.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some(std::ptr::from_mut(&mut on).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    ok.is_ok() && !on.as_bool()
}

/// Other platforms are only used for development renders: never reduced.
#[cfg(not(windows))]
pub(crate) fn reduced_motion() -> bool {
    false
}
