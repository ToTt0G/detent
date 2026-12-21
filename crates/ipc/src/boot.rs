//! When Windows last started, for telling whether the PC has restarted
//! since a batch asked for a restart (`detent_core::journal::BatchRecord::boot_time`).

use detent_core::journal::Timestamp;

/// When the system last started (now − uptime), in seconds since the Unix
/// epoch; `None` where it can't be read.
///
/// On Windows the uptime is `GetTickCount64`, which keeps counting through
/// sleep, hibernation and a Fast Startup "shut down": those don't load
/// drivers again, so only a real restart gives a new boot time.
#[must_use]
pub fn boot_time() -> Option<Timestamp> {
    let up = uptime_secs()?;
    let now = Timestamp::now().0;
    (now > 0).then(|| Timestamp(now.saturating_sub(up)))
}

#[cfg(windows)]
#[allow(unsafe_code, reason = "GetTickCount64 has no safe std equivalent")]
fn uptime_secs() -> Option<u64> {
    // SAFETY: GetTickCount64 takes no arguments and has no preconditions.
    Some(unsafe { windows::Win32::System::SystemInformation::GetTickCount64() } / 1000)
}

#[cfg(target_os = "linux")]
fn uptime_secs() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/uptime").ok()?;
    let secs = s.split_whitespace().next()?.split('.').next()?;
    secs.parse().ok()
}

#[cfg(not(any(windows, target_os = "linux")))]
fn uptime_secs() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(any(windows, target_os = "linux"))]
    fn boot_time_is_stable_and_in_the_past() {
        let a = super::boot_time().unwrap();
        let b = super::boot_time().unwrap();
        assert!(a.0 > 0 && a <= detent_core::journal::Timestamp::now());
        assert!(a.0.abs_diff(b.0) <= 2);
    }
}
