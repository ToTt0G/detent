//! Command-line options. The helper is started by the app or CLI
//! (`ShellExecuteExW` "runas"), never by people, so the options are few and
//! the dangerous ones are tied together.

use std::time::Duration;

/// Parsed options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// Use the fake PC (`FakeInstaller`): tests the pipe, the window and the
    /// journal without touching drivers.
    pub fake: bool,
    /// Allow running without elevation. Only together with `--fake`; uses a
    /// separate pipe name and a temporary journal.
    pub test_unelevated: bool,
    /// Exit after this long with nothing to do.
    pub idle_timeout: Duration,
}

/// Usage text (shown in the log on a bad command line).
pub const USAGE: &str = "detent-helper [--fake [--test-unelevated]] [--idle-timeout <seconds>]";

/// Parses `args` (without the program name).
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut out = Args {
        fake: false,
        test_unelevated: false,
        idle_timeout: crate::DEFAULT_IDLE_TIMEOUT,
    };
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--fake" => out.fake = true,
            "--test-unelevated" => out.test_unelevated = true,
            "--idle-timeout" => {
                let v = it
                    .next()
                    .ok_or("--idle-timeout needs a number of seconds")?;
                let secs: u64 = v
                    .parse()
                    .map_err(|_| format!("--idle-timeout: not a number: {v:?}"))?;
                if !(1..=24 * 3600).contains(&secs) {
                    return Err("--idle-timeout must be between 1 and 86400 seconds".into());
                }
                out.idle_timeout = Duration::from_secs(secs);
            }
            other => return Err(format!("unknown option {other:?}; usage: {USAGE}")),
        }
    }
    if out.test_unelevated && !out.fake {
        return Err("--test-unelevated works only with --fake".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn p(s: &[&str]) -> Result<Args, String> {
        parse(s.iter().map(|&x| x.to_owned()))
    }

    #[test]
    fn defaults_and_flags() {
        let a = p(&[]).unwrap();
        assert!(!a.fake && !a.test_unelevated);
        assert_eq!(a.idle_timeout, crate::DEFAULT_IDLE_TIMEOUT);
        let a = p(&["--fake", "--test-unelevated", "--idle-timeout", "30"]).unwrap();
        assert!(a.fake && a.test_unelevated);
        assert_eq!(a.idle_timeout, Duration::from_secs(30));
    }

    #[test]
    fn unelevated_only_with_fake() {
        assert!(
            p(&["--test-unelevated"])
                .unwrap_err()
                .contains("only with --fake")
        );
    }

    #[test]
    fn rejects_junk() {
        assert!(p(&["--idle-timeout"]).is_err());
        assert!(p(&["--idle-timeout", "0"]).is_err());
        assert!(p(&["--idle-timeout", "x"]).is_err());
        assert!(p(&["C:\\evil.inf"]).is_err());
    }
}
