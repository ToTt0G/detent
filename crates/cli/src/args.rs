//! Command-line arguments (clap derive). Parsing only: no I/O here, so the
//! whole grammar is unit-tested.

use std::num::NonZeroUsize;

use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};

/// `detent`: the lightweight Detent for people, scripts and AI agents.
#[derive(Parser, Debug, Clone, PartialEq, Eq)]
#[command(
    name = "detent",
    version,
    about = "Free, open-source Windows driver updater",
    long_about = "Free, open-source Windows driver updater.\n\n\
        Drivers change only when you confirm in Detent's own window. \
        Only install and undo change drivers, and install --dry-run only \
        shows what would happen. depot, sources, ignored and notify change \
        Detent's own settings; everything else only reads.",
    after_help = "Exit codes: 0 ok, 1 error, 2 usage, 3 some installs failed, \
        4 declined or cancelled, 5 unknown id, 6 not available here.\n\
        Docs: docs/CLI.md"
)]
pub struct Cli {
    /// Machine-readable output (a versioned JSON contract, see docs/CLI.md).
    #[arg(long, global = true)]
    pub json: bool,

    /// Use fake data instead of this PC: prototype (default), or a number of
    /// drivers (30, 300, ...). Never touches the system.
    #[arg(
        long,
        global = true,
        value_name = "SET",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "prototype",
        value_parser = parse_fake_set,
    )]
    pub fake: Option<FakeSet>,

    /// How fast fake work runs (testing aid).
    #[arg(long, global = true, value_enum, default_value_t = FakeTiming::Demo, hide = true)]
    pub fake_timing: FakeTiming,

    /// With --fake: install, undo and read history through the helper's
    /// `--fake --test-unelevated` mode (its own pipe, no UAC, fake installs)
    /// instead of in-process fakes. Testing aid for the helper path.
    #[arg(long, global = true, hide = true, requires = "fake")]
    pub test_helper: bool,

    #[command(subcommand)]
    pub command: Command,
}

/// The fake data set chosen with `--fake[=SET]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeSet {
    /// The design prototype's five drivers plus up-to-date devices.
    Prototype,
    /// `n` generated drivers (deterministic).
    Generated(usize),
}

impl std::fmt::Display for FakeSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Prototype => f.write_str("prototype"),
            Self::Generated(n) => write!(f, "{n}"),
        }
    }
}

fn parse_fake_set(s: &str) -> Result<FakeSet, String> {
    if s.eq_ignore_ascii_case("prototype") {
        return Ok(FakeSet::Prototype);
    }
    match s.parse::<usize>() {
        Ok(n) if (1..=10_000).contains(&n) => Ok(FakeSet::Generated(n)),
        _ => Err("expected `prototype` or a number of drivers from 1 to 10000".into()),
    }
}

/// Fake timing presets (`detent_core::fake::FakeConfig`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FakeTiming {
    /// No delays.
    Instant,
    /// Four times faster than real.
    Demo,
    /// Roughly real time.
    Realistic,
}

/// Subcommands.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// List this PC's devices and their drivers (read-only, no network).
    Scan(ScanArgs),
    /// Search for driver updates (read-only).
    Updates(UpdatesArgs),
    /// Install updates. Detent's own window asks you to confirm first;
    /// --dry-run only shows what would be installed.
    Install(InstallArgs),
    /// Roll back a batch (default: the most recent one that can be undone).
    Undo {
        /// History entry number, as `detent history` shows it.
        batch: Option<u64>,
    },
    /// Show what Detent has changed.
    History {
        /// Only the newest N entries.
        #[arg(long, value_name = "N")]
        limit: Option<NonZeroUsize>,
    },
    /// Use your own driver server (see docs/DEPOT.md).
    #[command(subcommand)]
    Depot(DepotCommand),
    /// Where Detent looks for drivers: list them, switch one on or off.
    #[command(subcommand)]
    Sources(SourcesCommand),
    /// Devices whose updates are never offered: list them, add or remove one.
    #[command(subcommand)]
    Ignored(IgnoredCommand),
    /// Tell you about new drivers on your driver server (one Windows
    /// notification); --install-task runs this at logon and every 4 hours.
    Notify(NotifyArgs),
    /// Run the MCP server on stdin/stdout (read-only unless --allow-install).
    Mcp {
        /// Also offer install_updates and undo_last. Each install still waits
        /// for a person to confirm in Detent's own window.
        #[arg(long)]
        allow_install: bool,
    },
    /// Print a script that completes detent's commands in your shell.
    Completions {
        /// The shell to complete in.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

/// `detent scan` arguments.
#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct ScanArgs {
    /// Only devices without a working driver or with another problem.
    #[arg(long)]
    pub problems_only: bool,

    /// Only this category, e.g. display (repeatable).
    #[arg(long, value_name = "NAME")]
    pub category: Vec<String>,

    /// Only devices with this text in the name, manufacturer, driver or
    /// hardware ids.
    #[arg(long, value_name = "TEXT")]
    pub query: Option<String>,
}

/// `detent updates` arguments.
#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct UpdatesArgs {
    /// Only this category, e.g. display (repeatable).
    #[arg(long, value_name = "NAME")]
    pub category: Vec<String>,

    /// Only updates with this text in the device name, title, provider or
    /// ids.
    #[arg(long, value_name = "TEXT")]
    pub query: Option<String>,
}

/// The completion script for `shell`.
#[must_use]
pub fn completions(shell: clap_complete::Shell) -> Vec<u8> {
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut visible(&Cli::command()), "detent", &mut script);
    script
}

/// `c` without its hidden (testing) flags, which `clap_complete` would
/// suggest. Only what completion scripts use is copied.
fn visible(c: &clap::Command) -> clap::Command {
    let mut v = clap::Command::new(c.get_name().to_owned())
        .args(c.get_arguments().filter(|a| !a.is_hide_set()).cloned())
        .subcommands(c.get_subcommands().map(visible));
    if let Some(about) = c.get_about() {
        v = v.about(about.clone());
    }
    if let Some(version) = c.get_version() {
        v = v.version(version.to_owned());
    }
    v
}

/// `detent depot` subcommands.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum DepotCommand {
    /// Pair with a driver server: the detent://pair link it printed, or its
    /// address and pairing code. Detent's helper asks you to allow the
    /// server.
    Pair {
        /// The address then the code (`drivers.example.com ABCD-EFGH`), or
        /// `detent://pair?url=…&code=…`.
        #[arg(value_name = "LINK | URL CODE", num_args = 1..=2, required = true)]
        link: Vec<String>,
    },
    /// Show the paired driver server and whether it answers.
    Status,
    /// Stop using the driver server; your earlier source settings come back.
    Unpair,
}

/// `detent sources` subcommands.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum SourcesCommand {
    /// Every source, and whether scans ask it.
    List,
    /// Switch a source on: catalog, nvidia, amd, intel, dell, hp, lenovo,
    /// asus, sdio, packs, or vendors (amd through sdio).
    Enable {
        /// The source's name, as `detent sources list` shows it.
        name: String,
    },
    /// Switch a source off (same names as enable).
    Disable {
        /// The source's name, as `detent sources list` shows it.
        name: String,
    },
    /// Choose NVIDIA's drivers: Game Ready, Studio, or none.
    Nvidia {
        #[arg(value_enum)]
        channel: NvidiaArg,
    },
    /// Folders of driver packs on this PC: list them, add or remove one.
    #[command(subcommand)]
    Packs(PacksCommand),
}

/// What `detent sources nvidia` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NvidiaArg {
    /// Game Ready drivers.
    #[value(alias = "game_ready")]
    GameReady,
    /// Studio drivers.
    Studio,
    /// Don't ask NVIDIA.
    Off,
}

/// `detent sources packs` subcommands.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum PacksCommand {
    /// Every folder, and whether you approved it.
    List,
    /// Search a folder of driver packs. Detent's own window asks you to
    /// approve it first.
    Add {
        /// A folder on this PC, holding `drivers` and `indexes`.
        folder: String,
    },
    /// Stop searching a folder, and take your approval back.
    Remove {
        /// The folder, as `detent sources packs list` shows it.
        folder: String,
    },
}

/// `detent ignored` subcommands.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum IgnoredCommand {
    /// The ignored devices.
    List,
    /// Never offer updates for a device (and any other with the same name).
    Add {
        /// The device's name or id, as `detent scan` shows it.
        device: String,
    },
    /// Offer a device's updates again.
    Remove {
        /// The device's name, as `detent ignored list` shows it.
        device: String,
    },
}

/// `detent notify` arguments.
#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
pub struct NotifyArgs {
    /// Run `detent notify` at logon and every 4 hours (a scheduled task for
    /// you only; no admin rights).
    #[arg(long, conflicts_with = "remove_task")]
    pub install_task: bool,
    /// Remove that scheduled task.
    #[arg(long)]
    pub remove_task: bool,
}

/// `detent install` arguments.
#[derive(Args, Debug, Clone, PartialEq, Eq, Default)]
#[command(group(
    clap::ArgGroup::new("what").required(true).multiple(true).args(["ids", "all", "category"])
))]
pub struct InstallArgs {
    /// Update ids from `detent updates`.
    #[arg(value_name = "ID", conflicts_with_all = ["all", "category", "skip"])]
    pub ids: Vec<String>,

    /// Every offered update except firmware.
    #[arg(long)]
    pub all: bool,

    /// Leave out an update id or a whole category (repeatable).
    #[arg(long, value_name = "ID|CATEGORY")]
    pub skip: Vec<String>,

    /// Only this category, e.g. display (repeatable; firmware still excluded).
    #[arg(long, value_name = "NAME")]
    pub category: Vec<String>,

    /// Don't retry a failed driver automatically (the CLI retries once).
    #[arg(long)]
    pub no_retry: bool,

    /// Only show what would be installed, in order. Installs nothing and
    /// opens no window.
    #[arg(long)]
    pub dry_run: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("detent").chain(args.iter().copied()))
    }

    #[test]
    fn verify_clap_definition() {
        Cli::command().debug_assert();
    }

    #[test]
    fn read_only_commands() {
        let c = parse(&["scan", "--json"]).unwrap();
        assert_eq!(c.command, Command::Scan(ScanArgs::default()));
        assert!(c.json);
        assert_eq!(c.fake, None);
        assert_eq!(
            parse(&["updates"]).unwrap().command,
            Command::Updates(UpdatesArgs::default())
        );
        assert_eq!(
            parse(&["history"]).unwrap().command,
            Command::History { limit: None }
        );
    }

    #[test]
    fn filters_and_limit() {
        assert_eq!(
            parse(&[
                "scan",
                "--problems-only",
                "--category",
                "usb",
                "--category",
                "audio",
                "--query",
                "intel"
            ])
            .unwrap()
            .command,
            Command::Scan(ScanArgs {
                problems_only: true,
                category: vec!["usb".into(), "audio".into()],
                query: Some("intel".into()),
            })
        );
        assert_eq!(
            parse(&["updates", "--category", "display", "--query", "geforce"])
                .unwrap()
                .command,
            Command::Updates(UpdatesArgs {
                category: vec!["display".into()],
                query: Some("geforce".into()),
            })
        );
        assert!(parse(&["updates", "--problems-only"]).is_err());
        assert_eq!(
            parse(&["history", "--limit", "3"]).unwrap().command,
            Command::History {
                limit: NonZeroUsize::new(3)
            }
        );
        assert!(parse(&["history", "--limit", "0"]).is_err());
        assert!(parse(&["history", "--limit", "-1"]).is_err());
    }

    #[test]
    fn dry_run_goes_with_every_way_to_choose() {
        for args in [
            &["install", "wu:a:1", "--dry-run"][..],
            &["install", "--all", "--skip", "usb", "--dry-run"],
            &["install", "--category", "audio", "--dry-run"],
        ] {
            let Command::Install(a) = parse(args).unwrap().command else {
                panic!("not install")
            };
            assert!(a.dry_run);
        }
        assert!(
            parse(&["install", "--dry-run"]).is_err(),
            "says nothing to install"
        );
    }

    #[test]
    fn completions_cover_the_commands_and_no_hidden_flag() {
        for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
            let Command::Completions { shell } = parse(&["completions", shell]).unwrap().command
            else {
                panic!("not completions")
            };
            let s = String::from_utf8(completions(shell)).unwrap();
            for word in [
                "scan",
                "completions",
                "dry-run",
                "problems-only",
                "json",
                "fake",
            ] {
                assert!(s.contains(word), "{shell}: {word}");
            }
            for hidden in ["fake-timing", "test-helper"] {
                assert!(!s.contains(hidden), "{shell}: {hidden}");
            }
        }
        assert!(parse(&["completions"]).is_err());
        assert!(parse(&["completions", "cmd"]).is_err());
    }

    #[test]
    fn fake_flag_forms() {
        assert_eq!(
            parse(&["--fake", "scan"]).unwrap().fake,
            Some(FakeSet::Prototype)
        );
        assert_eq!(
            parse(&["scan", "--fake"]).unwrap().fake,
            Some(FakeSet::Prototype)
        );
        assert_eq!(
            parse(&["updates", "--fake=300"]).unwrap().fake,
            Some(FakeSet::Generated(300))
        );
        assert_eq!(
            parse(&["updates", "--fake=Prototype"]).unwrap().fake,
            Some(FakeSet::Prototype)
        );
        assert!(parse(&["updates", "--fake=0"]).is_err());
        assert!(parse(&["updates", "--fake=lots"]).is_err());
        // `--fake 30` must not swallow the subcommand position.
        assert!(parse(&["--fake", "30", "updates"]).is_err());
    }

    #[test]
    fn install_by_ids() {
        let c = parse(&["install", "wu:a:1", "pack:b"]).unwrap();
        let Command::Install(a) = c.command else {
            panic!("not install")
        };
        assert_eq!(a.ids, ["wu:a:1", "pack:b"]);
        assert!(!a.all && a.skip.is_empty() && a.category.is_empty());
    }

    #[test]
    fn install_all_with_skips() {
        let c = parse(&["install", "--all", "--skip", "display", "--skip", "wu:x:1"]).unwrap();
        let Command::Install(a) = c.command else {
            panic!("not install")
        };
        assert!(a.all);
        assert_eq!(a.skip, ["display", "wu:x:1"]);
    }

    #[test]
    fn install_by_category() {
        let c = parse(&["install", "--category", "audio", "--no-retry"]).unwrap();
        let Command::Install(a) = c.command else {
            panic!("not install")
        };
        assert_eq!(a.category, ["audio"]);
        assert!(a.no_retry);
    }

    #[test]
    fn install_needs_something_and_no_mixing() {
        assert!(parse(&["install"]).is_err());
        assert!(parse(&["install", "wu:a:1", "--all"]).is_err());
        assert!(parse(&["install", "wu:a:1", "--skip", "x"]).is_err());
        assert!(parse(&["install", "--skip", "display"]).is_err());
    }

    #[test]
    fn undo_and_mcp() {
        assert_eq!(
            parse(&["undo"]).unwrap().command,
            Command::Undo { batch: None }
        );
        assert_eq!(
            parse(&["undo", "7"]).unwrap().command,
            Command::Undo { batch: Some(7) }
        );
        assert!(parse(&["undo", "seven"]).is_err());
        assert_eq!(
            parse(&["mcp"]).unwrap().command,
            Command::Mcp {
                allow_install: false
            }
        );
        assert_eq!(
            parse(&["mcp", "--allow-install"]).unwrap().command,
            Command::Mcp {
                allow_install: true
            }
        );
    }

    #[test]
    fn depot_and_notify() {
        assert_eq!(
            parse(&["depot", "pair", "detent://pair?url=http://d&code=X"])
                .unwrap()
                .command,
            Command::Depot(DepotCommand::Pair {
                link: vec!["detent://pair?url=http://d&code=X".into()]
            })
        );
        let Command::Depot(DepotCommand::Pair { link }) =
            parse(&["depot", "pair", "http://d:8740", "ABCD-1234"])
                .unwrap()
                .command
        else {
            panic!("not pair")
        };
        assert_eq!(link, ["http://d:8740", "ABCD-1234"]);
        assert!(parse(&["depot", "pair"]).is_err());
        assert!(parse(&["depot", "pair", "a", "b", "c"]).is_err());
        assert_eq!(
            parse(&["depot", "status"]).unwrap().command,
            Command::Depot(DepotCommand::Status)
        );
        assert_eq!(
            parse(&["depot", "unpair"]).unwrap().command,
            Command::Depot(DepotCommand::Unpair)
        );
        assert_eq!(
            parse(&["notify"]).unwrap().command,
            Command::Notify(NotifyArgs::default())
        );
        assert!(matches!(
            parse(&["notify", "--install-task"]).unwrap().command,
            Command::Notify(NotifyArgs {
                install_task: true,
                remove_task: false
            })
        ));
        assert!(parse(&["notify", "--install-task", "--remove-task"]).is_err());
    }

    #[test]
    fn sources_nvidia_and_packs() {
        for (arg, want) in [
            ("game-ready", NvidiaArg::GameReady),
            ("game_ready", NvidiaArg::GameReady),
            ("studio", NvidiaArg::Studio),
            ("off", NvidiaArg::Off),
        ] {
            assert_eq!(
                parse(&["sources", "nvidia", arg]).unwrap().command,
                Command::Sources(SourcesCommand::Nvidia { channel: want })
            );
        }
        assert!(parse(&["sources", "nvidia"]).is_err());
        assert!(parse(&["sources", "nvidia", "beta"]).is_err());
        let packs = |args: &[&str]| {
            parse(&[&["sources", "packs"], args].concat()).map(|c| match c.command {
                Command::Sources(SourcesCommand::Packs(p)) => p,
                other => panic!("not packs: {other:?}"),
            })
        };
        let folder = String::from(r"D:\Driver packs");
        assert_eq!(packs(&["list"]).unwrap(), PacksCommand::List);
        assert_eq!(
            packs(&["add", &folder]).unwrap(),
            PacksCommand::Add {
                folder: folder.clone()
            }
        );
        assert_eq!(
            packs(&["remove", &folder]).unwrap(),
            PacksCommand::Remove {
                folder: folder.clone()
            }
        );
        assert!(packs(&[]).is_err());
        assert!(packs(&["add"]).is_err());
        assert!(packs(&["remove"]).is_err());
    }

    #[test]
    fn ignored() {
        assert_eq!(
            parse(&["ignored", "list"]).unwrap().command,
            Command::Ignored(IgnoredCommand::List)
        );
        assert_eq!(
            parse(&["ignored", "add", "USB Receiver", "--json"])
                .unwrap()
                .command,
            Command::Ignored(IgnoredCommand::Add {
                device: "USB Receiver".into()
            })
        );
        assert_eq!(
            parse(&["ignored", "remove", "USB Receiver"])
                .unwrap()
                .command,
            Command::Ignored(IgnoredCommand::Remove {
                device: "USB Receiver".into()
            })
        );
        assert!(parse(&["ignored"]).is_err());
        assert!(parse(&["ignored", "add"]).is_err());
        assert!(parse(&["ignored", "remove"]).is_err());
    }

    #[test]
    fn test_helper_needs_fake() {
        assert!(parse(&["--test-helper", "install", "--all"]).is_err());
        assert!(
            parse(&["--test-helper", "--fake", "install", "--all"])
                .unwrap()
                .test_helper
        );
    }

    #[test]
    fn fake_timing_is_hidden_but_parses() {
        let c = parse(&["--fake-timing", "instant", "updates"]).unwrap();
        assert_eq!(c.fake_timing, FakeTiming::Instant);
    }
}
