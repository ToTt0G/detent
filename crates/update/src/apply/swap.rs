//! Replacing the installed files with a new version's, so that Detent can
//! start at every instant and a half-done swap is always put right.
//!
//! **One file at a time.** `current\` is never renamed: with it gone, even
//! for a moment, nothing of Detent could start any more, not even to repair
//! itself. Each file is moved over the old one instead, which NTFS does as
//! one step: the path names the old file or the new one, never nothing.
//! (One exception: putting back the file of a program that is running, which
//! Windows doesn't let anyone replace, takes two renames. That happens only
//! while an interrupted swap is being repaired, mostly to the helper that
//! does it.)
//!
//! **The app goes last.** Until `current\detent-app.exe` is replaced, the
//! installed version is the old one, and the swap can only be undone. Once
//! it is, every other file is new too. So a computer that loses power
//! mid-swap comes back with an app that starts, and the files that are
//! already new are put back ([`recover`]) the next time the elevated helper
//! runs: for the next driver install, or the next try at the update.
//!
//! Everything is prepared, checked and flushed to disk before the first
//! file is replaced, in `<root>\update-swap`, on the same volume and under
//! the install folder's own permissions:
//!
//! | In `update-swap` | What |
//! |---|---|
//! | `new\` | the files to put in place, laid out as below the root |
//! | `old\` | copies of the files they replace |
//! | `plan.json` | prepared; nothing is replaced yet |
//! | `journal.json` | the same file, renamed when the first replacement starts, and deleted once the swap is over |
//! | `aside\` | files that were running when they had to be put back |
//!
//! MSI upgrades and uninstalls remove the root, and this folder with it, so
//! a journal never outlives the install it describes.
//!
//! This module is plain file work, so its tests stop it at every step on
//! any OS. What needs Windows is behind [`Disk`] and in `super::win`.

use std::{
    fs,
    io::{self, Write as _},
    path::{Path, PathBuf},
};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::{UpdateError, package};

/// Folder under the install root for a swap in progress.
pub(crate) const SWAP_DIR: &str = "update-swap";
/// Replaced last: its version is the installed version.
pub(crate) const APP: &str = "current/detent-app.exe";
/// The last files, in this order; all others go first.
const LAST: [&str; 3] = ["current/detent.exe", "current/detent-helper.exe", APP];

const PLAN: &str = "plan.json";
const JOURNAL: &str = "journal.json";
/// A plan is ~200 bytes a file.
const MAX_PLAN_BYTES: u64 = 4 * 1024 * 1024;

/// One file to replace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Item {
    /// Below the install root, with `/`.
    pub(crate) path: String,
    pub(crate) new_sha256: String,
    /// `None`: the old version has no such file.
    pub(crate) old_sha256: Option<String>,
}

/// What a swap does; as `journal.json`, a swap that has begun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Plan {
    from: String,
    to: String,
    /// In order; [`APP`] is last.
    pub(crate) items: Vec<Item>,
    /// Files of the old version that the new one doesn't have. Deleted at
    /// the end; harmless until then.
    remove: Vec<String>,
    /// The swap is being undone, whatever is in place now.
    undo: bool,
}

impl Plan {
    pub(crate) fn from(&self) -> Result<Version, UpdateError> {
        parse_version(&self.from)
    }
    pub(crate) fn to(&self) -> Result<Version, UpdateError> {
        parse_version(&self.to)
    }
}

fn parse_version(v: &str) -> Result<Version, UpdateError> {
    Version::parse(v).map_err(|e| UpdateError::Apply(format!("the update's plan: {v:?}: {e}")))
}

/// The steps that change something, so Windows can do them its way and the
/// tests can stop at each.
pub(crate) trait Disk {
    /// Moves `from` over `to` (which may not exist yet) in one step.
    fn replace(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Like [`Disk::replace`], when `to` may be a program that is running:
    /// that one is first moved to the unused path `aside`.
    fn replace_running(&self, from: &Path, to: &Path, aside: &Path) -> io::Result<()>;
    fn remove_file(&self, path: &Path) -> io::Result<()>;
    fn remove_dir_all(&self, dir: &Path) -> io::Result<()>;
}

/// The lowercase hex SHA-256 of the file at `path`, `None` if there is none.
fn sha256(path: &Path) -> Result<Option<String>, UpdateError> {
    match package::sha256_file(path) {
        Ok((sha, _)) => Ok(Some(sha)),
        Err(UpdateError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn swap_dir(root: &Path) -> PathBuf {
    root.join(SWAP_DIR)
}

/// A new file for the installed `path` (a prepared swap).
pub(crate) fn new_file(root: &Path, path: &str) -> PathBuf {
    swap_dir(root).join("new").join(path)
}

/// Writes `plan` as `name`, whole or not at all.
fn write_plan(root: &Path, name: &str, plan: &Plan, disk: &dyn Disk) -> Result<(), UpdateError> {
    let path = swap_dir(root).join(name);
    let tmp = path.with_extension("tmp");
    let bytes = serde_json::to_vec_pretty(plan).map_err(|e| UpdateError::Apply(e.to_string()))?;
    let write = || {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        disk.replace(&tmp, &path)
    };
    write().map_err(|e| UpdateError::io(&path, e))
}

/// Reads `name`; `None` if there is no such file.
fn read_plan(root: &Path, name: &str) -> Result<Option<Plan>, UpdateError> {
    let path = swap_dir(root).join(name);
    let bytes = match super::read_capped(&path, MAX_PLAN_BYTES) {
        Ok(b) => b,
        Err(UpdateError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| UpdateError::Apply(format!("{}: {e}", path.display())))
}

/// The prepared swap in `root`.
pub(crate) fn plan(root: &Path) -> Result<Plan, UpdateError> {
    read_plan(root, PLAN)?.ok_or_else(|| UpdateError::Apply("no update is prepared".into()))
}

/// Every file below `dir`, as paths below it with `/`.
fn files_below(dir: &Path) -> Result<Vec<String>, UpdateError> {
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| io::Error::other(format!("odd file name {name:?}")))?;
            let path = format!("{prefix}{name}");
            // Not followed when it is a link.
            if entry.file_type()?.is_dir() {
                walk(&entry.path(), &format!("{path}/"), out)?;
            } else {
                out.push(path);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, "", &mut out).map_err(|e| UpdateError::io(dir, e))?;
    Ok(out)
}

/// Unpacks the verified package `pkg` next to the installed version `from`,
/// copies what it will replace, and writes the plan. Nothing installed
/// changes; on an error, [`discard`] removes what was prepared.
pub(crate) fn prepare(
    root: &Path,
    pkg: &Path,
    from: &Version,
    to: &Version,
    disk: &dyn Disk,
) -> Result<Plan, UpdateError> {
    let dir = swap_dir(root);
    let (new, old) = (dir.join("new"), dir.join("old"));
    for d in [&dir, &new, &old] {
        // `recover` has cleared the folder; only `aside` may be left in it.
        match fs::create_dir(d) {
            Err(e) if d == &dir && e.kind() == io::ErrorKind::AlreadyExists => {}
            r => r.map_err(|e| UpdateError::io(d, e))?,
        }
    }
    let mut files = package::unpack(pkg, &new)?;
    let installed = files_below(&root.join("current"))?;
    let remove = installed
        .into_iter()
        .map(|p| format!("current/{p}"))
        .filter(|p| !files.iter().any(|(f, _)| f.eq_ignore_ascii_case(p)))
        .collect();
    files.sort_by_key(|(path, _)| LAST.iter().position(|l| l == path).map_or(0, |i| i + 1));
    let mut items = Vec::new();
    for (path, new_sha256) in files {
        let at = root.join(&path);
        let old_sha256 = sha256(&at)?;
        if old_sha256.as_ref() == Some(&new_sha256) {
            continue;
        }
        if let Some(sha) = &old_sha256 {
            copy_flushed(&at, &old.join(&path), sha)?;
        }
        items.push(Item {
            path,
            new_sha256,
            old_sha256,
        });
    }
    if items.last().is_none_or(|i| i.path != APP) {
        return Err(UpdateError::BadPackage(
            "it has the same app as the installed version".into(),
        ));
    }
    let plan = Plan {
        from: from.to_string(),
        to: to.to_string(),
        items,
        remove,
        undo: false,
    };
    write_plan(root, PLAN, &plan, disk)?;
    Ok(plan)
}

/// Copies `from` to the new file `to`, flushes it, and checks that it is
/// `expect`.
fn copy_flushed(from: &Path, to: &Path, expect: &str) -> Result<(), UpdateError> {
    if let Some(dir) = to.parent() {
        fs::create_dir_all(dir).map_err(|e| UpdateError::io(dir, e))?;
    }
    let copy = || {
        fs::copy(from, to)?;
        fs::OpenOptions::new().write(true).open(to)?.sync_all()
    };
    copy().map_err(|e| UpdateError::io(from, e))?;
    if sha256(to)?.as_deref() == Some(expect) {
        Ok(())
    } else {
        Err(UpdateError::Apply(format!(
            "{} changed while it was copied",
            from.display()
        )))
    }
}

/// Is everything still as [`prepare`] left it?
pub(crate) fn check_prepared(root: &Path, plan: &Plan) -> Result<(), UpdateError> {
    let changed = |p: &Path| UpdateError::Apply(format!("{} has changed", p.display()));
    for item in &plan.items {
        let new = new_file(root, &item.path);
        if sha256(&new)?.as_ref() != Some(&item.new_sha256) {
            return Err(changed(&new));
        }
        let at = root.join(&item.path);
        if sha256(&at)? != item.old_sha256 {
            return Err(changed(&at));
        }
        let old = swap_dir(root).join("old").join(&item.path);
        if sha256(&old)? != item.old_sha256 {
            return Err(changed(&old));
        }
    }
    Ok(())
}

/// Puts the new files in place. `Ok`: all of them are; the caller checks
/// that the new version works, then calls [`finish`] or [`undo`]. `Err`: the
/// old version is back (if even that failed, the journal stays for
/// [`recover`]).
pub(crate) fn swap(root: &Path, plan: &Plan, disk: &dyn Disk) -> Result<(), UpdateError> {
    let dir = swap_dir(root);
    disk.replace(&dir.join(PLAN), &dir.join(JOURNAL))
        .map_err(|e| UpdateError::io(&dir, e))?;
    for item in &plan.items {
        let to = root.join(&item.path);
        let put = || {
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            disk.replace(&new_file(root, &item.path), &to)
        };
        if let Err(e) = put() {
            let e = UpdateError::io(&to, e);
            return Err(match undo(root, plan, disk) {
                Ok(()) => e,
                Err(u) => UpdateError::Apply(format!("{e}; putting the old files back: {u}")),
            });
        }
    }
    Ok(())
}

/// Puts every old file back, the app first, and clears up.
pub(crate) fn undo(root: &Path, plan: &Plan, disk: &dyn Disk) -> Result<(), UpdateError> {
    // Said first: from here on, `recover` goes back even if the new app is
    // in place.
    let plan = Plan {
        undo: true,
        ..plan.clone()
    };
    write_plan(root, JOURNAL, &plan, disk)?;
    let mut first_error = None;
    for (n, item) in plan.items.iter().enumerate().rev() {
        if let Err(e) = put_back(root, item, n, disk) {
            first_error.get_or_insert(e);
        }
    }
    match first_error {
        None => clear(root, disk),
        Some(e) => Err(e),
    }
}

fn put_back(root: &Path, item: &Item, n: usize, disk: &dyn Disk) -> Result<(), UpdateError> {
    let at = root.join(&item.path);
    let now = sha256(&at)?;
    if now == item.old_sha256 {
        return Ok(());
    }
    let Some(old_sha256) = &item.old_sha256 else {
        return disk.remove_file(&at).map_err(|e| UpdateError::io(&at, e));
    };
    let old = swap_dir(root).join("old").join(&item.path);
    if sha256(&old)?.as_ref() != Some(old_sha256) {
        return Err(UpdateError::Apply(format!("{} is damaged", old.display())));
    }
    let aside = swap_dir(root).join("aside");
    fs::create_dir_all(&aside).map_err(|e| UpdateError::io(&aside, e))?;
    let aside = aside.join(format!("{}-{n}", std::process::id()));
    disk.replace_running(&old, &at, &aside)
        .map_err(|e| UpdateError::io(&at, e))
}

/// The new version is in place and works: deletes what it doesn't have, and
/// clears up.
pub(crate) fn finish(root: &Path, plan: &Plan, disk: &dyn Disk) -> Result<(), UpdateError> {
    for path in &plan.remove {
        // A leftover file of the old version does no harm.
        let _ = disk.remove_file(&root.join(path));
    }
    clear(root, disk)
}

/// Removes the swap folder, the journal first: without one, whatever is
/// left is only litter.
fn clear(root: &Path, disk: &dyn Disk) -> Result<(), UpdateError> {
    let dir = swap_dir(root);
    for name in [JOURNAL, PLAN] {
        match disk.remove_file(&dir.join(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(UpdateError::io(dir.join(name), e));
            }
            _ => {}
        }
    }
    if dir.is_dir() && disk.remove_dir_all(&dir).is_err() {
        // A file set aside is still running; the next `recover` gets it.
        for name in ["new", "old"] {
            let d = dir.join(name);
            if d.is_dir() {
                disk.remove_dir_all(&d)
                    .map_err(|e| UpdateError::io(&d, e))?;
            }
        }
    }
    Ok(())
}

/// Removes a prepared swap that didn't begin. Does nothing to one that did.
pub(crate) fn discard(root: &Path, disk: &dyn Disk) {
    if !swap_dir(root).join(JOURNAL).exists() {
        let _ = clear(root, disk);
    }
}

/// Is there anything for [`recover`] to look at?
pub(crate) fn needs_recovery(root: &Path) -> bool {
    fs::symlink_metadata(swap_dir(root)).is_ok()
}

/// What [`recover`] found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Recovered {
    /// No swap had begun (litter, if any, is gone).
    Nothing,
    /// A swap was cut short: the old version's files are back.
    PutBack,
    /// A swap was complete but not finished: it now is.
    Finished(Version),
}

/// Puts an interrupted swap right. `works` decides whether a new version
/// that is completely in place may stay.
pub(crate) fn recover(
    root: &Path,
    disk: &dyn Disk,
    works: &dyn Fn(&Version) -> Result<(), UpdateError>,
) -> Result<Recovered, UpdateError> {
    if !needs_recovery(root) {
        return Ok(Recovered::Nothing);
    }
    let journal = match read_plan(root, JOURNAL) {
        Ok(j) => j,
        Err(e @ UpdateError::Io { .. }) => return Err(e),
        // A journal is written whole or not at all, so one that doesn't
        // parse is not ours: nothing it says can be used.
        Err(_) => None,
    };
    let Some(plan) = journal else {
        clear(root, disk)?;
        return Ok(Recovered::Nothing);
    };
    let Some(app) = plan.items.last().filter(|i| i.path == APP) else {
        clear(root, disk)?;
        return Ok(Recovered::Nothing);
    };
    let now = sha256(&root.join(APP))?;
    if now.as_ref() == Some(&app.new_sha256) && !plan.undo {
        let to = plan.to()?;
        if works(&to).is_ok() {
            finish(root, &plan, disk)?;
            return Ok(Recovered::Finished(to));
        }
    } else if now.is_some() && now != app.old_sha256 && now.as_ref() != Some(&app.new_sha256) {
        // Another version was installed since: the journal isn't about it.
        clear(root, disk)?;
        return Ok(Recovered::Nothing);
    }
    undo(root, &plan, disk)?;
    Ok(Recovered::PutBack)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use std::{
        cell::Cell,
        collections::BTreeMap,
        panic::{AssertUnwindSafe, catch_unwind},
    };

    use super::*;
    use crate::package::tests::{detent_files, detent_pkg};

    /// Real files; stops (`panic!`, as if the power went) before change
    /// number `stop`, or fails to replace a path that contains `locked`.
    #[derive(Default)]
    struct TestDisk {
        done: Cell<usize>,
        stop: Option<usize>,
        locked: Option<&'static str>,
    }

    impl TestDisk {
        fn stopping_at(n: usize) -> Self {
            TestDisk {
                stop: Some(n),
                ..Default::default()
            }
        }
        fn step(&self) {
            if self.stop == Some(self.done.get()) {
                panic!("power cut");
            }
            self.done.set(self.done.get() + 1);
        }
    }

    impl Disk for TestDisk {
        fn replace(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.step();
            if self.locked.is_some_and(|l| to.ends_with(l)) {
                return Err(io::Error::other("in use"));
            }
            fs::rename(from, to)
        }
        fn replace_running(&self, from: &Path, to: &Path, _aside: &Path) -> io::Result<()> {
            self.step();
            fs::rename(from, to)
        }
        fn remove_file(&self, path: &Path) -> io::Result<()> {
            self.step();
            fs::remove_file(path)
        }
        fn remove_dir_all(&self, dir: &Path) -> io::Result<()> {
            self.step();
            fs::remove_dir_all(dir)
        }
    }

    type Tree = BTreeMap<String, Vec<u8>>;

    /// An install root with version 1, and a package of version 2.
    struct World {
        dir: PathBuf,
        root: PathBuf,
        pkg: PathBuf,
        old: Tree,
        new: Tree,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn v(n: u64) -> Version {
        Version::new(n, 0, 0)
    }

    fn tree(root: &Path) -> Tree {
        files_below(root)
            .unwrap()
            .into_iter()
            .map(|p| (p.clone(), fs::read(root.join(p)).unwrap()))
            .collect()
    }

    impl World {
        fn new(name: &str) -> World {
            let dir =
                std::env::temp_dir().join(format!("detent-swap-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let root = dir.join("root");
            fs::create_dir_all(&root).unwrap();
            // Version 1 has a file that 2 hasn't, and the other way round.
            let pkg1 = dir.join("1.nupkg");
            let mut files = detent_files("1");
            files.push(("lib/app/only-old.dll".into(), b"MZ only old".to_vec()));
            detent_pkg(&pkg1, &files);
            package::unpack(&pkg1, &root).unwrap();
            fs::write(root.join(".msi-installed"), b"").unwrap();
            let pkg = dir.join("2.nupkg");
            let mut files = detent_files("2");
            files.push(("lib/app/extra/only-new.dll".into(), b"MZ only new".to_vec()));
            detent_pkg(&pkg, &files);
            let new_root = dir.join("new-root");
            fs::create_dir_all(&new_root).unwrap();
            package::unpack(&pkg, &new_root).unwrap();
            fs::write(new_root.join(".msi-installed"), b"").unwrap();
            World {
                old: tree(&root),
                new: tree(&new_root),
                dir,
                root,
                pkg,
            }
        }

        fn prepare(&self) -> Plan {
            let plan = prepare(&self.root, &self.pkg, &v(1), &v(2), &TestDisk::default()).unwrap();
            check_prepared(&self.root, &plan).unwrap();
            plan
        }

        /// What the staged helper does.
        fn update(&self, plan: &Plan, disk: &TestDisk) -> Result<(), UpdateError> {
            swap(&self.root, plan, disk)?;
            finish(&self.root, plan, disk)
        }

        /// Detent can start: its programs are all there, and the app is one
        /// version, whole.
        fn assert_startable(&self) {
            let now = tree(&self.root);
            for p in package::INSTALLED_FILES {
                assert!(now[*p] == self.old[*p] || now[*p] == self.new[*p], "{p}");
            }
        }
    }

    #[test]
    fn replaces_everything_and_leaves_nothing() {
        let w = World::new("all");
        let plan = w.prepare();
        // Prepared only: nothing installed has changed.
        let mut now = tree(&w.root);
        now.retain(|p, _| !p.starts_with(SWAP_DIR));
        assert_eq!(now, w.old);
        // Unchanged files aren't touched; the app is last.
        let paths: Vec<&str> = plan.items.iter().map(|i| i.path.as_str()).collect();
        assert!(!paths.contains(&"Update.exe") && !paths.contains(&"current/LICENSE.txt"));
        assert_eq!(paths[paths.len() - 3..], LAST);
        assert_eq!(plan.remove, ["current/only-old.dll"]);

        w.update(&plan, &TestDisk::default()).unwrap();
        assert_eq!(tree(&w.root), w.new);
        assert!(!needs_recovery(&w.root));
    }

    /// The power goes before each change in turn. Detent always starts, and
    /// the next helper start leaves exactly the old or exactly the new
    /// version, even if the power goes again at any point of that.
    #[test]
    fn a_stop_at_any_step_is_put_right() {
        let quiet = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let run = catch_unwind(|| {
            let (mut old, mut new, mut second) = (0, 0, 0);
            for stop in 0.. {
                let w = World::new("stop");
                let plan = w.prepare();
                let disk = TestDisk::stopping_at(stop);
                if catch_unwind(AssertUnwindSafe(|| w.update(&plan, &disk).unwrap())).is_ok() {
                    // No step left to stop at.
                    assert!(stop > plan.items.len() + 2, "{stop}");
                    break;
                }
                w.assert_startable();
                for again in 0.. {
                    let disk = TestDisk::stopping_at(again);
                    let r = catch_unwind(AssertUnwindSafe(|| {
                        recover(&w.root, &disk, &|_| Ok(())).unwrap()
                    }));
                    w.assert_startable();
                    if r.is_ok() {
                        break;
                    }
                    second += 1;
                }
                assert!(!needs_recovery(&w.root), "{stop}");
                let now = tree(&w.root);
                if now == w.new {
                    new += 1;
                } else {
                    assert_eq!(now, w.old, "stopped at {stop}");
                    old += 1;
                }
            }
            assert!(old > 3 && new > 1 && second > 10, "{old} {new} {second}");
        });
        std::panic::set_hook(quiet);
        run.unwrap();
    }

    #[test]
    fn a_file_that_cannot_be_replaced_leaves_the_old_version() {
        for locked in ["Detent.exe", "current/detent-helper.exe", APP] {
            let w = World::new("locked");
            let plan = w.prepare();
            let disk = TestDisk {
                locked: Some(locked),
                ..Default::default()
            };
            assert!(swap(&w.root, &plan, &disk).is_err());
            assert_eq!(tree(&w.root), w.old, "{locked}");
        }
    }

    #[test]
    fn a_new_version_that_does_not_work_is_undone() {
        let w = World::new("broken");
        let plan = w.prepare();
        swap(&w.root, &plan, &TestDisk::default()).unwrap();
        undo(&w.root, &plan, &TestDisk::default()).unwrap();
        assert_eq!(tree(&w.root), w.old);

        // The same when only the next start finds out.
        let plan = w.prepare();
        swap(&w.root, &plan, &TestDisk::default()).unwrap();
        let broken = |_: &Version| Err(UpdateError::Unsupported);
        let r = recover(&w.root, &TestDisk::default(), &broken).unwrap();
        assert_eq!(r, Recovered::PutBack);
        assert_eq!(tree(&w.root), w.old);
    }

    #[test]
    fn recover_says_what_it_did() {
        let w = World::new("said");
        let ok = |_: &Version| Ok(());
        let disk = TestDisk::default();
        assert_eq!(recover(&w.root, &disk, &ok).unwrap(), Recovered::Nothing);
        // Prepared but never begun.
        w.prepare();
        assert_eq!(recover(&w.root, &disk, &ok).unwrap(), Recovered::Nothing);
        assert_eq!(tree(&w.root), w.old);
        // All in place, not finished.
        let plan = w.prepare();
        swap(&w.root, &plan, &disk).unwrap();
        assert_eq!(
            recover(&w.root, &disk, &ok).unwrap(),
            Recovered::Finished(v(2))
        );
        assert_eq!(tree(&w.root), w.new);
    }

    #[test]
    fn a_journal_about_another_version_is_dropped() {
        let w = World::new("stale");
        let plan = w.prepare();
        swap(&w.root, &plan, &TestDisk::default()).unwrap();
        // Someone installed version 3 over it.
        fs::write(w.root.join(APP), b"MZ 3").unwrap();
        let before = fs::read(w.root.join("current/detent.exe")).unwrap();
        let r = recover(&w.root, &TestDisk::default(), &|_| Ok(())).unwrap();
        assert_eq!(r, Recovered::Nothing);
        assert_eq!(fs::read(w.root.join(APP)).unwrap(), b"MZ 3");
        assert_eq!(fs::read(w.root.join("current/detent.exe")).unwrap(), before);
        assert!(!needs_recovery(&w.root));
    }

    #[test]
    fn changes_after_preparing_are_noticed() {
        let w = World::new("changed");
        let plan = w.prepare();
        for p in [
            new_file(&w.root, "current/detent.exe"),
            w.root.join(SWAP_DIR).join("old/current/detent.exe"),
            w.root.join("current/detent.exe"),
        ] {
            let was = fs::read(&p).unwrap();
            fs::write(&p, b"MZ other").unwrap();
            assert!(check_prepared(&w.root, &plan).is_err(), "{}", p.display());
            fs::write(&p, was).unwrap();
            check_prepared(&w.root, &plan).unwrap();
        }
        discard(&w.root, &TestDisk::default());
        assert_eq!(tree(&w.root), w.old);
    }

    #[test]
    fn the_same_app_is_no_update() {
        let w = World::new("same");
        let pkg = w.dir.join("same.nupkg");
        detent_pkg(&pkg, &detent_files("1"));
        let r = prepare(&w.root, &pkg, &v(1), &v(2), &TestDisk::default());
        assert!(matches!(r, Err(UpdateError::BadPackage(_))), "{r:?}");
    }
}
