//! The sandbox's host prerequisites (README "Sandbox host setup"), checked one by one so `init`
//! can name every unmet one with its fix (RUN-34 AC-4). `run` refuses on the first one it meets
//! (`Executor::new`); this reports them all up front.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::Problem;

/// Where the sandbox looks for its tools (as `Executor::new` does).
const TOOL_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// What the checks read from the host. [`RealHost`] reads this machine; tests pass a fake.
pub trait HostProbe {
    /// A file's contents, trimmed; `None` when it cannot be read (or does not exist).
    fn read(&self, path: &str) -> Option<String>;
    /// The tool `name` in [`TOOL_DIRS`], if installed there.
    fn tool(&self, name: &str) -> Option<PathBuf>;
    /// The first line `program --version` prints, if it runs.
    fn version_line(&self, program: &Path) -> Option<String>;
    /// The running kernel's release, `uname -r`.
    fn kernel_release(&self) -> String;
    /// Whether the user has a subordinate uid and gid range; the error says why not.
    fn subordinate_range(&self) -> Result<(), String>;
}

/// This machine.
pub struct RealHost;

impl HostProbe for RealHost {
    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_owned())
    }

    fn tool(&self, name: &str) -> Option<PathBuf> {
        TOOL_DIRS
            .iter()
            .map(|d| Path::new(d).join(name))
            .find(|p| p.is_file())
    }

    fn version_line(&self, program: &Path) -> Option<String> {
        let out = Command::new(program)
            .arg("--version")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .ok()?;
        out.status.success().then(|| {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_owned()
        })
    }

    fn kernel_release(&self) -> String {
        rustix::system::uname()
            .release()
            .to_string_lossy()
            .into_owned()
    }

    fn subordinate_range(&self) -> Result<(), String> {
        savvagent_sandbox::SubordinateIds::for_current_user()
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

/// The first `major.minor` in `text` (the first word starting with a digit), as numbers.
pub fn major_minor(text: &str) -> Option<(u32, u32)> {
    let word = text
        .split_whitespace()
        .find(|w| w.starts_with(|c: char| c.is_ascii_digit()))?;
    let mut parts = word.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

fn problem(what: impl Into<String>, fix: impl Into<String>) -> Problem {
    Problem {
        what: what.into(),
        fix: fix.into(),
    }
}

/// Every unmet prerequisite, each named with the README's fix. Empty when the host is ready.
pub fn check(host: &dyn HostProbe) -> Vec<Problem> {
    let mut problems = Vec::new();

    let release = host.kernel_release();
    if major_minor(&release).is_none_or(|v| v < (5, 2)) {
        problems.push(problem(
            format!("Linux 5.2 or later (this kernel is {release})"),
            "upgrade the kernel",
        ));
    }

    // Unprivileged user namespaces: off when the limit is 0, or a distribution switch says so.
    let userns_off = host
        .read("/proc/sys/user/max_user_namespaces")
        .is_some_and(|v| v == "0")
        || host
            .read("/proc/sys/kernel/unprivileged_userns_clone")
            .is_some_and(|v| v != "1");
    if userns_off {
        problems.push(problem(
            "unprivileged user namespaces are disabled",
            "enable them: `sudo sysctl -w user.max_user_namespaces=<n>` (and \
             `kernel.unprivileged_userns_clone=1` where that switch exists), persisted in \
             /etc/sysctl.d/",
        ));
    }
    if host
        .read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_some_and(|v| v != "0")
    {
        problems.push(problem(
            "AppArmor restricts unprivileged user namespaces \
             (kernel.apparmor_restrict_unprivileged_userns)",
            "`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (persist it in \
             /etc/sysctl.d/), or ship an AppArmor profile for `unshare` that allows `userns`",
        ));
    }

    for tool in ["newuidmap", "newgidmap"] {
        if host.tool(tool).is_none() {
            problems.push(problem(
                format!("{tool} is not installed"),
                "install it (Debian/Ubuntu package `uidmap`, Fedora `shadow-utils`)",
            ));
        }
    }
    match host.tool("unshare") {
        None => problems.push(problem(
            "unshare is not installed",
            "install util-linux 2.38 or later",
        )),
        Some(unshare) => {
            let line = host.version_line(&unshare).unwrap_or_default();
            if major_minor(&line).is_none_or(|v| v < (2, 38)) {
                problems.push(problem(
                    "util-linux 2.38 or later (`unshare --map-users`)",
                    "upgrade util-linux to 2.38 or later",
                ));
            }
        }
    }
    if host.tool("ip").is_none() {
        problems.push(problem("ip is not installed", "install iproute2"));
    }
    if let Err(why) = host.subordinate_range() {
        problems.push(problem(
            format!("a subordinate uid and gid range ({why})"),
            "`sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 <runner-user>`",
        ));
    }
    for name in ["protected_hardlinks", "protected_symlinks"] {
        let path = format!("/proc/sys/fs/{name}");
        if host.read(&path).as_deref() != Some("1") {
            problems.push(problem(
                format!("fs.{name} is not 1"),
                format!("`sudo sysctl -w fs.{name}=1` (persist it in /etc/sysctl.d/)"),
            ));
        }
    }
    let git = host.tool("git");
    let git_version = git
        .as_deref()
        .and_then(|g| host.version_line(g))
        .and_then(|line| major_minor(&line));
    if git_version.is_none_or(|v| v < (2, 42)) {
        problems.push(problem(
            "git 2.42 or later in /usr/bin or /bin",
            "install or upgrade git",
        ));
    }
    problems
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    struct Fake {
        files: HashMap<&'static str, &'static str>,
        tools: Vec<&'static str>,
        versions: HashMap<&'static str, &'static str>,
        kernel: &'static str,
        subids: Result<(), String>,
    }

    impl Fake {
        fn ready() -> Self {
            Self {
                files: HashMap::from([
                    ("/proc/sys/user/max_user_namespaces", "63000"),
                    ("/proc/sys/fs/protected_hardlinks", "1"),
                    ("/proc/sys/fs/protected_symlinks", "1"),
                ]),
                tools: vec!["newuidmap", "newgidmap", "unshare", "ip", "git"],
                versions: HashMap::from([
                    ("unshare", "unshare from util-linux 2.40.2"),
                    ("git", "git version 2.47.1"),
                ]),
                kernel: "6.12.4-200.fc41.x86_64",
                subids: Ok(()),
            }
        }
    }

    impl HostProbe for Fake {
        fn read(&self, path: &str) -> Option<String> {
            self.files.get(path).map(|s| (*s).to_owned())
        }
        fn tool(&self, name: &str) -> Option<PathBuf> {
            self.tools
                .contains(&name)
                .then(|| PathBuf::from(format!("/usr/bin/{name}")))
        }
        fn version_line(&self, program: &Path) -> Option<String> {
            let name = program.file_name()?.to_str()?;
            self.versions.get(name).map(|s| (*s).to_owned())
        }
        fn kernel_release(&self) -> String {
            self.kernel.to_owned()
        }
        fn subordinate_range(&self) -> Result<(), String> {
            self.subids.clone()
        }
    }

    #[test]
    fn a_ready_host_has_no_problems() {
        assert!(check(&Fake::ready()).is_empty());
    }

    #[test]
    fn versions_are_read_from_the_first_numeric_word() {
        assert_eq!(major_minor("unshare from util-linux 2.40.2"), Some((2, 40)));
        assert_eq!(major_minor("git version 2.42.0"), Some((2, 42)));
        assert_eq!(major_minor("6.12.4-200.fc41.x86_64"), Some((6, 12)));
        assert_eq!(major_minor("5.2"), Some((5, 2)));
        assert_eq!(major_minor("garbage"), None);
        assert_eq!(major_minor("7"), None);
    }

    /// RUN-34 AC-4: every unmet prerequisite is named, each with the README's fix.
    #[test]
    fn every_unmet_prerequisite_is_named_with_its_fix() {
        let mut host = Fake::ready();
        host.kernel = "4.19.0";
        host.files.insert(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            "1",
        );
        host.files
            .insert("/proc/sys/kernel/unprivileged_userns_clone", "0");
        host.files.insert("/proc/sys/fs/protected_symlinks", "0");
        host.files.remove("/proc/sys/fs/protected_hardlinks");
        host.tools = vec!["unshare", "git"];
        host.versions
            .insert("unshare", "unshare from util-linux 2.37.4");
        host.versions.insert("git", "git version 2.39.5");
        host.subids = Err("no range for runner".into());
        let problems = check(&host);
        let text: Vec<String> = problems
            .iter()
            .map(|p| format!("{}: {}", p.what, p.fix))
            .collect();
        for expected in [
            "Linux 5.2",
            "user namespaces are disabled",
            "apparmor_restrict_unprivileged_userns=0",
            "newuidmap is not installed",
            "newgidmap is not installed",
            "`uidmap`",
            "util-linux 2.38",
            "ip is not installed: install iproute2",
            "usermod --add-subuids",
            "no range for runner",
            "fs.protected_hardlinks=1",
            "fs.protected_symlinks=1",
            "git 2.42",
        ] {
            assert!(
                text.iter().any(|t| t.contains(expected)),
                "{expected} missing from {text:#?}"
            );
        }
        assert_eq!(problems.len(), 11, "{text:#?}");
    }

    #[test]
    fn the_real_host_can_be_probed() {
        // Whatever this machine lacks, probing it must not fail or panic.
        let _ = check(&RealHost);
        assert!(!RealHost.kernel_release().is_empty());
    }
}
