// SPDX-License-Identifier: GPL-3.0-or-later
//! system-service-4 — systemd unit file inspection and verification.
//!
//! Real implementation inspired by `systemd-analyze verify(1)`,
//! `systemctl cat(1)` and systemd.unit(5):
//! - Parse unit files: `[Section]` headers, `Key=value` directives,
//!   `\` line continuations, `#`/`;` comments.
//! - Static lint rules: missing ExecStart for services, timers without
//!   any calendar/monotonic trigger, sockets without Listen*, invalid
//!   Restart=/Type= values, install section without WantedBy.
//! - Live verify backend: `systemd-analyze verify <unit>` diagnostics.
//! - `systemctl cat` merged-config view.
//!
//! Env: SIGMAOS_SYSTEMD_ANALYZE (default "systemd-analyze"),
//! SIGMAOS_SYSTEMCTL (default "systemctl").

#![forbid(unsafe_code)]
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn analyze_bin() -> String {
    std::env::var("SIGMAOS_SYSTEMD_ANALYZE").unwrap_or_else(|_| "systemd-analyze".into())
}
fn systemctl_bin() -> String {
    std::env::var("SIGMAOS_SYSTEMCTL").unwrap_or_else(|_| "systemctl".into())
}

#[derive(Debug)]
pub enum UnitError {
    Io(std::io::Error),
    Parse(String),
}
impl fmt::Display for UnitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io: {e}"),
            Self::Parse(s) => write!(f, "parse: {s}"),
        }
    }
}
impl std::error::Error for UnitError {}
impl From<std::io::Error> for UnitError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// A parsed unit file.
#[derive(Debug, Clone, Default)]
pub struct Unit {
    /// unit name without suffix path (e.g. "dbus.service")
    pub name: String,
    /// raw path it was loaded from
    pub path: PathBuf,
    /// section name -> list of (key, value) preserving order & dups
    pub sections: BTreeMap<String, Vec<(String, String)>>,
    /// unit type inferred from suffix
    pub kind: UnitKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnitKind {
    Service,
    Socket,
    Timer,
    Mount,
    Automount,
    Path,
    Target,
    Swap,
    Slice,
    Scope,
    Device,
    Snapshot,
    #[default]
    Other,
}

impl UnitKind {
    pub fn from_name(name: &str) -> Self {
        if name.ends_with(".service") {
            Self::Service
        } else if name.ends_with(".socket") {
            Self::Socket
        } else if name.ends_with(".timer") {
            Self::Timer
        } else if name.ends_with(".mount") {
            Self::Mount
        } else if name.ends_with(".automount") {
            Self::Automount
        } else if name.ends_with(".path") {
            Self::Path
        } else if name.ends_with(".target") {
            Self::Target
        } else if name.ends_with(".swap") {
            Self::Swap
        } else if name.ends_with(".slice") {
            Self::Slice
        } else if name.ends_with(".scope") {
            Self::Scope
        } else if name.ends_with(".device") {
            Self::Device
        } else if name.ends_with(".snapshot") {
            Self::Snapshot
        } else {
            Self::Other
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Socket => "socket",
            Self::Timer => "timer",
            Self::Mount => "mount",
            Self::Automount => "automount",
            Self::Path => "path",
            Self::Target => "target",
            Self::Swap => "swap",
            Self::Slice => "slice",
            Self::Scope => "scope",
            Self::Device => "device",
            Self::Snapshot => "snapshot",
            Self::Other => "other",
        }
    }
}

/// Parse a unit file body.
pub fn parse_unit(text: &str, path: &Path) -> Result<Unit, UnitError> {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let kind = UnitKind::from_name(&name);
    let mut u = Unit {
        name,
        path: path.to_path_buf(),
        kind,
        ..Default::default()
    };
    let mut section = String::new();
    let mut pending: Option<(String, String, String)> = None; // (section,key,value)

    for (ln, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        let ctx = || format!("{}:{}", path.display(), ln + 1);

        if let Some((sec, key, mut val)) = pending.take() {
            // continuation line
            let had_cont = line.ends_with('\\');
            let cont = line.trim_end_matches('\\').trim_end();
            val.push(' ');
            val.push_str(cont);
            if had_cont {
                pending = Some((sec, key, val));
            } else {
                u.sections
                    .entry(sec)
                    .or_default()
                    .push((key, val.trim().to_string()));
            }
            continue;
        }

        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let Some(end) = line.find(']') else {
                return Err(UnitError::Parse(format!("{}: unterminated section", ctx())));
            };
            section = line[1..end].trim().to_string();
            if section.is_empty() {
                return Err(UnitError::Parse(format!("{}: empty section", ctx())));
            }
            u.sections.entry(section.clone()).or_default();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_string();
            let mut val = v.trim().to_string();
            if val.ends_with('\\') {
                val = val.trim_end_matches('\\').trim_end().to_string();
                pending = Some((section.clone(), key, val));
                continue;
            }
            u.sections
                .entry(section.clone())
                .or_default()
                .push((key, val));
            continue;
        }
        return Err(UnitError::Parse(format!(
            "{}: malformed line {line:?}",
            ctx()
        )));
    }
    if pending.is_some() {
        return Err(UnitError::Parse(format!(
            "{}: dangling continuation",
            path.display()
        )));
    }
    Ok(u)
}

/// Load a unit file from disk.
pub fn load_unit(path: &Path) -> Result<Unit, UnitError> {
    let text = fs::read_to_string(path)?;
    parse_unit(&text, path)
}

impl Unit {
    /// All values for a key within a section.
    pub fn get_all(&self, section: &str, key: &str) -> Vec<&str> {
        self.sections
            .get(section)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|(k, _)| k == key)
                    .map(|(_, v)| v.as_str())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// First value for a key within a section.
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.get_all(section, key).into_iter().next()
    }

    /// Dependency directives from [Unit]: Requires/Wants/After/Before/
    /// Conflicts/PartOf, each may appear multiple times and values are
    /// space-separated unit lists.
    pub fn deps(&self) -> BTreeMap<&'static str, Vec<String>> {
        let mut out: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
        let unit_sec = self.sections.get("Unit");
        let Some(entries) = unit_sec else { return out };
        for (k, v) in entries {
            let key = match k.as_str() {
                "Requires" => "Requires",
                "Wants" => "Wants",
                "After" => "After",
                "Before" => "Before",
                "Conflicts" => "Conflicts",
                "PartOf" => "PartOf",
                _ => continue,
            };
            for tok in v.split_whitespace() {
                out.entry(key).or_default().push(tok.to_string());
            }
        }
        out
    }

    /// True when the unit has any Exec* directive in [Service].
    pub fn has_exec(&self) -> bool {
        self.sections
            .get("Service")
            .is_some_and(|e| e.iter().any(|(k, _)| k.starts_with("Exec")))
    }
}

/// A lint finding.
#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub rule: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Warn,
    Error,
}
impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

const VALID_RESTART: &[&str] = &[
    "no",
    "on-success",
    "on-failure",
    "on-abnormal",
    "on-watchdog",
    "on-abort",
    "always",
];
const VALID_TYPES: &[&str] = &[
    "simple",
    "exec",
    "forking",
    "oneshot",
    "dbus",
    "notify",
    "notify-reload",
    "idle",
];

/// Static lint of a parsed unit (systemd-analyze verify complements
/// this with deeper semantic checks).
pub fn lint(u: &Unit) -> Vec<Finding> {
    let mut f = Vec::new();
    let push = |f: &mut Vec<Finding>, sev: Severity, rule: &'static str, msg: String| {
        f.push(Finding {
            severity: sev,
            rule,
            message: msg,
        });
    };

    match u.kind {
        UnitKind::Service => {
            if !u.has_exec() {
                push(
                    &mut f,
                    Severity::Error,
                    "missing-exec",
                    format!("{}: [Service] has no Exec* directive", u.name),
                );
            }
            if let Some(t) = u.get("Service", "Type") {
                if !VALID_TYPES.contains(&t) {
                    push(
                        &mut f,
                        Severity::Warn,
                        "bad-type",
                        format!("{}: unknown Type={t:?}", u.name),
                    );
                }
            }
            if let Some(r) = u.get("Service", "Restart") {
                if !VALID_RESTART.contains(&r) {
                    push(
                        &mut f,
                        Severity::Warn,
                        "bad-restart",
                        format!("{}: unknown Restart={r:?}", u.name),
                    );
                }
            }
        }
        UnitKind::Timer => {
            let has_trigger = [
                "OnCalendar",
                "OnBootSec",
                "OnStartupSec",
                "OnUnitActiveSec",
                "OnUnitInactiveSec",
                "OnActiveSec",
            ]
            .iter()
            .any(|k| !u.get_all("Timer", k).is_empty());
            if !has_trigger {
                push(
                    &mut f,
                    Severity::Error,
                    "missing-trigger",
                    format!("{}: [Timer] has no On* trigger directive", u.name),
                );
            }
            if u.get("Timer", "Unit").is_none() {
                push(
                    &mut f,
                    Severity::Warn,
                    "implicit-unit",
                    format!("{}: no Unit= — defaults to same-name .service", u.name),
                );
            }
        }
        UnitKind::Socket => {
            let listens = [
                "ListenStream",
                "ListenDatagram",
                "ListenSequentialPacket",
                "ListenFIFO",
                "ListenSpecial",
                "ListenNetlink",
                "ListenUSBFunction",
                "ListenVMClock",
            ];
            if !listens.iter().any(|k| !u.get_all("Socket", k).is_empty()) {
                push(
                    &mut f,
                    Severity::Error,
                    "missing-listen",
                    format!("{}: [Socket] has no Listen* directive", u.name),
                );
            }
        }
        UnitKind::Path => {
            let watches = [
                "PathExists",
                "PathExistsGlob",
                "PathChanged",
                "PathModified",
                "DirectoryNotEmpty",
                "MakeDirectory",
                "DirectoryMode",
            ];
            if !watches.iter().any(|k| !u.get_all("Path", k).is_empty()) {
                push(
                    &mut f,
                    Severity::Error,
                    "missing-watch",
                    format!("{}: [Path] has no Path*/Directory* directive", u.name),
                );
            }
        }
        _ => {}
    }

    // [Install] without any target → unit can't be enabled
    if u.sections.contains_key("Install") {
        let wants = ["WantedBy", "RequiredBy", "Also", "Alias"];
        if !wants.iter().any(|k| !u.get_all("Install", k).is_empty()) {
            push(
                &mut f,
                Severity::Warn,
                "install-no-target",
                format!(
                    "{}: [Install] present but no WantedBy/RequiredBy/Alias",
                    u.name
                ),
            );
        }
    }

    // dependency units referenced but obviously malformed (no suffix)
    for units in u.deps().values() {
        for unit in units {
            if !unit.contains('.') {
                push(
                    &mut f,
                    Severity::Warn,
                    "dep-no-suffix",
                    format!("{}: dependency {unit:?} has no unit-type suffix", u.name),
                );
            }
        }
    }
    f
}

/// Run `systemd-analyze verify` on a unit name/path.
/// Returns parsed diagnostics lines (stderr text).
pub fn analyze_verify(unit: &str) -> Result<Vec<String>, UnitError> {
    let out = Command::new(analyze_bin())
        .args(["verify", unit])
        .output()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

/// `systemctl cat <unit>` — merged effective config.
pub fn systemctl_cat(unit: &str) -> Result<String, UnitError> {
    let out = Command::new(systemctl_bin()).args(["cat", unit]).output()?;
    if !out.status.success() {
        return Err(UnitError::Parse(format!(
            "systemctl cat {unit}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Default unit search dirs for scanning.
pub fn default_unit_dirs() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/etc/systemd/system"),
        PathBuf::from("/usr/lib/systemd/system"),
        PathBuf::from("/run/systemd/system"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sections_and_cont() {
        let t = "[Unit]\nDescription = test \\\n  continued\nAfter=network.target\n\n[Service]\nExecStart=/bin/true\nRestart=always\n";
        let u = parse_unit(t, Path::new("/x/foo.service")).unwrap();
        assert_eq!(u.kind, UnitKind::Service);
        assert_eq!(u.get("Unit", "Description"), Some("test continued"));
        assert_eq!(u.get("Service", "ExecStart"), Some("/bin/true"));
        assert!(u.has_exec());
    }

    #[test]
    fn kind_from_suffix() {
        assert_eq!(UnitKind::from_name("a.timer"), UnitKind::Timer);
        assert_eq!(UnitKind::from_name("b.socket"), UnitKind::Socket);
        assert_eq!(UnitKind::from_name("c.service"), UnitKind::Service);
        assert_eq!(UnitKind::from_name("d.target"), UnitKind::Target);
        assert_eq!(UnitKind::from_name("weird"), UnitKind::Other);
    }

    #[test]
    fn lint_service_missing_exec() {
        let u = parse_unit("[Service]\nType=simple\n", Path::new("/x/bad.service")).unwrap();
        let f = lint(&u);
        assert!(f
            .iter()
            .any(|x| x.rule == "missing-exec" && x.severity == Severity::Error));
    }

    #[test]
    fn lint_timer_no_trigger() {
        let u = parse_unit("[Timer]\nUnit=x.service\n", Path::new("/x/t.timer")).unwrap();
        let f = lint(&u);
        assert!(f.iter().any(|x| x.rule == "missing-trigger"));
    }

    #[test]
    fn lint_timer_ok() {
        let u = parse_unit(
            "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n",
            Path::new("/x/t.timer"),
        )
        .unwrap();
        let f = lint(&u);
        assert!(!f.iter().any(|x| x.rule == "missing-trigger"));
    }

    #[test]
    fn lint_socket_no_listen() {
        let u = parse_unit("[Socket]\n", Path::new("/x/s.socket")).unwrap();
        assert!(lint(&u).iter().any(|x| x.rule == "missing-listen"));
    }

    #[test]
    fn lint_bad_restart() {
        let u = parse_unit(
            "[Service]\nExecStart=/bin/true\nRestart=bogus\n",
            Path::new("/x/s.service"),
        )
        .unwrap();
        assert!(lint(&u).iter().any(|x| x.rule == "bad-restart"));
    }

    #[test]
    fn deps_extract() {
        let u = parse_unit(
            "[Unit]\nRequires=a.service b.service\nWants=c.socket\nAfter=network.target\n",
            Path::new("/x/d.service"),
        )
        .unwrap();
        let d = u.deps();
        assert_eq!(d["Requires"], vec!["a.service", "b.service"]);
        assert_eq!(d["Wants"], vec!["c.socket"]);
        assert_eq!(d["After"], vec!["network.target"]);
    }

    #[test]
    fn malformed_line() {
        assert!(parse_unit("[Unit\nx=y\n", Path::new("/x/bad.service")).is_err());
        assert!(parse_unit("[Service]\nnot a directive\n", Path::new("/x/bad.service")).is_err());
    }
}
