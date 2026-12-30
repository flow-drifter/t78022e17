//! The command line (edge.md §15), parsed by hand to keep the dependency set minimal:
//!
//! ```text
//! picket-edge-update [--data-dir <dir>]   apply the pending release (the service only)
//! picket-edge-update install [--force]
//! picket-edge-update uninstall [--yes]
//! picket-edge-update units [--data-dir <dir>]
//! ```
//!
//! `picket-edge-update.service` passes the `data_dir` its units were written for. A run that took
//! it from an `edge.json` it can't read (it falls back to the default) or that changed since
//! `install` would find no `pending.json`, so the path unit would start it again and again.
//! The run passes the same directory to the new release's `units`, or the new edge would start in
//! another one.

use std::io::Write;
use std::path::Path;

use crate::fsx::Root;
use crate::install::{InstallOptions, install};
use crate::platform::{LAYOUT, Purpose, load_settings};
use crate::system::System;
use crate::uninstall::{UninstallOptions, uninstall};
use crate::update::{self, Env, RunEnd};
use crate::{guard, log, printable, units};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Update { data_dir: Option<String> },
    Install { force: bool },
    Uninstall(UninstallOptions),
    Units { data_dir: Option<String> },
    Help,
    Version,
}

pub const USAGE: &str = "\
usage:
  picket-edge-update [--data-dir <dir>]   apply the pending release; run by picket-edge-update.service only
  picket-edge-update install [--force]    as root: install or repair binaries, accounts, directories and units
  picket-edge-update uninstall [--yes]    as root: show what removing the edge would do; with --yes, remove it
      --keep-profile-objects              leave the Picket:Default: and Picket:Allow: groups and tags in UniFi
      --ignore-unifi-errors               go on when UniFi can't be cleaned up
      --ignore-ap-errors                  go on when an access point can't be cleaned
      --ignore-redirects                  go on although a NAT rule still redirects DNS to this gateway
      --ignore-gateway-guard              go on although picket-unifi-guard stays on this gateway
  picket-edge-update units                print the unit files this version writes, as JSON; changes nothing
      --data-dir <dir>                    write them for this directory instead of edge.json's data_dir
";

/// Parses the arguments after the program name.
pub fn parse<S: AsRef<str>>(args: &[S]) -> Result<Command, String> {
    let args: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
    let (sub, rest) = match args.first().copied() {
        Some("-h" | "--help" | "help") => return Ok(Command::Help),
        Some("-V" | "--version") => return Ok(Command::Version),
        Some(s @ ("install" | "uninstall" | "units")) => (Some(s), &args[1..]),
        _ => (None, &args[..]),
    };
    let mut data_dir = None;
    let mut force = false;
    let mut un = UninstallOptions::default();
    let mut it = rest.iter();
    while let Some(&a) = it.next() {
        let takes_dir = matches!(sub, None | Some("units"));
        let dir = if takes_dir && a == "--data-dir" {
            Some(*it.next().ok_or("--data-dir needs a directory")?)
        } else if takes_dir {
            a.strip_prefix("--data-dir=")
        } else {
            None
        };
        if let Some(d) = dir {
            if data_dir.is_some() {
                return Err("--data-dir given twice".into());
            }
            data_dir = Some(d.to_string());
        } else if a == "--force" && sub == Some("install") {
            force = true;
        } else if sub == Some("uninstall")
            && let Some(flag) = match a {
                "--yes" => Some(&mut un.yes),
                "--keep-profile-objects" => Some(&mut un.keep_profile_objects),
                "--ignore-unifi-errors" => Some(&mut un.ignore_unifi_errors),
                "--ignore-redirects" => Some(&mut un.ignore_redirects),
                "--ignore-gateway-guard" => Some(&mut un.ignore_gateway_guard),
                "--ignore-ap-errors" => Some(&mut un.ignore_ap_errors),
                _ => None,
            }
        {
            *flag = true;
        } else if sub.is_none() && !a.starts_with('-') {
            return Err(format!("unknown command {a:?}"));
        } else {
            return Err(format!("unexpected argument {a:?}"));
        }
    }
    Ok(match sub {
        Some("install") => Command::Install { force },
        Some("uninstall") => Command::Uninstall(un),
        Some("units") => Command::Units { data_dir },
        _ => Command::Update { data_dir },
    })
}

/// Runs a command line against a host and a root (`/` in production) and returns the exit code.
/// `exe_dir` is the directory holding this binary, where `install` finds the release's four
/// binaries.
pub fn run<S: AsRef<str>>(
    root: &Root,
    sys: &dyn System,
    exe_dir: Option<&Path>,
    args: &[S],
    out: &mut dyn Write,
) -> u8 {
    let cmd = match parse(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("picket-edge-update: {e}\n{USAGE}");
            return 2;
        }
    };
    match cmd {
        Command::Help => {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = write!(out, "{USAGE}");
            0
        }
        Command::Version => {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = writeln!(out, "picket-edge-update {}", crate::release_version());
            0
        }
        Command::Units { data_dir } => {
            let settings = load_settings(root, &LAYOUT, sys, Purpose::Units, data_dir.as_deref());
            let printed = settings.and_then(|settings| {
                let json = serde_json::to_string(&units::units_output(&settings))
                    .map_err(|e| crate::error::Error::msg(e.to_string()))?;
                writeln!(out, "{json}")?;
                Ok(())
            });
            match printed {
                Ok(()) => 0,
                Err(e) => {
                    log(&e.to_string());
                    1
                }
            }
        }
        Command::Install { force } => {
            let Some(src_dir) = exe_dir else {
                log("can't find this binary's directory, where install takes the binaries from");
                return 1;
            };
            let opts = InstallOptions {
                force,
                src_dir: src_dir.to_path_buf(),
                version: crate::release_version().to_string(),
            };
            match install(root, sys, &opts) {
                Ok(rep) => {
                    for a in &rep.actions {
                        #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
                        let _ = writeln!(out, "  {a}");
                    }
                    for w in &rep.warnings {
                        eprintln!("warning: {w}");
                    }
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
                    let _ = writeln!(
                        out,
                        "picket-edge {} installed{}",
                        rep.version,
                        if rep.actions.is_empty() {
                            " (nothing to change)"
                        } else {
                            ""
                        }
                    );
                    0
                }
                Err(e) => {
                    eprintln!("picket-edge-update install: {e}");
                    1
                }
            }
        }
        Command::Uninstall(opts) => {
            let mut say = |line: &str| {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
                let _ = writeln!(out, "{}", printable(line)).and_then(|()| out.flush());
            };
            match uninstall(root, sys, &opts, &mut say) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!(
                        "picket-edge-update uninstall: {}",
                        printable(&e.to_string().replace('\n', " "))
                    );
                    1
                }
            }
        }
        Command::Update { data_dir } => {
            if !sys.is_root() {
                log("must run as root (by picket-edge-update.service)");
                return 1;
            }
            let env = Env { root, sys, data_dir };
            match update::run(&env) {
                // Every outcome the edge should see is in update-result.json; exiting 0 keeps
                // the path unit and the service out of systemd's failure handling.
                Ok(RunEnd::Duplicate | RunEnd::Result(_)) => 0,
                Ok(RunEnd::Nothing) => match guard::run(&env) {
                    Ok(()) => 0,
                    Err(e) => {
                        log(&format!("{}: {e}", guard::REQUEST));
                        1
                    }
                },
                // Let systemd retry from pending.json or the rollback snapshot.
                Ok(RunEnd::Unrecorded(_) | RunEnd::RestorePending(_)) => 1,
                Err(e) => {
                    log(&e.to_string());
                    1
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each flag of `uninstall` sets its own option and no other.
    #[test]
    fn each_uninstall_flag_sets_its_option() {
        type Flag = (&'static str, fn(&mut UninstallOptions));
        let flags: [Flag; 6] = [
            ("--yes", |o| o.yes = true),
            ("--keep-profile-objects", |o| o.keep_profile_objects = true),
            ("--ignore-unifi-errors", |o| o.ignore_unifi_errors = true),
            ("--ignore-redirects", |o| o.ignore_redirects = true),
            ("--ignore-gateway-guard", |o| o.ignore_gateway_guard = true),
            ("--ignore-ap-errors", |o| o.ignore_ap_errors = true),
        ];
        for (flag, set) in flags {
            let mut want = UninstallOptions::default();
            set(&mut want);
            assert_eq!(parse(&["uninstall", flag]), Ok(Command::Uninstall(want)));
            parse(&["install", flag]).unwrap_err();
        }
        parse(&["uninstall", "--force"]).unwrap_err();
    }

    #[test]
    fn commands() {
        let none: [&str; 0] = [];
        let update = |d: Option<&str>| {
            Ok(Command::Update {
                data_dir: d.map(Into::into),
            })
        };
        assert_eq!(parse(&none), update(None));
        assert_eq!(parse(&["--data-dir", "/mnt/x"]), update(Some("/mnt/x")));
        assert_eq!(parse(&["--data-dir=/mnt/x"]), update(Some("/mnt/x")));
        assert_eq!(parse(&["install"]), Ok(Command::Install { force: false }));
        assert_eq!(
            parse(&["install", "--force"]),
            Ok(Command::Install { force: true })
        );
        let un = |yes, ignore_ap_errors| {
            Ok(Command::Uninstall(UninstallOptions {
                yes,
                ignore_ap_errors,
                ..Default::default()
            }))
        };
        assert_eq!(parse(&["uninstall"]), un(false, false));
        assert_eq!(
            parse(&["uninstall", "--yes", "--ignore-ap-errors"]),
            un(true, true)
        );
        let units = |d: Option<&str>| {
            Ok(Command::Units {
                data_dir: d.map(Into::into),
            })
        };
        assert_eq!(parse(&["units"]), units(None));
        assert_eq!(parse(&["units", "--data-dir", "/mnt/x"]), units(Some("/mnt/x")));
        assert_eq!(parse(&["units", "--data-dir=/mnt/x"]), units(Some("/mnt/x")));
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
        assert_eq!(parse(&["--version"]), Ok(Command::Version));
        for bad in [
            &["units", "--force"][..],
            &["--force"],
            &["update"],
            &["install", "extra"],
            &["install", "--yes"],
            &["uninstall", "--force"],
            &["--data-dir"],
            &["--data-dir", "/a", "--data-dir", "/b"],
            &["install", "--data-dir", "/a"],
            &["uninstall", "--data-dir=/a"],
            &["units", "--data-dir"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse(&["update"]), Err("unknown command \"update\"".into()));
    }
}
