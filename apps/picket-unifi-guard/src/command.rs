//! Starting system tools as root without anything inherited from the caller's environment.

use std::process::Command;

/// A fixed `PATH` for the tools the guard runs, so the caller's environment can't pick them. It is
/// the updater's, and holds every directory of the default `PATH` systemd gives the guard's units.
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// A command for `program`, found on [`SAFE_PATH`], that sees only `PATH` and `LC_ALL=C`: the
/// guard reads the tools' output, which must not depend on the caller's locale.
pub fn system_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear().env("PATH", SAFE_PATH).env("LC_ALL", "C");
    cmd
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::env;

    use super::*;

    #[test]
    fn a_system_command_sees_only_the_fixed_variables() {
        // Cargo sets this for the test, so there is something to inherit.
        assert!(env::var_os("CARGO_MANIFEST_DIR").is_some());
        let out = system_command("env").output().unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8(out.stdout).unwrap();
        let path = format!("PATH={SAFE_PATH}");
        assert_eq!(
            stdout.lines().collect::<BTreeSet<_>>(),
            BTreeSet::from(["LC_ALL=C", path.as_str()])
        );
    }
}
