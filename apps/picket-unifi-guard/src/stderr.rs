//! Lines on stderr, with their level where systemd's journal reads them.
//!
//! A unit can drop what is below a level (`LogLevelMax=`), and takes a line without one for `info`.
//! UniFi OS does that for `unifi-core`, before which `apply-files --http-only` runs.

use std::fmt;
use std::io;
use std::sync::OnceLock;

/// In place of the standard macro in this crate: the start of the text gives the level.
macro_rules! eprintln {
    ($($arg:tt)*) => {
        $crate::stderr::print(format_args!($($arg)*))
    };
}

pub fn print(text: fmt::Arguments<'_>) {
    static JOURNAL: OnceLock<bool> = OnceLock::new();
    let text = text.to_string();
    if *JOURNAL.get_or_init(|| is_journal(std::env::var("JOURNAL_STREAM").ok().as_deref(), io::stderr())) {
        std::eprintln!("{}", with_level(&text));
    } else {
        std::eprintln!("{text}");
    }
}

/// Whether `stream` is the one systemd names in `JOURNAL_STREAM`, as `device:inode`. A child inherits
/// the variable even if its own stderr goes elsewhere.
fn is_journal(named: Option<&str>, stream: impl rustix::fd::AsFd) -> bool {
    named.is_some_and(|named| {
        rustix::fs::fstat(stream).is_ok_and(|stat| named == format!("{}:{}", stat.st_dev, stat.st_ino))
    })
}

/// `text` with its level before each line, since the journal takes every line alone.
fn with_level(text: &str) -> String {
    let level = if text.starts_with("ERROR") || text.starts_with("FAIL") {
        "<3>"
    } else if text.starts_with("WARNING") || text.starts_with(' ') {
        // An indented line belongs to the warning before it.
        "<4>"
    } else {
        return text.to_owned();
    };
    let lines: Vec<String> = text.lines().map(|line| format!("{level}{line}")).collect();
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn every_line_of_an_error_or_warning_has_its_level() {
        assert_eq!(
            with_level("ERROR: files encountered errors:\n- gave up waiting"),
            "<3>ERROR: files encountered errors:\n<3>- gave up waiting"
        );
        assert_eq!(with_level("FAIL: x"), "<3>FAIL: x");
        assert_eq!(with_level("WARNING: x\ny"), "<4>WARNING: x\n<4>y");
        assert_eq!(with_level("  drift: x"), "<4>  drift: x");
        assert_eq!(with_level("ip-monitor: x\ny"), "ip-monitor: x\ny");
    }

    #[test]
    fn only_the_stream_systemd_names_is_the_journal() {
        let file = tempfile::tempfile().unwrap();
        let other = tempfile::tempfile().unwrap();
        let meta = file.metadata().unwrap();
        let named = format!("{}:{}", meta.dev(), meta.ino());
        assert!(is_journal(Some(&named), &file));
        assert!(!is_journal(Some(&named), &other));
        assert!(!is_journal(Some(""), &file));
        assert!(!is_journal(None, &file));
    }
}
