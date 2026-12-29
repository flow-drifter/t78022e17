use std::sync::OnceLock;

use object::{Object, ObjectSection};

pub(super) fn stamped_version(is_valid: fn(&str) -> bool) -> Option<&'static str> {
    static VERSION_STAMP: OnceLock<Option<String>> = OnceLock::new();
    VERSION_STAMP.get_or_init(|| read_stamp(is_valid)).as_deref()
}

fn read_stamp(is_valid: fn(&str) -> bool) -> Option<String> {
    let executable = std::fs::File::open("/proc/self/exe").ok()?;
    let reader = object::read::ReadCache::new(executable);
    let image = object::File::parse(&reader).ok()?;
    let section = image.section_by_name(".picket_version")?;
    // picket_version::MAX_LEN
    if section.size() > 64 {
        return None;
    }
    let version = std::str::from_utf8(section.data().ok()?).ok()?;
    is_valid(version).then(|| version.to_owned())
}
