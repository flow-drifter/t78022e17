//! Reading files that may be missing, for core and the edge.

use std::io;

/// For the result of opening, reading or inspecting a file that need not exist: only a missing file
/// is `None`. Any other error (a failing drive, no free file descriptor, permissions) says nothing
/// about what the file holds, so it stays an error. `.ok()` would take it for a missing file, and
/// state would then be made anew over the state that is there.
pub trait MissingFile<T> {
    fn missing_as_none(self) -> io::Result<Option<T>>;
}

impl<T> MissingFile<T> for io::Result<T> {
    fn missing_as_none(self) -> io::Result<Option<T>> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_file_is_none() {
        let read = |kind: Option<io::ErrorKind>| kind.map_or(Ok("text"), |k| Err(k.into())).missing_as_none();
        assert_eq!(read(None).unwrap(), Some("text"));
        assert_eq!(read(Some(io::ErrorKind::NotFound)).unwrap(), None);
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotADirectory,
            io::ErrorKind::InvalidData,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::Other,
        ] {
            assert_eq!(read(Some(kind)).unwrap_err().kind(), kind);
        }
    }
}
