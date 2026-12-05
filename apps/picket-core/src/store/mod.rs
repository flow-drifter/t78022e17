//! The segment store (docs/decisions/0003-feed-storage.md): feed entries and compiled key sets
//! in immutable, checksummed files, with `core.db` as the control store that says which files
//! make up which feed or bundle.
//!
//! | Module | Job |
//! |---|---|
//! | [`fs`] | the file-system trait every file of the store goes through, the real implementation, and the fault-injecting one the crash tests run on |
//! | [`codec`] | varints, the bounds-checked reader, and the framing every stored part has: codec tag, bytes (raw DEFLATE), CRC-32 |
//! | [`filter`] | the blocked Bloom filter over a file's keys |
//! | [`sort`] | spools and the external sorter (bounded memory, runs under `staging/`) |
//! | [`record`] | a stored entry, its sections and orders, and its encoding inside a block |
//! | [`segment`] | the segment file (`PKSEG001`): writer, reader, cursors |
//! | [`view`] | newest wins over a feed's segments: the merged walk, lookups, the rewrite of a merge or a fold |
//! | [`feed`] | a feed's store as readers see it: the immutable view, the registry of views, pins |
//! | [`run`] | a feed run: the staged entries of a download, their join with the view, the delta segment |
//! | [`control`] | the control rows in `core.db`: stores, their segments, the counters; placing a file; start-up |
//! | [`maintain`] | when a merge or a fold is due and the view it leaves; the salvage a rebuild starts from |
//! | [`kv`] | the key-set file (`PKKV0001`): writer, reader, cursor, scrub |
//! | [`keys`] | a bundle's key set in key-set files: its records, the view of its files, the registry of views, its control row, start-up |
//! | [`publish`] | one publication: files durable, the transaction, the view swap, the files it replaced unlinked |
//!
//! Nothing here knows `AppState`: every function takes the file system and the paths it works
//! on, so the crash matrix and the fuzz targets drive the store on its own.

pub mod codec;
pub mod control;
#[cfg(test)]
mod crash;
pub mod feed;
pub mod filter;
pub mod fs;
pub mod keys;
pub mod kv;
pub mod maintain;
pub mod publish;
pub mod record;
pub mod run;
pub mod segment;
pub mod sort;
pub mod stats;
pub mod view;

/// Why a store operation failed. A caller keeps the two apart ([`StoreError::is_damage`]): a
/// failure of the moment fails the job, which is tried again; a file whose content is lost
/// marks its feed damaged (a rebuild) or its bundle for a full build.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A part failed its checksum or does not decode.
    #[error("damaged store file: {0}")]
    Corrupt(String),
    /// A file of a format version this build does not read. Not damage: nothing is rebuilt over
    /// it.
    #[error("unsupported store file: {0}")]
    Unsupported(String),
    /// A caller broke the store's contract (records out of order, a value past a format limit).
    #[error("store misuse: {0}")]
    Misuse(String),
    /// A failure on an ephemeral staging/scratch file (never indicates damage to committed store files).
    #[error("staging scratch error: {0}")]
    Scratch(#[source] Box<StoreError>),
}

impl StoreError {
    /// Wraps a staging/scratch error so callers never confuse it with committed store damage.
    pub(crate) fn scratch(e: StoreError) -> StoreError {
        match e {
            s @ StoreError::Scratch(_) => s,
            other => StoreError::Scratch(Box::new(other)),
        }
    }

    /// True when the file itself is damaged (as opposed to an I/O failure reading it).
    pub fn is_corrupt(&self) -> bool {
        matches!(self, StoreError::Corrupt(_))
    }

    /// True when a file's content is lost, so that only a rebuild brings it back: the file is
    /// damaged ([`Self::is_corrupt`]), it is not there, it ends early, or the device cannot
    /// read it ([`io_lost`]). Any other I/O error (no handle, no memory, no permission) is the
    /// moment's and says nothing about the file.
    pub fn is_damage(&self) -> bool {
        match self {
            StoreError::Corrupt(_) => true,
            StoreError::Io(e) => io_lost(e),
            StoreError::Unsupported(_) | StoreError::Misuse(_) | StoreError::Scratch(_) => false,
        }
    }
}

/// True for an I/O error that says a file's bytes are lost: the file is not there, it ends
/// before the bytes asked for, or the device reports an error reading them (`EIO`).
pub fn io_lost(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::UnexpectedEof
    ) || e.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error())
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// A [`StoreError::Corrupt`] with a message.
pub(crate) fn corrupt<T>(msg: impl Into<String>) -> Result<T> {
    Err(StoreError::Corrupt(msg.into()))
}

/// A [`StoreError::Misuse`] with a message.
pub(crate) fn misuse<T>(msg: impl Into<String>) -> Result<T> {
    Err(StoreError::Misuse(msg.into()))
}
