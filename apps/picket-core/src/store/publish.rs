//! One publication (decision 0003, Publication), whoever publishes: a feed run, a merge, a fold,
//! a rebuild, a store's removal, a bundle build's commit, a bundle's retirement.
//!
//! 1. The new files are durable in place before anything names them ([`super::control::place`]
//!    gives a [`Placed`] for each).
//! 2. One transaction on the writer names them; its body decides whether the publication
//!    stands ([`Decision::Publish`]) or is dropped ([`Decision::Drop`]: what it wrote commits,
//!    nothing is swapped, its files go).
//! 3. Right after the commit, still on the writer, the files are kept and the views swapped,
//!    so views are installed in the order their transactions committed.
//! 4. The subscribers (edges, browser lists, warnings, dirty marks) hear of it after this
//!    returns: they are the caller's (the alerts' changes, the feed-run events, the compiler's
//!    build events), and nothing they do undoes or holds up the publication.
//! 5. The files a swap replaced are unlinked when their last reader lets go of them.
//!
//! A failure before the commit (the body's error, the commit's own) rolls the transaction back
//! and removes the files: the store is as it was.

use rusqlite::{Connection, Transaction};

use super::control::Placed;

/// What a publication's transaction decided.
pub enum Decision<T> {
    /// The transaction commits, its files are kept, its views swapped.
    Publish(T),
    /// The transaction commits what it wrote, but nothing is published: its files go.
    Drop(T),
}

/// The view swaps a publication makes once its transaction committed.
#[derive(Default)]
pub struct Swaps {
    swaps: Vec<Box<dyn FnOnce() + Send>>,
    placed: Vec<Placed>,
}

impl Swaps {
    /// Runs `f` right after the commit, on the writer (it installs or removes views).
    pub fn then(&mut self, f: impl FnOnce() + Send + 'static) {
        self.swaps.push(Box::new(f));
    }

    /// Files the transaction names: kept once it commits, removed otherwise.
    pub fn keep(&mut self, placed: impl IntoIterator<Item = Placed>) {
        self.placed.extend(placed);
    }
}

/// How a publication ended.
pub struct Published<T> {
    pub value: T,
    /// False when its body dropped it.
    pub published: bool,
}

/// Runs one publication on the writer connection `c` (module docs, steps 2 and 3): `files` are
/// the placed files it names (more can be added by the body through [`Swaps::keep`]).
pub fn publish<T>(
    c: &mut Connection,
    files: Vec<Placed>,
    body: impl FnOnce(&Transaction<'_>, &mut Swaps) -> anyhow::Result<Decision<T>>,
) -> anyhow::Result<Published<T>> {
    let mut swaps = Swaps {
        swaps: Vec::new(),
        placed: files,
    };
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let decision = body(&tx, &mut swaps)?;
    tx.commit()?;
    Ok(match decision {
        Decision::Publish(value) => {
            for p in swaps.placed {
                p.keep();
            }
            for s in swaps.swaps {
                s();
            }
            Published {
                value,
                published: true,
            }
        }
        // The files go with `swaps`.
        Decision::Drop(value) => Published {
            value,
            published: false,
        },
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::super::control::tests::db;
    use super::super::control::{Temp, place};
    use super::super::feed::Registry;
    use super::super::fs::{Fs, FsRef, MemFs};
    use super::*;

    fn placed(reg: &Registry, name: &str) -> Placed {
        let t = Temp::new(reg, "t");
        let mut f = reg.fs().create(t.path()).unwrap();
        f.write_all(b"data").unwrap();
        f.sync().unwrap();
        place(reg, t, 1, name).unwrap()
    }

    #[test]
    fn a_publication_keeps_its_files_and_swaps_only_once_it_commits() {
        let m = MemFs::new();
        m.create_dir_all(Path::new("/d/staging")).unwrap();
        m.create_dir_all(Path::new("/d/feeds")).unwrap();
        let fs: FsRef = Arc::new(m.clone());
        let reg = Registry::new(fs, Path::new("/d"));
        let mut c = db();
        let swapped = Arc::new(AtomicBool::new(false));

        // Published: the row commits, the file stays, the swap runs.
        let s2 = swapped.clone();
        let p = publish(&mut c, vec![placed(&reg, "1-b.seg")], |tx, swaps| {
            tx.execute("INSERT INTO store_seq(next) VALUES (5)", [])?;
            swaps.then(move || s2.store(true, Ordering::SeqCst));
            Ok(Decision::Publish(7))
        })
        .unwrap();
        assert!(p.published && p.value == 7);
        assert!(swapped.load(Ordering::SeqCst));
        assert!(m.read(Path::new("/d/feeds/1/1-b.seg")).is_some());

        // Dropped: what it wrote commits, its file goes, nothing is swapped.
        swapped.store(false, Ordering::SeqCst);
        let s2 = swapped.clone();
        let p = publish(&mut c, vec![placed(&reg, "2-d.seg")], |tx, swaps| {
            tx.execute("UPDATE store_seq SET next = 6", [])?;
            swaps.then(move || s2.store(true, Ordering::SeqCst));
            Ok(Decision::Drop(()))
        })
        .unwrap();
        assert!(!p.published);
        assert!(!swapped.load(Ordering::SeqCst));
        assert!(m.read(Path::new("/d/feeds/1/2-d.seg")).is_none());
        let next: i64 = c
            .query_row("SELECT next FROM store_seq", [], |r| r.get(0))
            .unwrap();
        assert_eq!(next, 6);

        // Failed: nothing it wrote stays.
        let r = publish(
            &mut c,
            vec![placed(&reg, "3-d.seg")],
            |tx, _| -> anyhow::Result<Decision<()>> {
                tx.execute("UPDATE store_seq SET next = 9", [])?;
                anyhow::bail!("no")
            },
        );
        assert!(r.is_err());
        assert!(m.read(Path::new("/d/feeds/1/3-d.seg")).is_none());
        let next: i64 = c
            .query_row("SELECT next FROM store_seq", [], |r| r.get(0))
            .unwrap();
        assert_eq!(next, 6);
    }
}
