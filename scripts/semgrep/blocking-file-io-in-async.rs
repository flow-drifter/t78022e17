// What blocking-file-io-in-async.yaml must and must not find: `semgrep scan --test scripts/semgrep`.

async fn on_the_worker(path: &Path) -> Result<()> {
    // ruleid: blocking-file-io-in-async
    let old = std::fs::read(path)?; // NOSONAR: an example
    // ruleid: blocking-file-io-in-async
    fsutil::atomic_write(path, &old, WriteOpts::mode(0o600))?;
    if old.is_empty() {
        // ruleid: blocking-file-io-in-async
        crate::util::fsync_dir(path)?;
    }
    // ruleid: blocking-file-io-in-async
    std::fs::write(path, old)?; // NOSONAR: an example
    // ruleid: blocking-file-io-in-async
    let file = std::fs::File::open(path)?; // NOSONAR: an example
    Ok(())
}

async fn off_the_worker(path: PathBuf) -> Result<()> {
    // ok: blocking-file-io-in-async
    tokio::fs::remove_file(&path).await?;
    // ok: blocking-file-io-in-async
    fsutil::blocking(|| fsutil::atomic_write(&path, b"x", WriteOpts::mode(0o600)))?;
    // ok: blocking-file-io-in-async
    blocking(|| std::fs::remove_file(&path))?; // NOSONAR: an example
    tokio::task::spawn_blocking(move || {
        // ok: blocking-file-io-in-async
        let text = std::fs::read_to_string(&path)?;
        // ok: blocking-file-io-in-async
        std::fs::write(&path, text)
    })
    .await??;
    state
        .db
        .write(move |_c| {
            // ok: blocking-file-io-in-async
            std::fs::remove_file(&path) // NOSONAR: an example
        })
        .await?;
    let read = move |turn: &Turn| {
        // ok: blocking-file-io-in-async
        std::fs::read(&path) // NOSONAR: an example
    };
    storage.on_disk(&[&path], (), read).await??;
    // ok: blocking-file-io-in-async
    let name = fsutil::tmp_name("a");
    Ok(())
}

fn not_async(path: &Path) -> Result<()> {
    // ok: blocking-file-io-in-async
    Ok(std::fs::remove_file(path)?)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn a_test_may() {
        // ok: blocking-file-io-in-async
        std::fs::write("a", "b").unwrap();
    }
}
