async fn waits_for_ever(path: PathBuf, record: Record) -> Result<()> {
    // ruleid: ssd-files-without-a-limit
    let there = tokio::fs::metadata(&path).await.is_ok();
    // ruleid: ssd-files-without-a-limit
    tokio::task::spawn_blocking(move || record.save(&path)).await?
}

async fn is_given_up(storage: Arc<Storage>, path: PathBuf, record: Record) -> Result<()> {
    let at = path.clone();
    // ok: ssd-files-without-a-limit
    let save = move |_: &Turn| record.save(&at);
    storage.on_disk(&[&path], (), save).await?
}
