impl Spool {
    fn waits_for_the_drive(&mut self, path: PathBuf) -> Option<SegContent> {
        // ruleid: log-files-outside-a-step
        std::fs::remove_file(&path).ok()?;
        // ruleid: log-files-outside-a-step
        read_segment(&path, 1024).ok()
    }

    fn is_given_up(&mut self, env: &dyn SpoolEnv, path: PathBuf) -> io::Result<SegContent> {
        let at = path.clone();
        // ok: log-files-outside-a-step
        on_drive(env, &path, 0, move || read_segment(&at, 1024))
    }

    fn as_a_block(&mut self, env: &dyn SpoolEnv, path: PathBuf) -> io::Result<()> {
        let at = path.clone();
        let remove = move || {
            // ok: log-files-outside-a-step
            std::fs::remove_file(&at)
        };
        on_drive(env, &path, 0, remove)
    }
}

// ok: log-files-outside-a-step
fn does_the_work(path: &Path) -> io::Result<()> {
    std::fs::remove_file(path)
}
