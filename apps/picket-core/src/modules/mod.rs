//! Provider catalogues selected when starting a core.
pub mod download;

use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug)]
pub struct Catalogues {
    pub downloads: Arc<picket_download::Registry>,
    pub lookups: Arc<picket_lookup::Registry>,
}

impl PartialEq for Catalogues {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.downloads, &other.downloads) && Arc::ptr_eq(&self.lookups, &other.lookups)
    }
}

impl Default for Catalogues {
    fn default() -> Self {
        static DEFAULT: OnceLock<Catalogues> = OnceLock::new();
        DEFAULT
            .get_or_init(|| Catalogues {
                downloads: Arc::new(download::builtin().clone()),
                lookups: Arc::new(picket_lookup::Registry::builtin()),
            })
            .clone()
    }
}

/// Host-owned client construction. Use `Http::with_route` to supply a resolver
/// and proxy while retaining Picket's TLS, redirect and credential rules.
pub trait DownloadTransport: Send + Sync + std::fmt::Debug {
    fn build(
        &self,
        options: picket_download::client::HttpOptions,
    ) -> anyhow::Result<picket_download::client::Http>;
}
