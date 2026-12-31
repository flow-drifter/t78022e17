//! Provider catalogues selected when starting a core, with the plugins core knows ([`plugins`]).
pub mod built_in;
pub mod download;
pub mod lookup;
pub mod lookup_plugins;
pub mod plugins;
pub mod programs;

use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug)]
pub struct Catalogues {
    pub downloads: Arc<picket_download::Registry>,
    pub lookups: Arc<picket_lookup::Registry>,
}

impl Catalogues {
    /// These modules as they are now, for work that has to end with the ones it began with.
    pub fn as_of_now(&self) -> Self {
        Self {
            downloads: Arc::new(self.downloads.as_ref().clone()),
            lookups: Arc::new(self.lookups.as_ref().clone()),
        }
    }
}

impl Catalogues {
    /// The modules that are plugins which can run now.
    pub fn plugins(&self) -> Vec<String> {
        let ids = |all: Vec<String>, plugin: &dyn Fn(&str) -> bool| {
            all.into_iter().filter(|id| plugin(id)).collect::<Vec<_>>()
        };
        let mut plugins = ids(self.downloads.ids(), &|id| {
            self.downloads.plugin(id).is_some_and(|p| p.waiting().is_none())
        });
        plugins.extend(ids(self.lookups.ids(), &|id| {
            self.lookups.plugin(id).is_some_and(|p| p.waiting().is_none())
        }));
        plugins
    }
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
                lookups: Arc::new(lookup::builtin()),
            })
            .clone()
    }
}

/// Host-owned client construction. `Http::new` takes the resolver
/// and the proxy in its options and keeps Picket's TLS, redirect and credential rules.
pub trait DownloadTransport: Send + Sync + std::fmt::Debug {
    fn build(
        &self,
        options: picket_download::client::HttpOptions,
    ) -> anyhow::Result<picket_download::client::Http>;
}
