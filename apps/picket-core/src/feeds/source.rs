//! Where a check reads a provider's files. What a preset knows of its source is added to the module's config
//! here, for the check alone: in the provider's stored config it would look like an edit of the source, which
//! starts its feeds' schedules over.

use picket_git::Known;

use super::presets::{self, Preset};
use crate::config::model::FeedProviderDef;

/// `p` with the account that its project belongs to, if a preset reads that project too: whether `p` names the
/// preset doesn't matter. Another project, branch or folder has none. Nor has a provider whose module is a plugin
/// now: nothing says that it takes what Core adds.
pub fn first(reg: &picket_download::Registry, p: &FeedProviderDef) -> FeedProviderDef {
    let account = |preset: &Preset| {
        let own: FeedProviderDef = serde_json::from_value(preset.provider.clone()?).ok()?;
        preset.account.filter(|_| presets::same_source(reg, &own, p))
    };
    let built_in = reg.plugin(&p.module).is_none();
    let account = presets::all().iter().filter(|_| built_in).find_map(account);
    let mut p = p.clone();
    if let Some(account) = account {
        know(&mut p, account);
    }
    p
}

fn know(p: &mut FeedProviderDef, account: u64) {
    let known = Known { account };
    if let (Some(config), Ok(known)) = (p.config.as_object_mut(), serde_json::to_value(known)) {
        config.insert("known".into(), known);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use picket_download::{ModuleDescription, Plugin};
    use serde_json::{Value, json};

    use super::*;

    fn provider(config: Value) -> FeedProviderDef {
        let p =
            json!({"id": "x", "name": "x", "module": "gitlab", "preset": {"id": "hagezi"}, "config": config});
        serde_json::from_value(p).unwrap()
    }

    /// The account goes with a preset's project, whatever token is set with it, and whether or not the provider
    /// names the preset. It is left out while a plugin is in the module's place, and back as soon as the built-in one runs again.
    #[test]
    fn the_account_goes_with_the_presets_project_and_the_built_in_module() {
        let reg = crate::modules::download::builtin().clone();
        let own = json!({"project": "HaGeZi/mirror", "folder": "dns-blocklists", "token": "${secret:t}"});
        let p = provider(own);
        let known = || first(&reg, &p).config.get("known").cloned();
        let want = Some(json!({"account": 53554079}));
        assert_eq!(known(), want);
        for other in [
            json!({"project": "hagezi/mirror"}),
            json!({"project": "mine/mirror", "folder": "dns-blocklists"}),
            json!({"project": "hagezi/mirror", "folder": "dns-blocklists", "branch": "b"}),
            json!({"project": "hagezi/mirror", "folder": "dns-blocklists", "base_url": "https://git.example"}),
        ] {
            let p = provider(other);
            assert_eq!(first(&reg, &p), p);
        }
        let mut detached = p.clone();
        detached.preset = None;
        assert_eq!(first(&reg, &detached).config.get("known").cloned(), want);

        let description = ModuleDescription::of(reg.built_in("gitlab").unwrap());
        let plugin = Plugin::new("a".into(), description, [], Err("It is off".into()));
        reg.set_plugin(Arc::new(plugin)).unwrap();
        assert_eq!(known(), None);
        reg.remove_plugin("gitlab");
        assert_eq!(known(), want);
    }
}
