//! Which icon a client or a UniFi device shows, in the controller's own order of preference.
//!
//! An icon is named by a key into Picket's local catalogue of images (`scripts/unifi-icons.py`
//! fills it), never by a path or an address:
//!
//! | Key | What it is | Where the controller says it |
//! |---|---|---|
//! | `custom/<icon id>` | an icon an operator uploaded | a client's `ai_icon` |
//! | `product/<icon id>` | Ubiquiti's own icon of a UniFi product seen as a client | a client's `icon_filename` |
//! | `fingerprint/<n>` | the built-in icon of a kind of device | a client's `dev_id_override` (chosen by an operator), then `dev_id` (detected) |
//! | `model/<model>` | Ubiquiti's own icon of an adopted device | a device's `model` |
//!
//! Despite its name, `icon_filename` is no upload: it is an icon id of Ubiquiti's public product
//! catalogue.
//!
//! Only an uploaded icon has an address of its own ([`CustomIcon::url`]); the others follow from
//! the public catalogues.

use serde_json::Value;

use crate::api::WClient;

/// The size the catalogue keeps its images at, in pixels per side.
const SIZE: u64 = 129;
/// Most bytes of an uploaded icon's address.
const MAX_URL: usize = 512;

/// An icon an operator uploaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomIcon {
    pub id: String,
    /// `https`, on `ui.com` or a host under it: the only hosts the controller itself accepts.
    pub url: String,
}

/// What a client's records say about its icon.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientIcon {
    pub custom: Option<CustomIcon>,
    pub product: Option<String>,
    /// The fingerprint an operator chose.
    pub chosen: Option<u32>,
    pub detected: Option<u32>,
}

impl ClientIcon {
    /// Takes over what `c` says; what it doesn't say stays. A malformed field says nothing.
    pub fn update(&mut self, c: &WClient) {
        self.custom = custom(&c.ai_icon).or(self.custom.take());
        self.product = c.icon_filename.as_str().and_then(token).or(self.product.take());
        self.chosen = fingerprint(&c.dev_id_override).or(self.chosen);
        self.detected = fingerprint(&c.dev_id).or(self.detected);
    }

    /// Catalogue keys, the preferred first.
    pub fn keys(&self) -> Vec<String> {
        let custom = self.custom.as_ref().map(|c| format!("custom/{}", c.id));
        let product = self.product.as_ref().map(|p| format!("product/{p}"));
        let prints = [self.chosen, self.detected]
            .into_iter()
            .flatten()
            .map(|n| format!("fingerprint/{n}"));
        custom.into_iter().chain(product).chain(prints).collect()
    }
}

/// The catalogue key of a UniFi device's `model`.
pub fn device_key(model: &str) -> Option<String> {
    token(model).map(|m| format!("model/{m}"))
}

/// The part of a key the controller supplies.
fn token(s: &str) -> Option<String> {
    (!s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
    .then(|| s.to_owned())
}

fn fingerprint(v: &Value) -> Option<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| v.as_str()?.parse().ok())
        .filter(|n| *n != 0)
}

/// `{"icon_id", "assets": [{"url", "width", "height"}, …]}`: the smallest asset that is large
/// enough, else the largest.
fn custom(v: &Value) -> Option<CustomIcon> {
    let id = token(v.get("icon_id")?.as_str()?)?;
    let (_, url) = v
        .get("assets")?
        .as_array()?
        .iter()
        .take(32)
        .filter_map(|a| {
            let url = a.get("url")?.as_str().filter(|u| ui_com(u))?;
            let width = a.get("width").and_then(Value::as_u64).unwrap_or(0);
            let rank = if width >= SIZE {
                (0, width)
            } else {
                (1, SIZE - width)
            };
            Some((rank, url))
        })
        .min_by_key(|(rank, _)| *rank)?;
    Some(CustomIcon {
        id,
        url: url.to_owned(),
    })
}

fn ui_com(s: &str) -> bool {
    s.len() <= MAX_URL
        && url::Url::parse(s).is_ok_and(|u| {
            u.scheme() == "https"
                && u.port().is_none()
                && u.username().is_empty()
                && u.password().is_none()
                && u.domain()
                    .is_some_and(|d| d == "ui.com" || d.ends_with(".ui.com"))
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn icon(records: &[Value]) -> ClientIcon {
        let mut i = ClientIcon::default();
        for r in records {
            i.update(&serde_json::from_value(r.clone()).unwrap());
        }
        i
    }

    fn upload(assets: &[(&str, u64)]) -> Value {
        let assets: Vec<Value> = assets
            .iter()
            .map(|(url, w)| json!({"url": url, "width": w, "height": w}))
            .collect();
        json!({"ai_icon": {"icon_id": "up-1", "assets": assets}})
    }

    #[test]
    fn an_upload_comes_before_every_built_in_icon() {
        let mut saved = upload(&[("https://img.svc.ui.com/a.png", 129)]);
        saved["icon_filename"] = json!("b3bbac27-0000-4000-8000-000000000001");
        saved["dev_id_override"] = json!("7");
        // The active record knows the fingerprint alone, and takes nothing away.
        let i = icon(&[
            saved,
            json!({"dev_id": 8, "dev_id_override": true, "icon_filename": "../x"}),
        ]);
        assert_eq!(
            i.keys(),
            [
                "custom/up-1",
                "product/b3bbac27-0000-4000-8000-000000000001",
                "fingerprint/7",
                "fingerprint/8"
            ]
        );
        assert!(icon(&[json!({"dev_id": 0})]).keys().is_empty());
        assert_eq!(device_key("UDMA6A8").as_deref(), Some("model/UDMA6A8"));
        assert_eq!(device_key("../index"), None);
    }

    #[test]
    fn an_upload_is_taken_at_the_catalogue_size_from_ui_com_only() {
        let url = |assets: &[(&str, u64)]| icon(&[upload(assets)]).custom.map(|c| c.url);
        let (s, m, l) = (
            ("https://ui.com/s.png", 64),
            ("https://ui.com/m.png", 129),
            ("https://ui.com/l.png", 512),
        );
        assert_eq!(url(&[l, s, m]).as_deref(), Some(m.0));
        assert_eq!(url(&[l, s]).as_deref(), Some(l.0));
        assert_eq!(url(&[s, ("https://ui.com/xs.png", 25)]).as_deref(), Some(s.0));
        for bad in [
            "http://ui.com/a.png",
            "https://ui.com.example/a.png",
            "https://notui.com/a.png",
            "https://u@ui.com/a.png",
            "https://ui.com:8443/a.png",
            "https://192.0.2.1/a.png",
            "file:///ui.com",
        ] {
            assert_eq!(url(&[(bad, 129)]), None, "{bad}");
        }
        assert_eq!(url(&[]), None);
    }
}
