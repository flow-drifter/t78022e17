//! Controller writes core asks for: each made once, then read back.
//!
//! - A write needs `writes` on in Picket and the admin role on every site read; otherwise it
//!   fails (`writes_disabled`, `read_only`) without a request to the controller.
//! - Memberships change by delta: the group (or tag) is read, the one MAC added or removed, and
//!   the object put back with every other field and member as it was read.
//! - A client's alias is set on its known-client record (`rest/user/<_id>`).
//! - A group Picket creates is named `Picket:Profile:<profile>`; when one of that name exists
//!   already, nothing is made: core binds an existing object only on an operator's word.
//! - After the controller accepts a write, the list it changed is read again: `verified` when the
//!   read shows it, else `accepted` with `mismatch`. Later complete reads can still verify it
//!   ([`confirms`]). A creation is verified only by the id the controller's reply gave: never by
//!   finding an object of its name, which could be another's.

use http::Method;
use serde_json::{Value, json};

use picket_api::unifi::{
    ControllerError, ControllerWrite, GroupKind, MAX_TEXT, PROFILE_OBJECT_PREFIX, SiteInventory, WriteOp,
    is_mac, is_object_id,
};

use super::client::{ControllerClient, MAX_SMALL, code, decode};
use super::read::{
    CLIENTS, Legacy, MAX_LIST_BYTES, MAX_META_BYTES, Meta, WClient, WGroup, WTag, clean, group_path,
    groups_path, legacy, mac,
};

/// Checks a write's own fields.
pub fn check(w: &ControllerWrite) -> Result<(), ControllerError> {
    let bad = |m: &str| Err(ControllerError::new(code::INVALID, m));
    if !is_object_id(&w.id) || !is_object_id(&w.site) {
        return bad("the write's id or site isn't an id");
    }
    match &w.op {
        WriteOp::RenameClient { mac, name } => {
            if !is_mac(mac) {
                return bad("not a lowercase MAC");
            }
            if name.len() > MAX_TEXT || name.chars().any(char::is_control) {
                return bad("a name is at most 128 bytes without control characters");
            }
        }
        WriteOp::SetClientGroups { mac, add, remove } | WriteOp::SetDeviceTags { mac, add, remove } => {
            if !is_mac(mac) {
                return bad("not a lowercase MAC");
            }
            if add.is_empty() && remove.is_empty() {
                return bad("nothing to add or remove");
            }
            if add.len() + remove.len() > 64 || !add.iter().chain(remove).all(|g| is_object_id(g)) {
                return bad("group ids aren't ids");
            }
            if add.iter().any(|g| remove.contains(g)) {
                return bad("a group is both added and removed");
            }
        }
        WriteOp::CreateGroup { name, .. } => {
            let profile = name.strip_prefix(PROFILE_OBJECT_PREFIX).unwrap_or("");
            if profile.is_empty() || name.len() > MAX_TEXT || name.chars().any(char::is_control) {
                return bad("a group Picket creates is named Picket:Profile:<profile>");
            }
        }
    }
    Ok(())
}

/// Whether a controller with `caps` has what `op` changes.
pub fn supported(op: &WriteOp, caps: &picket_api::unifi::Capabilities) -> bool {
    match op {
        WriteOp::RenameClient { .. } => true,
        WriteOp::SetClientGroups { .. }
        | WriteOp::CreateGroup {
            kind: GroupKind::ClientGroup,
            ..
        } => caps.groups,
        WriteOp::SetDeviceTags { .. }
        | WriteOp::CreateGroup {
            kind: GroupKind::DeviceTag,
            ..
        } => caps.tags,
    }
}

/// Whether the site as read shows the write done. `created`: the id a creation returned.
pub fn confirms(op: &WriteOp, site: &SiteInventory, created: Option<&str>) -> bool {
    match op {
        WriteOp::RenameClient { mac, name } => site
            .clients
            .iter()
            .find(|c| c.mac == *mac)
            .is_some_and(|c| c.name.as_deref().unwrap_or("") == clean(name)),
        WriteOp::SetClientGroups { mac, add, remove } => {
            let member = |g: &String| {
                site.groups
                    .iter()
                    .find(|x| x.id == *g)
                    .map(|x| x.members.binary_search(mac).is_ok())
            };
            add.iter().all(|g| member(g) == Some(true)) && remove.iter().all(|g| member(g) != Some(true))
        }
        WriteOp::SetDeviceTags { mac, add, remove } => {
            let member = |g: &String| {
                site.tags
                    .iter()
                    .find(|x| x.id == *g)
                    .map(|x| x.members.binary_search(mac).is_ok())
            };
            add.iter().all(|g| member(g) == Some(true)) && remove.iter().all(|g| member(g) != Some(true))
        }
        WriteOp::CreateGroup { kind, name } => {
            let list = match kind {
                GroupKind::ClientGroup => &site.groups,
                GroupKind::DeviceTag => &site.tags,
            };
            created.is_some_and(|id| list.iter().any(|g| g.id == id && g.name == clean(name)))
        }
    }
}

/// What a write did: the id of what it created, and whether the read-back shows it.
#[derive(Debug, PartialEq, Eq)]
pub struct Done {
    pub created: Option<String>,
    pub verified: bool,
}

/// Makes `w` on site `name` (the site's API name) and reads it back.
pub async fn apply(
    client: &ControllerClient,
    name: &str,
    w: &ControllerWrite,
) -> Result<Done, ControllerError> {
    match &w.op {
        WriteOp::RenameClient { mac, name: alias } => rename(client, name, mac, alias).await,
        WriteOp::SetClientGroups { mac, add, remove } => client_groups(client, name, mac, add, remove).await,
        WriteOp::SetDeviceTags { mac, add, remove } => device_tags(client, name, mac, add, remove).await,
        WriteOp::CreateGroup { kind, name: g } => create(client, name, *kind, g).await,
    }
}

/// Sends a write; any 2xx is acceptance. A legacy reply's `rc` must be `ok`.
async fn send(
    client: &ControllerClient,
    method: Method,
    path: &str,
    body: &Value,
) -> Result<Value, ControllerError> {
    let r = client.call(method, path, Some(body), MAX_SMALL).await?;
    if r.status.is_success() && r.body.is_empty() {
        return Ok(Value::Null);
    }
    let v: Value = decode(path, &r)?;
    if let Some(meta) = v.get("meta") {
        let meta: Meta = serde_json::from_value(meta.clone()).unwrap_or_default();
        meta.check(path)?;
    }
    Ok(v)
}

async fn known_clients(client: &ControllerClient, site: &str) -> Result<Vec<WClient>, ControllerError> {
    let p = legacy(site, "rest/user");
    client.get::<Legacy<WClient>>(&p, MAX_LIST_BYTES).await?.ok(&p)
}

async fn rename(
    client: &ControllerClient,
    site: &str,
    target: &str,
    alias: &str,
) -> Result<Done, ControllerError> {
    let record = known_clients(client, site)
        .await?
        .into_iter()
        .find(|c| mac(&c.mac).as_deref() == Some(target))
        .ok_or_else(|| ControllerError::new(code::NOT_FOUND, "the client has no known-client record"))?;
    let id = record
        .id
        .filter(|i| is_object_id(i))
        .ok_or_else(|| ControllerError::new(code::INCOMPATIBLE, "the client record has no usable id"))?;
    send(
        client,
        Method::PUT,
        &legacy(site, &format!("rest/user/{id}")),
        &json!({ "name": alias }),
    )
    .await?;
    let after = known_clients(client, site)
        .await?
        .into_iter()
        .find(|c| mac(&c.mac).as_deref() == Some(target));
    let verified = after.is_some_and(|c| clean(c.name.as_deref().unwrap_or("")) == clean(alias));
    Ok(Done {
        created: None,
        verified,
    })
}

/// The client groups as raw objects (a put sends back what it read).
async fn raw_groups(client: &ControllerClient, site: &str) -> Result<Vec<Value>, ControllerError> {
    let groups: Option<Vec<Value>> = match client.get(&groups_path(site), MAX_META_BYTES).await {
        Ok(v) => Some(v),
        Err(e) if e.code == code::NOT_FOUND => None,
        Err(e) => return Err(e),
    };
    groups.ok_or_else(|| ControllerError::new(code::INCOMPATIBLE, "this controller has no client groups"))
}

fn has(members: &[Value], target: &str) -> bool {
    members
        .iter()
        .any(|m| m.as_str().and_then(mac).as_deref() == Some(target))
}

/// The members `obj[field]` with `target` added or removed; `None` when nothing changes.
fn delta(obj: &Value, field: &str, target: &str, add: bool) -> Option<Value> {
    let members = obj
        .get(field)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if has(&members, target) == add {
        return None;
    }
    let mut next: Vec<Value> = members
        .into_iter()
        .filter(|m| m.as_str().and_then(mac).as_deref() != Some(target))
        .collect();
    if add {
        next.push(Value::String(target.to_owned()));
    }
    let mut out = obj.clone();
    out[field] = Value::Array(next);
    Some(out)
}

async fn client_groups(
    client: &ControllerClient,
    site: &str,
    target: &str,
    add: &[String],
    remove: &[String],
) -> Result<Done, ControllerError> {
    let groups = raw_groups(client, site).await?;
    let find = |id: &str| {
        groups
            .iter()
            .find(|g| g.get("id").and_then(Value::as_str) == Some(id))
            .filter(|g| g.get("type").and_then(Value::as_str) == Some(CLIENTS))
    };
    let mut puts = Vec::new();
    for (ids, adding) in [(add, true), (remove, false)] {
        for id in ids {
            let g = find(id)
                .ok_or_else(|| ControllerError::new(code::NOT_FOUND, "a client group isn't there"))?;
            if let Some(next) = delta(g, "members", target, adding) {
                puts.push((id.clone(), next));
            }
        }
    }
    for (id, body) in &puts {
        send(client, Method::PUT, &group_path(site, Some(id)), body).await?;
    }
    let after: Vec<WGroup> = client.get(&groups_path(site), MAX_META_BYTES).await?;
    let member = |id: &String| {
        after
            .iter()
            .find(|g| g.id == *id)
            .is_some_and(|g| g.members.iter().any(|m| mac(m).as_deref() == Some(target)))
    };
    Ok(Done {
        created: None,
        verified: add.iter().all(member) && !remove.iter().any(member),
    })
}

async fn raw_tags(client: &ControllerClient, site: &str) -> Result<Vec<Value>, ControllerError> {
    let p = legacy(site, "rest/tag");
    match client.get::<Legacy<Value>>(&p, MAX_META_BYTES).await {
        Ok(l) => l.ok(&p),
        Err(e) if e.code == code::NOT_FOUND => Err(ControllerError::new(
            code::INCOMPATIBLE,
            "this controller has no device tags",
        )),
        Err(e) => Err(e),
    }
}

async fn device_tags(
    client: &ControllerClient,
    site: &str,
    target: &str,
    add: &[String],
    remove: &[String],
) -> Result<Done, ControllerError> {
    let tags = raw_tags(client, site).await?;
    let find = |id: &str| {
        tags.iter()
            .find(|t| t.get("_id").and_then(Value::as_str) == Some(id))
    };
    let mut puts = Vec::new();
    for (ids, adding) in [(add, true), (remove, false)] {
        for id in ids {
            let t =
                find(id).ok_or_else(|| ControllerError::new(code::NOT_FOUND, "a device tag isn't there"))?;
            if let Some(next) = delta(t, "member_table", target, adding) {
                puts.push((id.clone(), next));
            }
        }
    }
    for (id, body) in &puts {
        send(
            client,
            Method::PUT,
            &legacy(site, &format!("rest/tag/{id}")),
            body,
        )
        .await?;
    }
    let p = legacy(site, "rest/tag");
    let after: Vec<WTag> = client.get::<Legacy<WTag>>(&p, MAX_META_BYTES).await?.ok(&p)?;
    let member = |id: &String| {
        after
            .iter()
            .find(|t| t.id == *id)
            .is_some_and(|t| t.member_table.iter().any(|m| mac(m).as_deref() == Some(target)))
    };
    Ok(Done {
        created: None,
        verified: add.iter().all(member) && !remove.iter().any(member),
    })
}

async fn create(
    client: &ControllerClient,
    site: &str,
    kind: GroupKind,
    name: &str,
) -> Result<Done, ControllerError> {
    let exists = || {
        ControllerError::new(
            code::INVALID,
            "an object of this name exists; bind it explicitly instead",
        )
    };
    match kind {
        GroupKind::ClientGroup => {
            let named = |gs: &[Value]| {
                gs.iter()
                    .filter(|g| g.get("name").and_then(Value::as_str) == Some(name))
                    .filter_map(|g| g.get("id").and_then(Value::as_str).map(str::to_owned))
                    .collect::<Vec<_>>()
            };
            if !named(&raw_groups(client, site).await?).is_empty() {
                return Err(exists());
            }
            let r = send(
                client,
                Method::POST,
                &group_path(site, None),
                &json!({ "name": name, "type": CLIENTS, "members": [] }),
            )
            .await?;
            let created = r
                .get("id")
                .and_then(Value::as_str)
                .filter(|i| is_object_id(i))
                .map(str::to_owned);
            let after = named(&raw_groups(client, site).await?);
            // Only the id the reply gave: an object of that name could be another's.
            let verified = created.as_ref().is_some_and(|c| after.contains(c));
            Ok(Done { created, verified })
        }
        GroupKind::DeviceTag => {
            let named = |ts: &[Value]| {
                ts.iter()
                    .filter(|t| t.get("name").and_then(Value::as_str) == Some(name))
                    .filter_map(|t| t.get("_id").and_then(Value::as_str).map(str::to_owned))
                    .collect::<Vec<_>>()
            };
            if !named(&raw_tags(client, site).await?).is_empty() {
                return Err(exists());
            }
            let r = send(
                client,
                Method::POST,
                &legacy(site, "rest/tag"),
                &json!({ "name": name, "member_table": [] }),
            )
            .await?;
            let created = r
                .pointer("/data/0/_id")
                .and_then(Value::as_str)
                .filter(|i| is_object_id(i))
                .map(str::to_owned);
            let after = named(&raw_tags(client, site).await?);
            let verified = created.as_ref().is_some_and(|c| after.contains(c));
            Ok(Done { created, verified })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(op: WriteOp) -> ControllerWrite {
        ControllerWrite {
            id: "w1".into(),
            generation: "g1".into(),
            site: "s1".into(),
            op,
        }
    }

    #[test]
    fn writes_are_checked_before_anything_is_sent() {
        let ok = w(WriteOp::SetClientGroups {
            mac: "aa:bb:cc:dd:ee:01".into(),
            add: vec!["g1".into()],
            remove: vec![],
        });
        assert!(check(&ok).is_ok());
        for bad in [
            WriteOp::SetClientGroups {
                mac: "AA:bb:cc:dd:ee:01".into(),
                add: vec!["g1".into()],
                remove: vec![],
            },
            WriteOp::SetClientGroups {
                mac: "aa:bb:cc:dd:ee:01".into(),
                add: vec!["g1".into()],
                remove: vec!["g1".into()],
            },
            WriteOp::SetDeviceTags {
                mac: "aa:bb:cc:dd:ee:01".into(),
                add: vec![],
                remove: vec![],
            },
            WriteOp::CreateGroup {
                kind: GroupKind::ClientGroup,
                name: "Kids".into(),
            },
            WriteOp::RenameClient {
                mac: "aa:bb:cc:dd:ee:01".into(),
                name: "a\nb".into(),
            },
        ] {
            assert_eq!(check(&w(bad.clone())).unwrap_err().code, code::INVALID, "{bad:?}");
        }
    }

    #[test]
    fn deltas_keep_other_members_and_fields() {
        let g =
            json!({"id": "g1", "name": "x", "type": "CLIENTS", "members": ["AA:BB:CC:DD:EE:02"], "extra": 1});
        let next = delta(&g, "members", "aa:bb:cc:dd:ee:01", true).unwrap();
        assert_eq!(next["members"], json!(["AA:BB:CC:DD:EE:02", "aa:bb:cc:dd:ee:01"]));
        assert_eq!(next["extra"], 1);
        assert!(
            delta(&next, "members", "aa:bb:cc:dd:ee:01", true).is_none(),
            "already a member"
        );
        let back = delta(&next, "members", "aa:bb:cc:dd:ee:02", false).unwrap();
        assert_eq!(back["members"], json!(["aa:bb:cc:dd:ee:01"]));
    }
}
