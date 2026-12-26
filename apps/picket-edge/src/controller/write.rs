//! Controller writes core asks for: each made once, then read back.
//!
//! - Memberships change by delta: the group (or tag) is read, the one MAC added or removed, and
//!   the object put back with every other field and member as it was read. A group listed
//!   twice, or whose member list is missing or holds anything but MACs, is refused with nothing
//!   sent: putting back what wasn't read whole would drop the members it left out.
//! - Each write request is preceded by a check that the edge may still write
//!   ([`super::may_write`]): a pass that loses its grant stops before its next request. A
//!   membership change stopped (or failed) after one of its requests went through is
//!   `accepted` with the error: the read-back and later reads say what took effect.
//! - What a group change or deletion goes by is read after that check, right before the request, so a
//!   member someone adds meanwhile isn't undone. The edge then looks once more at what it holds itself
//!   ([`Gate::still_open`]), as the grant or the write may have been withdrawn during that read. A
//!   client group read back with other members than were sent fails the write (`mismatch`).
//! - A member is never added to a group (or tag) at [`MAX_GROUP_MEMBERS`]: no read could take
//!   it whole after that.
//! - The removal of a membership left behind ([`WriteOp::RemoveMember`]) reads the saved and
//!   active client lists right before its requests, and is refused (`client_known`) once either
//!   lists the client.
//! - A client's alias is set on its known-client record (`rest/user/<_id>`), a UniFi device's name on
//!   `rest/device/<_id>`, which only takes writes: both are found and read back in their lists. A
//!   device without a name is listed with its model's, so only the reply can show one cleared.
//! - A group or tag Picket creates, merges or deletes has a name Picket owns
//!   ([`ObjectRole`]). The controller takes two of one name, so a create first looks for one and
//!   makes nothing when it is there.
//! - Two of one name are merged by moving the members of one into the other, reading that back,
//!   and only then deleting the emptied one, by id: no member is ever in neither. One renamed
//!   meanwhile is left alone, and one that gained a member the other lacks isn't deleted.
//! - After the controller accepts a write, the list it changed is read again: `verified` when the
//!   read shows it, else `accepted` with `mismatch` (or the read's error, when it fails). Later
//!   complete reads can still verify it ([`WriteOp::confirmed_by`]), a creation by its name.

use std::collections::BTreeSet;

use http::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use picket_api::unifi::{
    ControllerError, ControllerWrite, Group, GroupKind, MAX_GROUP_MEMBERS, MAX_TEXT, NONE_PROFILE,
    ObjectRole, WriteOp, access_names, gives_access, is_mac, is_object_id,
};

use picket_unifi::api::{CLIENTS, Legacy, Meta, delete_tag_path, group_path, groups_path, legacy, tags_path};

use super::client::{ControllerClient, MAX_SMALL, code, decode, error};
use super::read::{MAX_LIST_BYTES, MAX_META_BYTES, clean, mac};

/// Whether `name` is one Picket gives a group or tag (`Picket:Default:<id>`, `Picket:Default:none`,
/// or `Picket:Allow:<id>` — never `Picket:Allow:none`).
fn ours(name: &str) -> bool {
    ObjectRole::of(name).is_some_and(|(role, profile)| {
        !profile.is_empty() && !(role == ObjectRole::Allow && profile == NONE_PROFILE)
    }) && name.len() <= MAX_TEXT
        && !name.chars().any(char::is_control)
}

/// Checks a write's own fields.
pub fn check(w: &ControllerWrite) -> Result<(), ControllerError> {
    let bad = |m: &str| Err(ControllerError::new(code::INVALID, m));
    if !is_object_id(&w.id) || !is_object_id(&w.site) {
        return bad("the write's id or site isn't an id");
    }
    match &w.op {
        WriteOp::RenameClient { mac, name } | WriteOp::RenameDevice { mac, name } => {
            if !is_mac(mac) {
                return bad("not a lowercase MAC");
            }
            if name.len() > MAX_TEXT || name.chars().any(char::is_control) {
                return bad("a name is at most 128 bytes without control characters");
            }
        }
        WriteOp::SetProfiles {
            mac,
            profile,
            allowed,
            ..
        } => {
            if !is_mac(mac) {
                return bad("not a lowercase MAC");
            }
            if !access_names(profile.as_deref(), allowed).iter().all(|n| ours(n)) {
                return bad("a profile id isn't one");
            }
        }
        WriteOp::RemoveMember { mac, group } => {
            if !is_mac(mac) || !is_object_id(group) {
                return bad("not a lowercase MAC and a group id");
            }
        }
        WriteOp::CreateGroup { name, .. }
        | WriteOp::MergeGroups { name, .. }
        | WriteOp::DeleteGroup { name, .. } => {
            if !ours(name) {
                return bad("Picket makes, merges and deletes only the groups and tags named as its own");
            }
            let ids = match &w.op {
                WriteOp::MergeGroups { keep, from, .. } if keep == from => {
                    return bad("a group isn't merged into itself");
                }
                WriteOp::MergeGroups { keep, from, .. } => vec![keep, from],
                WriteOp::DeleteGroup { id, .. } => vec![id],
                _ => vec![],
            };
            if ids.into_iter().any(|i| !is_object_id(i)) {
                return bad("a group id isn't an id");
            }
        }
    }
    Ok(())
}

/// Whether a controller with `caps` has what `op` changes.
pub fn supported(op: &WriteOp, caps: &picket_api::unifi::Capabilities) -> bool {
    match op {
        WriteOp::RenameClient { .. } | WriteOp::RenameDevice { .. } => true,
        WriteOp::RemoveMember { .. } => caps.groups,
        WriteOp::SetProfiles { kind, .. }
        | WriteOp::CreateGroup { kind, .. }
        | WriteOp::MergeGroups { kind, .. }
        | WriteOp::DeleteGroup { kind, .. } => match kind {
            GroupKind::ClientGroup => caps.groups,
            GroupKind::DeviceTag => caps.tags,
        },
    }
}

/// What an accepted write did: the id of what it created, and whether the read-back shows it.
/// `error`: why the read-back couldn't tell (the write stands; a later read can verify it).
#[derive(Debug, PartialEq, Eq)]
pub struct Done {
    pub created: Option<String>,
    pub verified: bool,
    pub error: Option<ControllerError>,
}

impl Done {
    /// The read-back after an accepted write: `Ok(verified)`, or the error that stopped it.
    /// `partial`: why a write stopped after some of its requests went through; never verified.
    fn read_back(
        created: Option<String>,
        r: Result<bool, ControllerError>,
        partial: Option<ControllerError>,
    ) -> Self {
        if let Some(e) = partial {
            return Self {
                created,
                verified: false,
                error: Some(e),
            };
        }
        match r {
            Ok(verified) => Self {
                created,
                verified,
                error: None,
            },
            Err(e) => Self {
                created,
                verified: false,
                error: Some(e),
            },
        }
    }
}

/// Whether the edge may still write.
#[async_trait::async_trait]
pub trait Gate: Sync {
    /// Has core confirm it, before each write request and the read that request goes by.
    async fn check(&self) -> Result<(), ControllerError>;
    /// Whether anything this edge knows has taken that back since, asked right before each request
    /// goes out.
    fn still_open(&self) -> Result<(), ControllerError>;
}

#[cfg(feature = "testkit")]
#[async_trait::async_trait]
impl<F: Fn() -> Result<(), ControllerError> + Sync> Gate for F {
    async fn check(&self) -> Result<(), ControllerError> {
        self()
    }

    fn still_open(&self) -> Result<(), ControllerError> {
        Ok(())
    }
}

/// Makes `w` on site `name` (the site's API name) and reads it back.
pub async fn apply(
    client: &ControllerClient,
    name: &str,
    w: &ControllerWrite,
    gate: &dyn Gate,
) -> Result<Done, ControllerError> {
    match &w.op {
        WriteOp::RenameClient { mac, name: to } => {
            let (list, record) = ("rest/user", "rest/user");
            rename(client, gate, name, (list, record), mac, to).await
        }
        WriteOp::RenameDevice { mac, name: to } => {
            let (list, record) = ("stat/device", "rest/device");
            rename(client, gate, name, (list, record), mac, to).await
        }
        WriteOp::SetProfiles {
            kind,
            mac,
            profile,
            allowed,
        } => {
            let names = access_names(profile.as_deref(), allowed);
            set_profiles(client, gate, name, *kind, mac, &names).await
        }
        WriteOp::RemoveMember { mac, group } => remove_member(client, gate, name, mac, group).await,
        WriteOp::CreateGroup { kind, name: n } => create(client, gate, name, *kind, n).await,
        WriteOp::MergeGroups {
            kind,
            name: n,
            keep,
            from,
        } => merge(client, gate, name, *kind, n, keep, from).await,
        WriteOp::DeleteGroup { kind, id, name: n } => delete(client, gate, name, *kind, id, n).await,
    }
}

/// Sends a write, once `gate` allows it; any 2xx is acceptance. A legacy reply's `rc` must be
/// `ok`.
async fn send(
    client: &ControllerClient,
    gate: &dyn Gate,
    method: Method,
    path: &str,
    body: impl Into<Option<&Value>>,
) -> Result<Value, ControllerError> {
    gate.check().await?;
    send_now(client, gate, method, path, body.into()).await
}

/// [`send`] once core has confirmed the write ([`Gate::check`]) and what it goes by was read after that.
async fn send_now(
    client: &ControllerClient,
    gate: &dyn Gate,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value, ControllerError> {
    let still = || gate.still_open();
    let r = match client.call_while(method, path, body, MAX_SMALL, &still).await {
        Ok(r) => r,
        // The controller may have made it: the read-back decides, as for a cut body.
        Err(e) if e.code == code::NO_REPLY => return Ok(Value::Null),
        Err(e) => return Err(e),
    };
    // A successful response head is acceptance. If the body was cut, empty or malformed,
    // require independent read-back and never infer the new object's id.
    if !r.status.is_success() {
        return decode(path, &r);
    }
    let Ok(v) = decode::<Value>(path, &r) else {
        return Ok(Value::Null);
    };
    if let Some(meta) = v.get("meta") {
        let meta: Meta = serde_json::from_value(meta.clone()).unwrap_or_default();
        meta.check(path).map_err(error)?;
    }
    Ok(v)
}

/// Refuses (`client_known`) when the saved or the active client list has `target`.
async fn no_record(client: &ControllerClient, site: &str, target: &str) -> Result<(), ControllerError> {
    for list in ["rest/user", "stat/sta"] {
        let listed = records(client, site, list).await?;
        if listed.iter().any(|c| mac(&c.mac).as_deref() == Some(target)) {
            return Err(ControllerError::new(
                code::CLIENT_KNOWN,
                "the controller has a record of the client again; nothing was changed",
            ));
        }
    }
    Ok(())
}

/// What names a client or a UniFi device in the controller's lists.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Record {
    #[serde(rename = "_id")]
    id: Option<String>,
    mac: String,
    name: Option<String>,
}

async fn records(client: &ControllerClient, site: &str, list: &str) -> Result<Vec<Record>, ControllerError> {
    let p = legacy(site, list);
    client
        .get::<Legacy<Record>>(&p, MAX_LIST_BYTES)
        .await?
        .ok(&p)
        .map_err(error)
}

/// Renames the client or device `target`: found in `list`, changed at `record`.
async fn rename(
    client: &ControllerClient,
    gate: &dyn Gate,
    site: &str,
    (list, record): (&str, &str),
    target: &str,
    to: &str,
) -> Result<Done, ControllerError> {
    let find = |l: Vec<Record>| l.into_iter().find(|c| mac(&c.mac).as_deref() == Some(target));
    let id = find(records(client, site, list).await?)
        .ok_or_else(|| ControllerError::new(code::NOT_FOUND, "the controller has no record of it"))?
        .id
        .filter(|i| is_object_id(i))
        .ok_or_else(|| ControllerError::new(code::INCOMPATIBLE, "its record has no usable id"))?;
    let path = legacy(site, &format!("{record}/{id}"));
    let reply = send(client, gate, Method::PUT, &path, &json!({ "name": to })).await?;
    if to.is_empty() && list == "stat/device" {
        // No read can tell: the device is listed with its model's name.
        return if reply["data"][0]["name"] == "" {
            Ok(Done::read_back(None, Ok(true), None))
        } else {
            Err(ControllerError::new(
                code::MISMATCH,
                "the controller's reply doesn't show the name cleared; check it in UniFi",
            ))
        };
    }
    let after = records(client, site, list)
        .await
        .map(|l| find(l).is_some_and(|c| clean(c.name.as_deref().unwrap_or("")) == clean(to)));
    Ok(Done::read_back(None, after, None))
}

/// The one object of `list` whose `key` is `id`: none is `not_found`, several `incompatible`.
fn only<'a>(list: &'a [Value], key: &str, id: &str, what: &str) -> Result<&'a Value, ControllerError> {
    let mut it = list
        .iter()
        .filter(|o| o.get(key).and_then(Value::as_str) == Some(id));
    let first = it
        .next()
        .ok_or_else(|| ControllerError::new(code::NOT_FOUND, format!("a {what} isn't there")))?;
    if it.next().is_some() {
        return Err(ControllerError::new(
            code::INCOMPATIBLE,
            format!("a {what} is listed twice"),
        ));
    }
    Ok(first)
}

/// The members `obj[field]` lists, when it lists them whole: an array of MACs, within bound.
fn members(obj: &Value, field: &str) -> Result<Vec<String>, ControllerError> {
    let bad = || {
        ControllerError::new(
            code::INCOMPATIBLE,
            format!("a member list ({field}) this release can't read"),
        )
    };
    let list = obj.get(field).and_then(Value::as_array).ok_or_else(bad)?;
    if list.len() > MAX_GROUP_MEMBERS {
        return Err(ControllerError::new(
            code::TRUNCATED,
            format!("a member list ({field}) is over {MAX_GROUP_MEMBERS} entries"),
        ));
    }
    list.iter()
        .map(|m| m.as_str().and_then(mac).ok_or_else(bad))
        .collect()
}

/// Puts `target` in group or tag `id` (`add`), or takes it out, every other member as the
/// controller lists it right before the put, while it is still named `name`. `Ok(None)`: nothing
/// to change, nothing sent; `Ok(Some(others))`: the other members a client group was put back
/// with (a tag's put names only `target`).
async fn put_member(
    o: &Objects<'_>,
    gate: &dyn Gate,
    (id, name): (&str, &str),
    target: &str,
    add: bool,
) -> Result<Option<BTreeSet<String>>, ControllerError> {
    gate.check().await?;
    let list = o.list().await?;
    let raw = o
        .named(&list, id, name)?
        .ok_or_else(|| ControllerError::new(code::NOT_FOUND, "a group or tag isn't there"))?;
    if members(raw, field(o.kind))?.iter().any(|m| m == target) == add {
        return Ok(None);
    }
    let one = [target.to_owned()];
    let (adds, removes): (&[String], &[String]) = if add { (&one, &[]) } else { (&[], &one) };
    let body = change(o.kind, raw, adds, removes)?;
    send_now(o.client, gate, Method::PUT, &o.path(Some(id)), Some(&body)).await?;
    Ok(Some(match o.kind {
        GroupKind::ClientGroup => members(&body, field(o.kind))?
            .into_iter()
            .filter(|m| m != target)
            .collect(),
        GroupKind::DeviceTag => BTreeSet::new(),
    }))
}

/// The key of an object's id.
fn id_key(kind: GroupKind) -> &'static str {
    match kind {
        GroupKind::ClientGroup => "id",
        GroupKind::DeviceTag => "_id",
    }
}

/// The key of an object's member list.
fn field(kind: GroupKind) -> &'static str {
    match kind {
        GroupKind::ClientGroup => "members",
        GroupKind::DeviceTag => "member_device_macs",
    }
}

/// Those of `list` that Picket's names claim, each with its raw object.
fn picket(kind: GroupKind, list: &[Value]) -> Result<Vec<(Group, &Value)>, ControllerError> {
    let mut out = Vec::new();
    for v in list {
        let name = v.get("name").and_then(Value::as_str).unwrap_or("");
        if ObjectRole::of(name).is_none() {
            continue;
        }
        let id = v.get(id_key(kind)).and_then(Value::as_str).unwrap_or("");
        only(list, id_key(kind), id, "group or tag")?;
        let group = Group {
            id: id.to_owned(),
            name: name.to_owned(),
            members: members(v, field(kind))?,
        };
        out.push((group, v));
    }
    Ok(out)
}

/// The body that adds `add` to `obj` and takes `remove` out of it, keeping the rest.
fn change(kind: GroupKind, obj: &Value, add: &[String], remove: &[String]) -> Result<Value, ControllerError> {
    let field = field(kind);
    if members(obj, field)?.len() + add.len() > MAX_GROUP_MEMBERS {
        return Err(ControllerError::new(
            code::INVALID,
            format!("the group or tag would be over {MAX_GROUP_MEMBERS} entries"),
        ));
    }
    Ok(match kind {
        GroupKind::ClientGroup => {
            let stays = |m: &&Value| !m.as_str().and_then(mac).is_some_and(|m| remove.contains(&m));
            let listed = obj[field].as_array().into_iter().flatten();
            let next: Vec<Value> = listed
                .filter(stays)
                .cloned()
                .chain(add.iter().map(|m| json!(m)))
                .collect();
            let mut out = obj.clone();
            out[field] = Value::Array(next);
            out
        }
        GroupKind::DeviceTag => {
            json!({"name": obj["name"], "device_mac_additions": add, "device_mac_removals": remove})
        }
    })
}

/// How the controller lists groups of one kind.
struct Objects<'a> {
    client: &'a ControllerClient,
    site: &'a str,
    kind: GroupKind,
}

impl Objects<'_> {
    fn path(&self, id: Option<&str>) -> String {
        match self.kind {
            GroupKind::ClientGroup => group_path(self.site, id),
            GroupKind::DeviceTag => tags_path(self.site, id),
        }
    }

    fn delete_path(&self, id: &str) -> String {
        match self.kind {
            GroupKind::ClientGroup => group_path(self.site, Some(id)),
            GroupKind::DeviceTag => delete_tag_path(id),
        }
    }

    async fn list(&self) -> Result<Vec<Value>, ControllerError> {
        let (path, what) = match self.kind {
            GroupKind::ClientGroup => (groups_path(self.site), "client groups"),
            GroupKind::DeviceTag => (tags_path(self.site, None), "device tags"),
        };
        let mut l = match self.client.get::<Vec<Value>>(&path, MAX_META_BYTES).await {
            Ok(l) => l,
            Err(e) if e.code == code::NOT_FOUND => {
                return Err(ControllerError::new(
                    code::INCOMPATIBLE,
                    format!("this controller has no {what}"),
                ));
            }
            Err(e) => return Err(e),
        };
        if self.kind == GroupKind::ClientGroup {
            l.retain(|g| g.get("type").and_then(Value::as_str) == Some(CLIENTS));
        }
        Ok(l)
    }

    /// The object `id` of `list` while it is still named `name`; `None` once it is gone.
    fn named<'v>(
        &self,
        list: &'v [Value],
        id: &str,
        name: &str,
    ) -> Result<Option<&'v Value>, ControllerError> {
        match only(list, id_key(self.kind), id, "group or tag") {
            Ok(o) if o.get("name").and_then(Value::as_str) == Some(name) => Ok(Some(o)),
            Ok(_) => Err(ControllerError::new(
                code::MISMATCH,
                "the group or tag was renamed; it is left alone",
            )),
            Err(e) if e.code == code::NOT_FOUND => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Deletes `id` as [`send_now`] does, and reads the list again: verified when `shows` finds
    /// the outcome there.
    async fn remove(
        &self,
        gate: &dyn Gate,
        id: &str,
        shows: impl Fn(&[Value]) -> Result<bool, ControllerError>,
    ) -> Result<Done, ControllerError> {
        send_now(self.client, gate, Method::DELETE, &self.delete_path(id), None).await?;
        let after = self.list().await.and_then(|l| shows(&l));
        Ok(Done::read_back(None, after, None))
    }

    fn lists(&self, l: &[Value], id: &str) -> bool {
        l.iter()
            .any(|o| o.get(id_key(self.kind)).and_then(Value::as_str) == Some(id))
    }
}

/// A client group listed with other members than its put sent: the write may have undone someone's
/// change, and no later read can tell.
fn changed_meanwhile() -> ControllerError {
    ControllerError::new(
        code::MISMATCH,
        "a client group was changed in UniFi during the write; check its members",
    )
}

/// Puts `target` in a group or tag of each of `names`, and takes it out of every other of Picket's.
/// Each is read again right before its put; a client group the read-back lists with other members
/// than its put sent was changed meanwhile, and the write fails with `mismatch`.
async fn set_profiles(
    client: &ControllerClient,
    gate: &dyn Gate,
    site: &str,
    kind: GroupKind,
    target: &str,
    names: &[String],
) -> Result<Done, ControllerError> {
    let o = Objects { client, site, kind };
    let list = o.list().await?;
    let groups = picket(kind, &list)?;
    let one = [target.to_owned()];
    // Each change, checked against this read with nothing sent: the group or tag, and whether
    // `target` goes in.
    let mut puts = Vec::new();
    for name in names {
        let named = || groups.iter().filter(|(g, _)| &g.name == name);
        let Some((g, raw)) = named().min_by(|a, b| a.0.id.cmp(&b.0.id)) else {
            return Err(ControllerError::new(
                code::NOT_FOUND,
                format!("{name:?} isn't in UniFi"),
            ));
        };
        if !named().any(|(g, _)| g.members.contains(&one[0])) {
            change(kind, raw, &one, &[])?;
            puts.push((g, true));
        }
    }
    for (g, raw) in &groups {
        if !names.contains(&g.name) && g.members.contains(&one[0]) {
            change(kind, raw, &[], &one)?;
            puts.push((g, false));
        }
    }
    // The puts made: each group's id, and the other members it was put back with.
    let mut sent = Vec::new();
    let mut partial = None;
    for (g, add) in puts {
        match put_member(&o, gate, (&g.id, &g.name), target, add).await {
            Ok(others) => sent.extend(others.map(|m| (&g.id, m))),
            // Nothing went out yet.
            Err(e) if sent.is_empty() => return Err(e),
            Err(e) => {
                partial = Some(e);
                break;
            }
        }
    }
    let after = o.list().await.and_then(|l| {
        Ok(picket(kind, &l)?
            .into_iter()
            .map(|(g, _)| g)
            .collect::<Vec<Group>>())
    });
    if partial.is_none()
        && kind == GroupKind::ClientGroup
        && let Ok(now) = &after
        && sent.iter().any(|(id, others)| {
            now.iter().find(|g| g.id == **id).is_some_and(|g| {
                g.members
                    .iter()
                    .filter(|m| *m != target)
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    != *others
            })
        })
    {
        return Err(changed_meanwhile());
    }
    let after = after.map(|now| gives_access(&now, target, names));
    Ok(Done::read_back(None, after, partial))
}

/// Takes `target`, a client without a record, out of client group `id`.
async fn remove_member(
    client: &ControllerClient,
    gate: &dyn Gate,
    site: &str,
    target: &str,
    id: &str,
) -> Result<Done, ControllerError> {
    let kind = GroupKind::ClientGroup;
    let o = Objects { client, site, kind };
    no_record(client, site, target).await?;
    // The group's members: a group that is gone has none.
    let listed = |l: &[Value]| match only(l, id_key(kind), id, "client group") {
        Ok(g) => Ok(members(g, field(kind))?.into_iter().collect::<BTreeSet<_>>()),
        Err(e) if e.code == code::NOT_FOUND => Ok(BTreeSet::new()),
        Err(e) => Err(e),
    };
    gate.check().await?;
    let list = o.list().await?;
    let mut others = listed(&list)?;
    if !others.remove(target) {
        return Ok(nothing_to_do(None));
    }
    let g = only(&list, id_key(kind), id, "client group")?;
    let body = change(kind, g, &[], &[target.to_owned()])?;
    send_now(client, gate, Method::PUT, &o.path(Some(id)), Some(&body)).await?;
    let after = o.list().await.and_then(|l| {
        let there = o.lists(&l, id).then(|| listed(&l)).transpose()?;
        Ok(there.map(|mut now| (now.remove(target), now)))
    });
    if let Ok(Some((_, now))) = &after
        && *now != others
    {
        return Err(changed_meanwhile());
    }
    let after = after.map(|g| g.is_none_or(|(still, _)| !still));
    Ok(Done::read_back(None, after, None))
}

/// What a write finds already done.
fn nothing_to_do(created: Option<String>) -> Done {
    Done::read_back(created, Ok(true), None)
}

async fn create(
    client: &ControllerClient,
    gate: &dyn Gate,
    site: &str,
    kind: GroupKind,
    name: &str,
) -> Result<Done, ControllerError> {
    let o = Objects { client, site, kind };
    let id_of = |v: &Value| {
        v.get(id_key(kind))
            .and_then(Value::as_str)
            .filter(|i| is_object_id(i))
            .map(str::to_owned)
    };
    let find = |l: &[Value]| {
        l.iter()
            .find(|v| v.get("name").and_then(Value::as_str) == Some(name))
            .map(id_of)
    };
    if let Some(id) = find(&o.list().await?) {
        return Ok(nothing_to_do(id));
    }
    let body = match kind {
        GroupKind::ClientGroup => json!({ "name": name, "type": CLIENTS, "members": [] }),
        GroupKind::DeviceTag => json!({ "name": name, "member_device_macs": [] }),
    };
    let created = id_of(&send(client, gate, Method::POST, &o.path(None), &body).await?);
    let after = o.list().await.map(|l| find(&l));
    let created = created.or_else(|| after.as_ref().ok().cloned().flatten().flatten());
    Ok(Done::read_back(created, after.map(|f| f.is_some()), None))
}

async fn merge(
    client: &ControllerClient,
    gate: &dyn Gate,
    site: &str,
    kind: GroupKind,
    name: &str,
    keep: &str,
    from: &str,
) -> Result<Done, ControllerError> {
    let o = Objects { client, site, kind };
    let set = |g: &Value| Ok(members(g, field(kind))?.into_iter().collect::<BTreeSet<_>>());
    let gone = || ControllerError::new(code::NOT_FOUND, "the group or tag to merge into isn't there");
    // `keep` and its members as listed, and the members of `from` that it lacks; `None` once
    // `from` is gone.
    type Missing = (Value, BTreeSet<String>, Vec<String>);
    let missing = |l: &[Value]| -> Result<Option<Missing>, ControllerError> {
        let Some(f) = o.named(l, from, name)? else {
            return Ok(None);
        };
        let k = o.named(l, keep, name)?.ok_or_else(gone)?;
        let has = set(k)?;
        let mut lacks = members(f, field(kind))?;
        lacks.retain(|m| !has.contains(m));
        Ok(Some((k.clone(), has, lacks)))
    };
    // Whether only `keep` is left, with all of `all`.
    let merged = |l: &[Value], all: &BTreeSet<String>| -> Result<bool, ControllerError> {
        let kept = o.named(l, keep, name)?.map(set).transpose()?;
        Ok(!o.lists(l, from) && kept.is_some_and(|k| all.is_subset(&k)))
    };
    gate.check().await?;
    let Some((k, mut all, lacks)) = missing(&o.list().await?)? else {
        return Ok(nothing_to_do(None));
    };
    if !lacks.is_empty() {
        let body = change(kind, &k, &lacks, &[])?;
        send_now(client, gate, Method::PUT, &o.path(Some(keep)), Some(&body)).await?;
        all.extend(lacks);
        // What stops it from here leaves both, and asking again goes on from there. This read is
        // also the last before the deletion.
        gate.check().await?;
        let list = o.list().await?;
        match missing(&list)? {
            None => return Ok(Done::read_back(None, merged(&list, &all), None)),
            Some((_, has, l)) if l.is_empty() => {
                if kind == GroupKind::ClientGroup && has != all {
                    return Err(changed_meanwhile());
                }
            }
            Some(_) => {
                return Err(ControllerError::new(
                    code::MISMATCH,
                    "the merged group doesn't show every member; neither was deleted",
                ));
            }
        }
    }
    o.remove(gate, from, |l| merged(l, &all)).await
}

async fn delete(
    client: &ControllerClient,
    gate: &dyn Gate,
    site: &str,
    kind: GroupKind,
    id: &str,
    name: &str,
) -> Result<Done, ControllerError> {
    let o = Objects { client, site, kind };
    gate.check().await?;
    if o.named(&o.list().await?, id, name)?.is_none() {
        return Ok(nothing_to_do(None));
    }
    o.remove(gate, id, |l| Ok(!o.lists(l, id))).await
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
        let set = |mac: &str, profile: &str| WriteOp::SetProfiles {
            kind: GroupKind::ClientGroup,
            mac: mac.into(),
            profile: Some(profile.into()),
            allowed: vec![],
        };
        assert!(check(&w(set("aa:bb:cc:dd:ee:01", "kids"))).is_ok());
        for bad in [
            set("AA:bb:cc:dd:ee:01", "kids"),
            set("aa:bb:cc:dd:ee:01", ""),
            set("aa:bb:cc:dd:ee:01", "a\nb"),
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

    const MAC: &str = "aa:bb:cc:dd:ee:01";
    const CLIENT: GroupKind = GroupKind::ClientGroup;

    #[test]
    fn changes_keep_other_members_and_fields() {
        let (me, other) = ([MAC.to_owned()], ["aa:bb:cc:dd:ee:02".to_owned()]);
        let g =
            json!({"id": "g1", "name": "x", "type": "CLIENTS", "members": ["AA:BB:CC:DD:EE:02"], "extra": 1});
        let next = change(CLIENT, &g, &me, &[]).unwrap();
        assert_eq!(next["members"], json!(["AA:BB:CC:DD:EE:02", MAC]));
        assert_eq!(next["extra"], 1);
        let back = change(CLIENT, &next, &[], &other).unwrap();
        assert_eq!(back["members"], json!([MAC]));
        let t = json!({"_id": "t1", "name": "x", "member_device_macs": ["aa:bb:cc:dd:ee:02"]});
        assert_eq!(
            change(GroupKind::DeviceTag, &t, &me, &other).unwrap(),
            json!({"name": "x", "device_mac_additions": me, "device_mac_removals": other})
        );
    }

    /// A member list that isn't read whole is never put back: adding to a missing or malformed
    /// one would drop every member it failed to show. Nor does it verify anything.
    #[test]
    fn changes_need_the_whole_member_list() {
        let name = "Picket:Default:kids";
        for g in [
            json!({"id": "g1", "name": name}),
            json!({"id": "g1", "name": name, "members": null}),
            json!({"id": "g1", "name": name, "members": "aa:bb:cc:dd:ee:02"}),
            json!({"id": "g1", "name": name, "members": ["aa:bb:cc:dd:ee:02", 7]}),
            json!({"id": "g1", "name": name, "members": ["aa:bb:cc:dd:ee:02", "not-a-mac"]}),
        ] {
            let e = change(CLIENT, &g, &[MAC.into()], &[]).unwrap_err();
            assert_eq!(e.code, code::INCOMPATIBLE, "{g}");
            let e = picket(CLIENT, std::slice::from_ref(&g)).unwrap_err();
            assert_eq!(e.code, code::INCOMPATIBLE, "{g}");
        }
        let g = json!({"id": "g1", "name": name, "members": []});
        let e = picket(CLIENT, &[g.clone(), g.clone()]).unwrap_err();
        assert_eq!(e.code, code::INCOMPATIBLE, "listed twice");
        let e = only(&[g], "id", "g2", "client group").unwrap_err();
        assert_eq!(e.code, code::NOT_FOUND);
        // Others' groups are not looked at.
        assert!(
            picket(CLIENT, &[json!({"id": "g1", "name": "Printers"})])
                .unwrap()
                .is_empty()
        );
    }

    /// A full group takes no one more; taking one out still works.
    #[test]
    fn a_full_group_takes_no_one_more() {
        let full: Vec<String> = (0..MAX_GROUP_MEMBERS)
            .map(|i| {
                format!(
                    "aa:bb:cc:{:02x}:{:02x}:{:02x}",
                    i >> 16 & 0xff,
                    i >> 8 & 0xff,
                    i & 0xff
                )
            })
            .collect();
        let g = json!({"id": "g1", "members": full});
        let e = change(CLIENT, &g, &["ff:ff:ff:ff:ff:ff".into()], &[]).unwrap_err();
        assert_eq!(e.code, code::INVALID);
        let less = change(CLIENT, &g, &[], &full[..1]).unwrap();
        assert_eq!(less["members"].as_array().unwrap().len(), MAX_GROUP_MEMBERS - 1);
    }
}
