//! Signed test zones for the DNSSEC tests (build-and-test.md §5 "DNSSEC": known-bad test zones,
//! denial proofs, unsigned zones), generated in the test: no network.
//!
//! A [`World`] holds zones under a test root, each signed with its own Ed25519 key (or unsigned),
//! delegated by DS records in the parent. [`World::answer`] answers a query as a validating
//! resolver asked with DO=1 and CD=1 would: the RRset with its RRSIGs, or a negative answer with
//! the SOA and the NSEC records that prove it. [`ZoneResolver`] serves the world to core's
//! validator; [`doh_server`] serves it over DoH (TLS) for the end-to-end path.

#![allow(
    dead_code,
    reason = "shared test helpers: each test binary that includes them uses only part"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use hickory_proto::dnssec::crypto::Ed25519SigningKey;
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS, NSEC, NSEC3, RRSIG, SigInput};
use hickory_proto::dnssec::{
    Algorithm, DigestType, Nsec3HashAlgorithm, PublicKey, PublicKeyBuf, SigningKey, TBS, TrustAnchors,
};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, CNAME, MX, NS, NULL, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, SerialNumber};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use jiff::Timestamp;
use picket_core::dnssec::validator::{ChainResolver, ResolveError};

pub fn name(s: &str) -> Name {
    let mut n = Name::from_ascii(s).unwrap();
    n.set_fqdn(true);
    n
}

pub fn now() -> u32 {
    u32::try_from(Timestamp::now().as_second()).unwrap()
}

/// A zone key.
pub struct Key {
    pub signing: Box<dyn SigningKey>,
    pub public: PublicKeyBuf,
    pub dnskey: DNSKEY,
    pub tag: u16,
}

impl Key {
    pub fn generate() -> Arc<Key> {
        Self::generate_with(true)
    }

    /// A key whose DNSKEY has the Zone Key bit set or not (RFC 4034 §2.1.1).
    pub fn generate_with(zone_key: bool) -> Arc<Key> {
        let der = Ed25519SigningKey::generate_pkcs8().unwrap();
        let signing = Ed25519SigningKey::from_pkcs8(&der).unwrap();
        let public = signing.to_public_key().unwrap();
        let dnskey = DNSKEY::new(zone_key, true, false, public.clone());
        let tag = dnskey.calculate_key_tag().unwrap();
        Arc::new(Key {
            signing: Box::new(signing),
            public,
            dnskey,
            tag,
        })
    }
}

/// One zone.
pub struct Zone {
    pub apex: Name,
    /// The key that signs its records (None: an unsigned zone).
    pub key: Option<Arc<Key>>,
    /// The keys its DNSKEY RRset publishes (default: its signing key).
    pub published: Option<Vec<Arc<Key>>>,
    /// The key the parent's DS names (default: its signing key; none for an unsigned zone).
    pub ds_key: Option<Arc<Key>>,
    /// (inception, expiration) of its signatures.
    pub window: (u32, u32),
    /// (inception, expiration) of the signatures over its data (every RRset but its DNSKEY,
    /// SOA, NS and its delegations' DS), when they differ from `window`.
    pub data_window: Option<(u32, u32)>,
    pub records: Vec<Record>,
}

/// The zones under a test root.
pub struct World {
    pub zones: Vec<Zone>,
    pub root_key: Arc<Key>,
    /// Queries answered: (qname, qtype).
    pub asked: Mutex<Vec<(String, String)>>,
    /// Names answered SERVFAIL.
    pub servfail: Mutex<BTreeSet<String>>,
    /// Answer every query as unreachable.
    pub unreachable: std::sync::atomic::AtomicBool,
    /// Signed zones whose parent has no DS for them.
    pub without_ds: BTreeSet<Name>,
}

pub const TTL: u32 = 300;

fn rec(n: &Name, data: RData) -> Record {
    Record::from_rdata(n.clone(), TTL, data)
}

/// A DNAME record's data (hickory reads DNAME as an unknown type; RFC 6672 §2.5: the target is
/// never compressed).
pub fn dname(target: &Name) -> RData {
    RData::Unknown {
        code: RecordType::DNAME,
        rdata: NULL::with(target.to_bytes().unwrap()),
    }
}

fn dname_target(r: &Record) -> Option<Name> {
    match &r.data {
        RData::Unknown { code, rdata } if *code == RecordType::DNAME => {
            let mut n = Name::from_bytes(&rdata.anything).unwrap();
            n.set_fqdn(true);
            Some(n)
        }
        _ => None,
    }
}

/// One question being answered ([`World::answer_message`]): the zone that holds its name, that
/// zone's records, and the aliases still followed.
struct Asked<'a> {
    z: &'a Zone,
    all: &'a [Record],
    qname: &'a Name,
    qtype: RecordType,
    hops: u8,
}

impl Asked<'_> {
    /// Whether a CNAME at the name is followed to its target.
    fn follows(&self) -> bool {
        self.qtype != RecordType::CNAME && self.hops > 0
    }
}

/// The target of the CNAME among `records`.
fn cname_target(records: &[Record]) -> Option<Name> {
    records.iter().find_map(|r| match &r.data {
        RData::CNAME(c) => Some(c.0.clone()),
        _ => None,
    })
}

/// Data of a type `code` that hickory doesn't know.
pub fn raw(code: u16, data: &[u8]) -> RData {
    RData::Unknown {
        code: RecordType::from(code),
        rdata: NULL::with(data.to_vec()),
    }
}

/// Data of an unknown type `code`.
fn unknown(code: u16) -> RData {
    raw(code, &[1, 2, 3])
}

impl World {
    /// The standard world:
    /// - `test.` signed (DS in the root): `www.test.` A 192.0.2.1, `mail.test.` A 192.0.2.3;
    /// - `unsigned.test.` unsigned (no DS): `www.unsigned.test.` A 192.0.2.2;
    /// - `expired.test.` signed with signatures that expired 10 days ago;
    /// - `nokey.test.` whose DS names a key its DNSKEY RRset doesn't hold;
    /// - `past.test.` whose data signatures expired an hour ago (its keys are signed now);
    /// - `nozone.test.` signed by a key without the Zone Key bit;
    /// - CNAMEs (issue #138), where `gone.*` names don't exist: in `test.`, `alias-nx` CNAME
    ///   `gone.test.`, `alias-www` CNAME `www.test.`, `alias-unsigned` CNAME
    ///   `gone.unsigned.test.`, `alias-other` CNAME `gone.other.test.`, `alias-past` CNAME
    ///   `gone.past.test.`, `hop1` CNAME `hop2.other.test.` (which is CNAME `alias-nx.test.`),
    ///   `*.wild` CNAME `gone.test.`, `*.wp` CNAME `gone.past.test.`, `alias-bits` CNAME
    ///   `bits.test.`, `alias-ent` CNAME `ent.test.` (an empty non-terminal: `x.ent.test.` A);
    ///   in `other.test.` (signed), `www` A and `alias` CNAME `gone.test.`; in `past.test.`,
    ///   `alias` CNAME `gone.past.test.`;
    /// - DNAMEs (issue #270), in `test.`: `dn` to `other.test.`, `dn-past` to `past.test.`,
    ///   `dn-unsigned` to `unsigned.test.`, `dn-wild` to `wild.test.`, `dn-data` to
    ///   `wdata.test.` (where `*.wdata` is A), `dn-late` to `late.test.`;
    /// - `names.test.`: RP `admin.test. .` and AFSDB 65 `db.test.`;
    /// - `late.test.`, signed with signatures that start half an hour ago, and its signed child
    ///   `kid.late.test.` with `www` A;
    /// - `pz.test.` (signed) with `*.pz` CNAME `gone.cz.pz.test.`, and its signed child
    ///   `cz.pz.test.` with `www` A;
    /// - `bits.test.`: A, MX, TYPE1234 and TYPE65280, so its NSEC bitmap spans windows 0, 4
    ///   and 255.
    pub fn standard() -> Arc<World> {
        let t = now();
        let good = (t - 86_400, t + 30 * 86_400);
        let root_key = Key::generate();
        let test_key = Key::generate();
        let mut zones = vec![Zone {
            apex: Name::root(),
            key: Some(root_key.clone()),
            published: None,
            ds_key: None,
            window: good,
            data_window: None,
            records: vec![],
        }];
        let test = Zone {
            apex: name("test."),
            key: Some(test_key),
            published: None,
            ds_key: None,
            window: good,
            data_window: None,
            records: vec![
                rec(&name("www.test."), RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))),
                rec(&name("mail.test."), RData::A(A(Ipv4Addr::new(192, 0, 2, 3)))),
                rec(&name("alias-nx.test."), RData::CNAME(CNAME(name("gone.test.")))),
                rec(&name("alias-www.test."), RData::CNAME(CNAME(name("www.test.")))),
                rec(
                    &name("alias-unsigned.test."),
                    RData::CNAME(CNAME(name("gone.unsigned.test."))),
                ),
                rec(
                    &name("alias-other.test."),
                    RData::CNAME(CNAME(name("gone.other.test."))),
                ),
                rec(&name("hop1.test."), RData::CNAME(CNAME(name("hop2.other.test.")))),
                rec(&name("*.wild.test."), RData::CNAME(CNAME(name("gone.test.")))),
                rec(&name("*.wp.test."), RData::CNAME(CNAME(name("gone.past.test.")))),
                rec(
                    &name("alias-past.test."),
                    RData::CNAME(CNAME(name("gone.past.test."))),
                ),
                rec(&name("bits.test."), RData::A(A(Ipv4Addr::new(192, 0, 2, 9)))),
                rec(&name("bits.test."), RData::MX(MX::new(10, name("mail.test.")))),
                rec(&name("bits.test."), unknown(1234)),
                rec(&name("bits.test."), unknown(65280)),
                rec(&name("alias-bits.test."), RData::CNAME(CNAME(name("bits.test.")))),
                rec(&name("x.ent.test."), RData::A(A(Ipv4Addr::new(192, 0, 2, 10)))),
                rec(&name("alias-ent.test."), RData::CNAME(CNAME(name("ent.test.")))),
                rec(&name("dn.test."), dname(&name("other.test."))),
                rec(&name("dn-past.test."), dname(&name("past.test."))),
                rec(&name("dn-unsigned.test."), dname(&name("unsigned.test."))),
                rec(&name("dn-wild.test."), dname(&name("wild.test."))),
                rec(&name("dn-data.test."), dname(&name("wdata.test."))),
                rec(&name("*.wdata.test."), RData::A(A(Ipv4Addr::new(192, 0, 2, 12)))),
                rec(&name("dn-late.test."), dname(&name("late.test."))),
                rec(&name("names.test."), raw(17, b"\x05admin\x04test\0\0")),
                rec(&name("names.test."), raw(18, b"\0A\x02db\x04test\0")),
            ],
        };
        zones.push(test);
        zones.push(Zone {
            apex: name("unsigned.test."),
            key: None,
            published: None,
            ds_key: None,
            window: good,
            data_window: None,
            records: vec![rec(
                &name("www.unsigned.test."),
                RData::A(A(Ipv4Addr::new(192, 0, 2, 2))),
            )],
        });
        zones.push(Zone {
            apex: name("expired.test."),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: (t - 30 * 86_400, t - 10 * 86_400),
            data_window: None,
            records: vec![rec(
                &name("www.expired.test."),
                RData::A(A(Ipv4Addr::new(192, 0, 2, 4))),
            )],
        });
        let nokey_signer = Key::generate();
        zones.push(Zone {
            apex: name("nokey.test."),
            key: Some(nokey_signer.clone()),
            published: Some(vec![nokey_signer]),
            ds_key: Some(Key::generate()),
            window: good,
            data_window: None,
            records: vec![rec(
                &name("www.nokey.test."),
                RData::A(A(Ipv4Addr::new(192, 0, 2, 5))),
            )],
        });
        // The zone re-signs its keys; www's signature (as an answer logged earlier carries it)
        // expired an hour ago.
        zones.push(Zone {
            apex: name("past.test."),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: good,
            data_window: Some((t - 10 * 86_400, t - 3600)),
            records: vec![
                rec(&name("www.past.test."), RData::A(A(Ipv4Addr::new(192, 0, 2, 6)))),
                rec(
                    &name("alias.past.test."),
                    RData::CNAME(CNAME(name("gone.past.test."))),
                ),
            ],
        });
        // A wildcard alias from a parent zone to a denial in its signed child, whose proof for
        // `a.d.pz.test.` is the parent's NSEC at the delegation point, the child's apex NSEC
        // proving the target's denial at the same owner.
        zones.push(Zone {
            apex: name("pz.test."),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: good,
            data_window: None,
            records: vec![rec(
                &name("*.pz.test."),
                RData::CNAME(CNAME(name("gone.cz.pz.test."))),
            )],
        });
        zones.push(Zone {
            apex: name("cz.pz.test."),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: good,
            data_window: None,
            records: vec![rec(
                &name("www.cz.pz.test."),
                RData::A(A(Ipv4Addr::new(192, 0, 2, 11))),
            )],
        });
        zones.push(Zone {
            apex: name("other.test."),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: good,
            data_window: None,
            records: vec![
                rec(&name("www.other.test."), RData::A(A(Ipv4Addr::new(192, 0, 2, 8)))),
                rec(
                    &name("alias.other.test."),
                    RData::CNAME(CNAME(name("gone.test."))),
                ),
                rec(
                    &name("hop2.other.test."),
                    RData::CNAME(CNAME(name("alias-nx.test."))),
                ),
            ],
        });
        // A zone re-signed half an hour ago: its signatures (its child's DS among them) start
        // then.
        zones.push(Zone {
            apex: name("late.test."),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: (t - 1800, t + 30 * 86_400),
            data_window: None,
            records: vec![],
        });
        zones.push(Zone {
            apex: name("kid.late.test."),
            key: Some(Key::generate()),
            published: None,
            ds_key: None,
            window: good,
            data_window: None,
            records: vec![rec(
                &name("www.kid.late.test."),
                RData::A(A(Ipv4Addr::new(192, 0, 2, 13))),
            )],
        });
        zones.push(Zone {
            apex: name("nozone.test."),
            key: Some(Key::generate_with(false)),
            published: None,
            ds_key: None,
            window: good,
            data_window: None,
            records: vec![rec(
                &name("www.nozone.test."),
                RData::A(A(Ipv4Addr::new(192, 0, 2, 7))),
            )],
        });
        Arc::new(World {
            zones,
            root_key,
            asked: Mutex::new(vec![]),
            servfail: Mutex::new(BTreeSet::new()),
            unreachable: std::sync::atomic::AtomicBool::new(false),
            without_ds: BTreeSet::new(),
        })
    }

    pub fn anchors(&self) -> TrustAnchors {
        let mut a = TrustAnchors::empty();
        a.insert(&self.root_key.public);
        a
    }

    fn zone_for(&self, qname: &Name, qtype: RecordType) -> &Zone {
        let mut best: Option<&Zone> = None;
        for z in &self.zones {
            let under = z.apex.zone_of(qname);
            let ds_at_apex = qtype == RecordType::DS && z.apex == *qname && !z.apex.is_root();
            if under && !ds_at_apex && best.is_none_or(|b| z.apex.num_labels() > b.apex.num_labels()) {
                best = Some(z);
            }
        }
        best.unwrap_or(&self.zones[0])
    }

    fn children(&self, z: &Zone) -> Vec<&Zone> {
        self.zones
            .iter()
            .filter(|c| {
                c.apex != z.apex && z.apex.zone_of(&c.apex) && c.apex.num_labels() == z.apex.num_labels() + 1
            })
            .collect()
    }

    /// Every authoritative record of `z`, unsigned: apex SOA, NS and DNSKEY, its data, and the
    /// NS and DS records of its delegations.
    fn rrs(&self, z: &Zone) -> Vec<Record> {
        let ns_name = if z.apex.is_root() {
            name("ns.root.")
        } else {
            z.apex.prepend_label("ns").unwrap()
        };
        let mut out = vec![
            rec(
                &z.apex,
                RData::SOA(SOA::new(
                    ns_name.clone(),
                    name("hostmaster.test."),
                    1,
                    3600,
                    600,
                    86_400,
                    60,
                )),
            ),
            rec(&z.apex, RData::NS(NS(ns_name.clone()))),
        ];
        if z.key.is_some() {
            let keys = z
                .published
                .clone()
                .unwrap_or_else(|| z.key.clone().into_iter().collect());
            for k in keys {
                out.push(rec(&z.apex, RData::DNSSEC(DNSSECRData::DNSKEY(k.dnskey.clone()))));
            }
        }
        out.extend(z.records.iter().cloned());
        for c in self.children(z) {
            out.push(rec(&c.apex, RData::NS(NS(c.apex.prepend_label("ns").unwrap()))));
            let key = c.ds_key.clone().or_else(|| c.key.clone());
            if let Some(k) = key.filter(|_| !self.without_ds.contains(&c.apex)) {
                // The digest of the DNSKEY as published (its flags included).
                let ds = DS::new(
                    k.tag,
                    k.public.algorithm(),
                    DigestType::SHA256,
                    k.dnskey
                        .to_digest(&c.apex, DigestType::SHA256)
                        .unwrap()
                        .as_ref()
                        .to_owned(),
                );
                out.push(rec(&c.apex, RData::DNSSEC(DNSSECRData::DS(ds))));
            }
        }
        out
    }

    pub fn sign(z: &Zone, owner: &Name, records: &[Record]) -> Option<Record> {
        let key = z.key.as_ref()?;
        let first = records.first()?;
        let chain = matches!(
            first.record_type(),
            RecordType::DNSKEY | RecordType::SOA | RecordType::NS | RecordType::DS
        );
        let window = if chain {
            z.window
        } else {
            z.data_window.unwrap_or(z.window)
        };
        let input = SigInput {
            type_covered: first.record_type(),
            algorithm: Algorithm::ED25519,
            num_labels: owner.num_labels(),
            original_ttl: first.ttl,
            sig_expiration: SerialNumber::new(window.1),
            sig_inception: SerialNumber::new(window.0),
            key_tag: key.tag,
            signer_name: z.apex.clone(),
        };
        let tbs = TBS::from_input(owner, DNSClass::IN, &input, records.iter()).unwrap();
        let sig = key.signing.sign(&tbs).unwrap();
        Some(rec(
            owner,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, sig))),
        ))
    }

    /// The RRset of (owner, type) in `z` with its RRSIG.
    fn rrset(z: &Zone, all: &[Record], owner: &Name, t: RecordType) -> Vec<Record> {
        let set: Vec<Record> = all
            .iter()
            .filter(|r| r.name == *owner && r.record_type() == t)
            .cloned()
            .collect();
        let mut out = set.clone();
        if !set.is_empty()
            && let Some(sig) = Self::sign(z, owner, &set)
        {
            out.push(sig);
        }
        out
    }

    /// The zone's NSEC chain: owner → (next, types).
    fn nsec_chain(z: &Zone, all: &[Record]) -> BTreeMap<Name, (Name, Vec<RecordType>)> {
        let mut owners: BTreeMap<Name, BTreeSet<RecordType>> = BTreeMap::new();
        for r in all {
            owners.entry(r.name.clone()).or_default().insert(r.record_type());
        }
        let names: Vec<Name> = owners.keys().cloned().collect();
        let mut chain = BTreeMap::new();
        for (i, n) in names.iter().enumerate() {
            let next = names.get(i + 1).cloned().unwrap_or_else(|| z.apex.clone());
            let mut types: Vec<RecordType> = owners[n].iter().copied().collect();
            types.push(RecordType::NSEC);
            types.push(RecordType::RRSIG);
            chain.insert(n.clone(), (next, types));
        }
        chain
    }

    fn nsec_rrset(z: &Zone, owner: &Name, next: &Name, types: &[RecordType]) -> Vec<Record> {
        let r = Record::from_rdata(
            owner.clone(),
            TTL,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next.clone(), types.iter().copied()))),
        );
        let mut out = vec![r.clone()];
        if let Some(sig) = Self::sign(z, owner, &[r]) {
            out.push(sig);
        }
        out
    }

    /// The NSEC covering `n` (the greatest owner before it).
    fn covering(
        chain: &BTreeMap<Name, (Name, Vec<RecordType>)>,
        n: &Name,
    ) -> Option<(Name, Name, Vec<RecordType>)> {
        chain
            .range(..n.clone())
            .next_back()
            .or_else(|| chain.iter().next_back())
            .map(|(o, (next, t))| (o.clone(), next.clone(), t.clone()))
    }

    /// The answer a validating resolver asked with DO=1, CD=1 gives (module docs). A name that
    /// holds a CNAME is answered with the signed CNAME RRset followed by its target's answer:
    /// the target's records, or its denial (SOA and NSEC proof) with the target's rcode.
    pub fn answer_message(&self, qname: &Name, qtype: RecordType) -> Message {
        self.answer_message_at(qname, qtype, 8)
    }

    fn answer_message_at(&self, qname: &Name, qtype: RecordType, hops: u8) -> Message {
        let mut m = Self::response_to(qname, qtype);
        let z = self.zone_for(qname, qtype);
        let all = self.rrs(z);
        let ans = Self::rrset(z, &all, qname, qtype);
        if !ans.is_empty() {
            m.answers = ans;
            return m;
        }
        let q = Asked {
            z,
            all: &all,
            qname,
            qtype,
            hops,
        };
        let alias = if q.follows() {
            Self::rrset(z, &all, qname, RecordType::CNAME)
        } else {
            vec![]
        };
        if let Some(target) = cname_target(&alias) {
            return self.chained(m, alias, vec![], &target, qtype, hops);
        }
        // The name, or an empty non-terminal above names that exist.
        let exists = all.iter().any(|r| qname.zone_of(&r.name));
        if hops > 0 && !exists {
            if let Some(m) = self.dname_answer(&q, &m) {
                return m;
            }
            if let Some(m) = self.wildcard_answer(&q, &mut m) {
                return m;
            }
        }
        Self::deny(&q, &mut m, exists);
        m
    }

    /// An empty response to (`qname`, `qtype`) as a validating resolver asked with DO=1, CD=1
    /// sends it.
    fn response_to(qname: &Name, qtype: RecordType) -> Message {
        let mut m = Message::new(0, MessageType::Response, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.metadata.recursion_available = true;
        m.metadata.checking_disabled = true;
        m.add_query(Query::query(qname.clone(), qtype));
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        edns.set_max_payload(4096);
        m.edns = Some(edns);
        m
    }

    /// The answer through a DNAME above the name (RFC 6672): its signed RRset and the unsigned
    /// CNAME synthesised from it, followed unless the question is that CNAME. `None` without one.
    fn dname_answer(&self, q: &Asked<'_>, m: &Message) -> Option<Message> {
        let (owner, target) = q
            .all
            .iter()
            .filter(|r| r.name != *q.qname && r.name.zone_of(q.qname))
            .find_map(|r| Some((r.name.clone(), dname_target(r)?)))?;
        let keep = q.qname.iter().count() - owner.iter().count();
        let to = Name::from_labels(q.qname.iter().take(keep))
            .unwrap()
            .append_domain(&target)
            .unwrap();
        let mut answers = Self::rrset(q.z, q.all, &owner, RecordType::DNAME);
        answers.push(rec(q.qname, RData::CNAME(CNAME(to.clone()))));
        let mut m = m.clone();
        if !q.follows() {
            m.answers = answers;
            return Some(m);
        }
        Some(self.chained(m, answers, vec![], &to, q.qtype, q.hops))
    }

    /// The answer from a wildcard at the closest encloser (RFC 4592), expanded with its
    /// signature (whose labels field names the wildcard) and the NSEC proving no closer name
    /// exists: its data of the question's type, else its CNAME followed. `None` without one.
    fn wildcard_answer(&self, q: &Asked<'_>, m: &mut Message) -> Option<Message> {
        let wild = self.wildcard_for(q.z, q.all, q.qname)?;
        let expand = |t: RecordType| {
            Self::rrset(q.z, q.all, &wild, t)
                .into_iter()
                .map(|mut r| {
                    r.name = q.qname.clone();
                    r
                })
                .collect::<Vec<_>>()
        };
        let chain = Self::nsec_chain(q.z, q.all);
        let proof = Self::covering(&chain, q.qname)
            .map(|(o, next, types)| Self::nsec_rrset(q.z, &o, &next, &types))
            .unwrap_or_default();
        let data = expand(q.qtype);
        if !data.is_empty() {
            let mut m = std::mem::replace(m, Message::new(0, MessageType::Response, OpCode::Query));
            m.answers = data;
            m.authorities = proof;
            return Some(m);
        }
        let alias = expand(RecordType::CNAME);
        let target = cname_target(&alias)?;
        let m = std::mem::replace(m, Message::new(0, MessageType::Response, OpCode::Query));
        Some(self.chained(m, alias, proof, &target, q.qtype, q.hops))
    }

    /// The negative answer: the zone's SOA and, for a signed zone, the NSEC proof (the name's
    /// own NSEC, an empty non-terminal's covering one, or for a name that doesn't exist the NSEC
    /// covering it and the one covering the apex wildcard, with NXDOMAIN).
    fn deny(q: &Asked<'_>, m: &mut Message, exists: bool) {
        let z = q.z;
        m.authorities = Self::rrset(z, q.all, &z.apex, RecordType::SOA);
        if z.key.is_some() {
            let chain = Self::nsec_chain(z, q.all);
            let mut proofs: Vec<(Name, Name, Vec<RecordType>)> = Vec::new();
            if exists {
                match chain.get(q.qname) {
                    Some((next, types)) => proofs.push((q.qname.clone(), next.clone(), types.clone())),
                    None => proofs.extend(Self::covering(&chain, q.qname)),
                }
            } else {
                proofs.extend(Self::covering(&chain, q.qname));
                let wild = z.apex.prepend_label("*").unwrap();
                if let Some(c) = Self::covering(&chain, &wild)
                    && !proofs.iter().any(|p| p.0 == c.0)
                {
                    proofs.push(c);
                }
            }
            for (o, next, types) in proofs {
                m.authorities.extend(Self::nsec_rrset(z, &o, &next, &types));
            }
        }
        if !exists {
            m.metadata.response_code = ResponseCode::NXDomain;
        }
    }

    /// `m` answered with `answers` (an alias), then the answer for `target`: its records, or its
    /// rcode and authority section after `proof` (a wildcard's NSEC).
    fn chained(
        &self,
        mut m: Message,
        answers: Vec<Record>,
        proof: Vec<Record>,
        target: &Name,
        qtype: RecordType,
        hops: u8,
    ) -> Message {
        let t = self.answer_message_at(target, qtype, hops - 1);
        m.answers = answers;
        m.answers.extend(t.answers);
        m.authorities = proof;
        for r in t.authorities {
            if !m.authorities.contains(&r) {
                m.authorities.push(r);
            }
        }
        m.metadata.response_code = t.metadata.response_code;
        m
    }

    /// The only NSEC3 record, with its signature, of a zone `apex` whose one name with records is its apex.
    pub fn nsec3_of_apex(&self, apex: &Name, iterations: u16, types: &[RecordType]) -> Vec<Record> {
        let hash = Nsec3HashAlgorithm::SHA1.hash(&[], apex, iterations).unwrap();
        self.nsec3(apex, (hash.as_ref(), hash.as_ref()), false, iterations, types)
    }

    /// A signed DS for `owner` from the zone above it.
    pub fn signed_ds(&self, owner: &Name) -> Vec<Record> {
        let z = self.zone_for(owner, RecordType::DS);
        let ds = DS::new(1, Algorithm::from_u8(200), DigestType::SHA256, vec![0; 32]);
        let record = rec(owner, RData::DNSSEC(DNSSECRData::DS(ds)));
        let sig = Self::sign(z, owner, std::slice::from_ref(&record)).unwrap();
        vec![record, sig]
    }

    /// The DS of the zone `apex`, signed by that zone itself.
    pub fn ds_signed_by_its_zone(&self, apex: &Name) -> Vec<Record> {
        let mut set = self.answer_message(apex, RecordType::DS).answers;
        set.retain(|r| r.record_type() == RecordType::DS);
        let z = self.zones.iter().find(|z| z.apex == *apex).unwrap();
        let sig = Self::sign(z, apex, &set).unwrap();
        set.push(sig);
        set
    }

    /// An opt-out NSEC3, with its signature, of the zone `apex` for `name` and `types`, or without types one
    /// whose range covers `name` alone.
    pub fn nsec3_at(&self, apex: &Name, name: &Name, types: Option<&[RecordType]>) -> Vec<Record> {
        let hash = Nsec3HashAlgorithm::SHA1.hash(&[], name, 0).unwrap();
        let by = |n: u8| {
            let mut h = hash.as_ref().to_vec();
            // Its first bytes stay, so the range never wraps.
            for b in h.iter_mut().rev() {
                let (to, over) = if n == 1 {
                    b.overflowing_add(1)
                } else {
                    b.overflowing_sub(1)
                };
                *b = to;
                if !over {
                    break;
                }
            }
            h
        };
        match types {
            Some(types) => self.nsec3(apex, (hash.as_ref(), &by(1)), true, 0, types),
            None => self.nsec3(apex, (&by(0), &by(1)), true, 0, &[]),
        }
    }

    fn nsec3(
        &self,
        apex: &Name,
        (from, to): (&[u8], &[u8]),
        opt_out: bool,
        iterations: u16,
        types: &[RecordType],
    ) -> Vec<Record> {
        let z = self.zones.iter().find(|z| z.apex == *apex).unwrap();
        let data = |next: &[u8]| {
            let types = types.iter().copied();
            NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                opt_out,
                iterations,
                vec![],
                next.to_vec(),
                types,
            )
            .unwrap()
        };
        let label = data(from).next_hashed_owner_name_base32().unwrap().to_string();
        let owner = apex.prepend_label(label.as_str()).unwrap();
        let record = rec(&owner, RData::DNSSEC(DNSSECRData::NSEC3(data(to))));
        let sig = Self::sign(z, &owner, std::slice::from_ref(&record)).unwrap();
        vec![record, sig]
    }

    /// The wildcard that synthesises `qname` (RFC 4592 §3.3.1): `*.` the closest encloser,
    /// when it exists.
    fn wildcard_for(&self, z: &Zone, all: &[Record], qname: &Name) -> Option<Name> {
        let mut encloser = qname.base_name();
        loop {
            if encloser == z.apex || all.iter().any(|r| encloser.zone_of(&r.name)) {
                let wild = encloser.prepend_label("*").ok()?;
                return all.iter().any(|r| r.name == wild).then_some(wild);
            }
            if !z.apex.zone_of(&encloser) || encloser.is_root() {
                return None;
            }
            encloser = encloser.base_name();
        }
    }

    pub fn answer(&self, qname: &Name, qtype: RecordType) -> Vec<u8> {
        self.answer_message(qname, qtype).to_vec().unwrap()
    }

    /// An answer without its RRSIG records and with an address that no zone has.
    pub fn forged(&self, qname: &Name) -> Vec<u8> {
        let mut m = self.answer_message(qname, RecordType::A);
        m.answers.retain(|r| r.record_type() == RecordType::A);
        for r in &mut m.answers {
            r.data = RData::A(A(Ipv4Addr::new(203, 0, 113, 99)));
        }
        m.to_vec().unwrap()
    }

    /// An answer with its RRSIG records taken out (a signed zone's answer stripped).
    pub fn stripped(&self, qname: &Name, qtype: RecordType) -> Vec<u8> {
        let mut m = self.answer_message(qname, qtype);
        m.answers.retain(|r| r.record_type() != RecordType::RRSIG);
        m.authorities.retain(|r| r.record_type() != RecordType::RRSIG);
        m.to_vec().unwrap()
    }

    /// A NODATA answer whose NSEC claims the type exists at the name (a bogus denial).
    pub fn bogus_nodata(&self, qname: &Name, qtype: RecordType) -> Vec<u8> {
        let mut m = self.answer_message(qname, qtype);
        for r in m.authorities.iter_mut() {
            if let RData::DNSSEC(DNSSECRData::NSEC(n)) = &r.data {
                let mut types: Vec<RecordType> = n.type_bit_maps().collect();
                types.push(qtype);
                r.data = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(n.next_domain_name().clone(), types)));
            }
        }
        m.to_vec().unwrap()
    }

    pub fn asked(&self, qname: &str, qtype: &str) -> usize {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|(n, t)| n.trim_end_matches('.') == qname.trim_end_matches('.') && t == qtype)
            .count()
    }

    pub fn total_asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

/// The world as core's chain resolver (DO=1, CD=1 answers, no network).
pub struct ZoneResolver(pub Arc<World>);

#[async_trait::async_trait]
impl ChainResolver for ZoneResolver {
    async fn available(&self) -> bool {
        !self.0.unreachable.load(std::sync::atomic::Ordering::Relaxed)
    }
    async fn query(&self, qname: &Name, qtype: RecordType) -> Result<Vec<u8>, ResolveError> {
        if self.0.unreachable.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(ResolveError::Unreachable("connection refused".into()));
        }
        self.0
            .asked
            .lock()
            .unwrap()
            .push((qname.to_string(), qtype.to_string()));
        if self.0.servfail.lock().unwrap().contains(&qname.to_string()) {
            let mut m = Message::new(0, MessageType::Response, OpCode::Query);
            m.add_query(Query::query(qname.clone(), qtype));
            m.metadata.response_code = ResponseCode::ServFail;
            return Ok(m.to_vec().unwrap());
        }
        Ok(self.0.answer(qname, qtype))
    }
}

/// Serves the world over DoH (POST `application/dns-message`) with a certificate for `tls_name`
/// from `ca`'s LAN CA, on 127.0.0.1; returns the address and the paths requested.
pub async fn doh_server(
    world: Arc<World>,
    lanca: &picket_core::lanca::LanCa,
    tls_name: &str,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    use rustls_pki_types::pem::PemObject;
    let (issued, key_pem) = lanca
        .issue_with_new_key(
            &[tls_name.to_string()],
            std::time::Duration::from_secs(86_400),
            jiff::Timestamp::now(),
        )
        .unwrap();
    let chain: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pki_types::CertificateDer::pem_slice_iter(
            format!("{}{}", issued.cert_pem, issued.chain_pem).as_bytes(),
        )
        .collect::<Result<_, _>>()
        .unwrap();
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let mut cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let p2 = paths.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let world = world.clone();
            let paths = p2.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let world = world.clone();
                    let paths = paths.clone();
                    async move {
                        use http_body_util::BodyExt;
                        let path = req.uri().path().to_string();
                        let body = req.into_body().collect().await?.to_bytes();
                        let q = Message::from_vec(&body).unwrap();
                        paths.lock().unwrap().push(format!(
                            "{path} cd={} do={}",
                            q.metadata.checking_disabled,
                            q.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok)
                        ));
                        let query = q.queries.first().unwrap().clone();
                        world
                            .asked
                            .lock()
                            .unwrap()
                            .push((query.name().to_string(), query.query_type().to_string()));
                        let mut a = world.answer_message(query.name(), query.query_type());
                        a.metadata.id = q.metadata.id;
                        let out = a.to_vec().unwrap();
                        Ok::<_, hyper::Error>(
                            hyper::Response::builder()
                                .header("content-type", "application/dns-message")
                                .body(http_body_util::Full::new(bytes::Bytes::from(out)))
                                .unwrap(),
                        )
                    }
                });
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "test mock server/client I/O where peer may disconnect"
                )]
                let _ = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, paths)
}

/// Serves the world over DoT (RFC 7858: length-prefixed messages over TLS, ALPN `dot`) with a
/// certificate for `tls_name` from `ca`, on 127.0.0.1; returns the address and, per query,
/// `dot cd=… do=…`.
pub async fn dot_server(
    world: Arc<World>,
    ca: &picket_core::lanca::LanCa,
    tls_name: &str,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    dot_server_with(ca, tls_name, move |q| {
        let query = q.queries.first().unwrap().clone();
        world
            .asked
            .lock()
            .unwrap()
            .push((query.name().to_string(), query.query_type().to_string()));
        world.answer_message(query.name(), query.query_type())
    })
    .await
}

/// A DoT server that answers SERVFAIL to every query (an upstream that fails while reached).
pub async fn servfail_dot_server(
    ca: &picket_core::lanca::LanCa,
    tls_name: &str,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    dot_server_with(ca, tls_name, |q| {
        let mut m = Message::new(0, MessageType::Response, OpCode::Query);
        m.add_query(q.queries.first().unwrap().clone());
        m.metadata.response_code = ResponseCode::ServFail;
        m
    })
    .await
}

/// A DoT server answering each query with `respond` (its id is set to the query's).
async fn dot_server_with(
    ca: &picket_core::lanca::LanCa,
    tls_name: &str,
    respond: impl Fn(&Message) -> Message + Send + Sync + 'static,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let respond = Arc::new(respond);
    use rustls_pki_types::pem::PemObject;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (issued, key_pem) = ca
        .issue_with_new_key(
            &[tls_name.to_string()],
            std::time::Duration::from_secs(86_400),
            jiff::Timestamp::now(),
        )
        .unwrap();
    let chain: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pki_types::CertificateDer::pem_slice_iter(
            format!("{}{}", issued.cert_pem, issued.chain_pem).as_bytes(),
        )
        .collect::<Result<_, _>>()
        .unwrap();
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let mut cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
    cfg.alpn_protocols = vec![b"dot".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, respond, seen) = (acceptor.clone(), respond.clone(), seen2.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut len = [0u8; 2];
                while tls.read_exact(&mut len).await.is_ok() {
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if tls.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let q = Message::from_vec(&body).unwrap();
                    seen.lock().unwrap().push(format!(
                        "dot cd={} do={}",
                        q.metadata.checking_disabled,
                        q.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok)
                    ));
                    let mut a = respond(&q);
                    a.metadata.id = q.metadata.id;
                    let out = a.to_vec().unwrap();
                    let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&out);
                    if tls.write_all(&framed).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// Unused-key helper so the test can also check a public key's algorithm.
pub fn algorithm(k: &Key) -> Algorithm {
    k.public.algorithm()
}
