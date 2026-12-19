//! A signed manifest for the three executable files in an edge release.
//! Only packaging opens files by path. Runtime callers supply readers so they
//! can use the updater's existing directory handles and ownership checks.

use std::io::{self, Read};

use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};

/// The only permitted names, in manifest order.
pub const BINARIES: [&str; 3] = ["picket-edge", "picket-edge-helper", "picket-edge-update"];
/// Executable name carried by a signed AP guard release manifest.
pub const GUARD_BINARY: &str = "picket-unifi-guard";
pub const MAX_BINARY: u64 = 256 << 20;
pub const MAX_MANIFEST: u64 = 16 << 10;
pub const MAX_SIGNATURE: u64 = 64 << 10;
const FORMAT: u32 = 1;

/// Three unsigned decimal components separated by dots.
pub fn is_release_version(v: &str) -> bool {
    let mut parts = 0;
    for p in v.split('.') {
        parts += 1;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    parts == 3
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: u32,
    version: String,
    arch: String,
    binaries: [Entry; BINARIES.len()],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardDocument {
    format: u32,
    version: String,
    arch: String,
    binary: Entry,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    size: u64,
    blake3: String,
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.to_owned())
}

fn check_target(version: &str, arch: &str) -> io::Result<()> {
    if version.len() > 64
        || !is_release_version(version)
        || version.split('.').any(|p| p.parse::<u64>().is_err())
        || !matches!(arch, "x86_64" | "aarch64")
    {
        return Err(invalid("invalid edge release version or architecture"));
    }
    Ok(())
}

fn digest(input: impl Read, limit: u64) -> io::Result<(u64, blake3::Hash)> {
    let mut hasher = blake3::Hasher::new();
    // Reading one extra byte distinguishes a valid file from a valid prefix.
    hasher.update_reader(input.take(limit + 1))?;
    Ok((hasher.count(), hasher.finalize()))
}

/// Produce the exact bytes for the release signer. Hash the stripped binaries.
pub fn generate<R: Read>(
    version: &str,
    arch: &str,
    mut open: impl FnMut(&str) -> io::Result<R>,
) -> io::Result<Vec<u8>> {
    check_target(version, arch)?;
    let [edge, helper, updater] = BINARIES.map(|name| {
        let (size, hash) = digest(open(name)?, MAX_BINARY)?;
        if !(1..=MAX_BINARY).contains(&size) {
            return Err(invalid("empty or oversized edge executable"));
        }
        Ok(Entry {
            name: name.to_owned(),
            size,
            blake3: hash.to_string(),
        })
    });
    let document = Document {
        format: FORMAT,
        version: version.to_owned(),
        arch: arch.to_owned(),
        binaries: [edge?, helper?, updater?],
    };
    Ok(serde_json::to_vec(&document)?)
}

/// Only a verified manifest exposes names, lengths or hashes to the installer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    id: blake3::Hash,
    binaries: [Entry; BINARIES.len()],
}

fn bounded(reader: impl Read, max: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(invalid("oversized edge release metadata"));
    }
    Ok(bytes)
}

impl Manifest {
    /// Authenticate the exact bytes before parsing. The expected version and
    /// architecture come from the request and host, independently of the signer.
    pub fn verify(
        document: impl Read,
        signature: impl Read,
        keys: &[String],
        version: &str,
        arch: &str,
    ) -> io::Result<Self> {
        check_target(version, arch)?;
        let bytes = bounded(document, MAX_MANIFEST)?;
        let sig = bounded(signature, MAX_SIGNATURE)?;
        let text = std::str::from_utf8(&sig).map_err(|_| invalid("signature is not UTF-8"))?;
        let sig = Signature::decode(text).map_err(|_| invalid("invalid minisign signature"))?;
        if !keys.iter().any(|k| {
            PublicKey::from_base64(k.trim()).is_ok_and(|key| key.verify(&bytes, &sig, false).is_ok())
        }) {
            return Err(invalid("no trusted signature for edge release manifest"));
        }
        let doc: Document =
            serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if doc.format != FORMAT
            || doc.version != version
            || doc.arch != arch
            || sig.trusted_comment() != format!("picket-edge-manifest {version} {arch}")
        {
            return Err(invalid("wrong edge release format, version or architecture"));
        }
        for (entry, name) in doc.binaries.iter().zip(BINARIES) {
            if entry.name != name
                || !(1..=MAX_BINARY).contains(&entry.size)
                || entry.blake3.len() != 64
                || !entry
                    .blake3
                    .bytes()
                    .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(invalid("invalid edge release binary entry"));
            }
        }
        Ok(Self {
            id: blake3::hash(&bytes),
            binaries: doc.binaries,
        })
    }

    /// The offer id is independent of which trusted key signed this release.
    pub fn id(&self) -> blake3::Hash {
        self.id
    }

    /// Wire order and exact uncompressed byte counts for a bounded transfer.
    pub fn files(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        BINARIES
            .into_iter()
            .zip(self.binaries.iter().map(|entry| entry.size))
    }

    /// Signed names, lengths and content ids in wire order.
    pub fn entries(&self) -> [(&'static str, u64, &str); BINARIES.len()] {
        std::array::from_fn(|i| (BINARIES[i], self.binaries[i].size, &*self.binaries[i].blake3))
    }

    /// Check a previously written file before skipping its transfer.
    pub fn matches(&self, name: &str, input: impl Read) -> io::Result<bool> {
        let entry = self
            .binaries
            .iter()
            .find(|e| e.name == name)
            .ok_or_else(|| invalid("unknown binary"))?;
        let (size, hash) = digest(input, entry.size)?;
        Ok(size == entry.size && hash.to_hex().as_str() == entry.blake3)
    }

    /// Check the complete set on disk before executing even the new updater.
    pub fn verify_files<R: Read>(&self, mut open: impl FnMut(&str) -> io::Result<R>) -> io::Result<()> {
        for name in BINARIES {
            if !self.matches(name, open(name)?)? {
                return Err(invalid(&format!("edge release content mismatch for {name}")));
            }
        }
        Ok(())
    }
}

/// Produce the exact signed manifest bytes for a standalone `picket-unifi-guard` binary release.
pub fn generate_guard<R: Read>(
    version: &str,
    arch: &str,
    open: impl FnOnce() -> io::Result<R>,
) -> io::Result<Vec<u8>> {
    check_target(version, arch)?;
    let (size, hash) = digest(open()?, MAX_BINARY)?;
    if !(1..=MAX_BINARY).contains(&size) {
        return Err(invalid("empty or oversized guard executable"));
    }
    let document = GuardDocument {
        format: FORMAT,
        version: version.to_owned(),
        arch: arch.to_owned(),
        binary: Entry {
            name: GUARD_BINARY.to_owned(),
            size,
            blake3: hash.to_string(),
        },
    };
    Ok(serde_json::to_vec(&document)?)
}

/// Verified signed manifest for a `picket-unifi-guard` binary release offered for AP deployments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardManifest {
    id: blake3::Hash,
    binary: Entry,
}

impl GuardManifest {
    /// Authenticate the exact manifest bytes before parsing.
    pub fn verify(
        document: impl Read,
        signature: impl Read,
        keys: &[String],
        version: &str,
        arch: &str,
    ) -> io::Result<Self> {
        check_target(version, arch)?;
        let bytes = bounded(document, MAX_MANIFEST)?;
        let sig = bounded(signature, MAX_SIGNATURE)?;
        let text = std::str::from_utf8(&sig).map_err(|_| invalid("signature is not UTF-8"))?;
        let sig = Signature::decode(text).map_err(|_| invalid("invalid minisign signature"))?;
        if !keys.iter().any(|k| {
            PublicKey::from_base64(k.trim()).is_ok_and(|key| key.verify(&bytes, &sig, false).is_ok())
        }) {
            return Err(invalid("no trusted signature for guard release manifest"));
        }
        let doc: GuardDocument =
            serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if doc.format != FORMAT
            || doc.version != version
            || doc.arch != arch
            || sig.trusted_comment() != format!("picket-unifi-guard-manifest {version} {arch}")
        {
            return Err(invalid("wrong guard release format, version or architecture"));
        }
        let entry = &doc.binary;
        if entry.name != GUARD_BINARY
            || !(1..=MAX_BINARY).contains(&entry.size)
            || entry.blake3.len() != 64
            || !entry
                .blake3
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(invalid("invalid guard release binary entry"));
        }
        Ok(Self {
            id: blake3::hash(&bytes),
            binary: doc.binary,
        })
    }

    pub fn id(&self) -> blake3::Hash {
        self.id
    }

    pub fn size(&self) -> u64 {
        self.binary.size
    }

    pub fn blake3(&self) -> &str {
        &self.binary.blake3
    }

    pub fn matches(&self, input: impl Read) -> io::Result<bool> {
        let (size, hash) = digest(input, self.binary.size)?;
        Ok(size == self.binary.size && hash.to_hex().as_str() == self.binary.blake3)
    }
}

#[cfg(test)]
mod tests;
