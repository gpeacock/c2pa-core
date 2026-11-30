//! Integrity checks, deliberately separate from certificate trust evaluation.

use std::io::{Read, Seek, SeekFrom};

use asset_io::io::Io;
use asset_io::task::Task;
use asset_io::{Asset, ByteRange, HandlerRegistry, Item, Structure};
use c2pa_assertions::{
    Assertion, BmffHash, BmffHashTask, BoxHash, BoxHashTask, DataHash, Feed, Need, RangeDigest,
    feed_reader,
};
use c2pa_cbor::Value;
use c2pa_cbor::cose::{CoseSign1, Label};
use c2pa_claim::AnyClaim;
use c2pa_store::{ContentType, JumbfUri, ManifestStore};
use ed25519_dalek::{Signature, VerifyingKey};
use x509_parser::prelude::parse_x509_certificate;

use crate::{Result, asset};

#[derive(Debug)]
pub struct ValidationReport {
    pub manifests: usize,
    pub assertions: usize,
    pub signatures: usize,
    /// The label of the active hard binding that was checked.
    pub binding: &'static str,
    /// The binding excludes something besides the C2PA store (informational,
    /// `assertion.boxesHash.additionalExclusionsPresent`).
    pub additional_exclusions: bool,
}

impl ValidationReport {
    /// The C2PA success code for the hard binding that was checked.
    pub fn binding_match_code(&self) -> &'static str {
        match self.binding {
            BoxHash::LABEL => "assertion.boxesHash.match",
            BmffHash::LABEL | BmffHash::LABEL_V2 => "assertion.bmffHash.match",
            _ => "assertion.dataHash.match",
        }
    }

    /// The C2PA informational code for [`additional_exclusions`](Self::additional_exclusions),
    /// if it is set.
    pub fn additional_exclusions_code(&self) -> Option<&'static str> {
        self.additional_exclusions.then_some(match self.binding {
            BmffHash::LABEL | BmffHash::LABEL_V2 => {
                "assertion.bmffHash.additionalExclusionsPresent"
            }
            _ => "assertion.boxesHash.additionalExclusionsPresent",
        })
    }
}

/// The active manifest's hard binding.
enum ActiveBinding {
    Data(DataHash),
    Boxes(BoxHash),
    /// A BMFF hash, and the label it was found under (v3, or the deprecated v2).
    Bmff(BmffHash, &'static str),
}

fn verify_signature(bytes: &[u8], claim: &[u8]) -> Result<()> {
    let mut signature = CoseSign1::from_tagged_slice(bytes)?;
    if signature.protected.header.alg != Some(-8) {
        return Err(
            "unsupported signature algorithm: only protected EdDSA/Ed25519 is implemented".into(),
        );
    }
    if signature
        .protected
        .header
        .rest
        .iter()
        .chain(&signature.unprotected.rest)
        .any(|(label, _)| *label == Label::Int(2))
    {
        return Err("critical COSE headers are not supported by this experimental verifier".into());
    }
    if signature
        .payload
        .as_deref()
        .is_some_and(|payload| payload != claim)
    {
        return Err("COSE payload does not match the manifest's claim".into());
    }
    let chain = signature
        .protected
        .header
        .rest
        .iter()
        .chain(&signature.unprotected.rest)
        .filter(|(label, _)| *label == Label::Int(33))
        .map(|(_, value)| value)
        .collect::<Vec<_>>();
    if chain.len() != 1 {
        return Err("signature must contain exactly one x5chain header".into());
    }
    let der = match chain[0] {
        Value::Bytes(der) => der,
        Value::Array(certs) => match certs.first() {
            Some(Value::Bytes(der)) => der,
            _ => return Err("x5chain has no end-entity certificate".into()),
        },
        _ => return Err("invalid x5chain header".into()),
    };
    let (remaining, certificate) =
        parse_x509_certificate(der).map_err(|e| format!("parse signing certificate: {e}"))?;
    if !remaining.is_empty() {
        return Err("trailing data in signing certificate".into());
    }
    let spki = certificate.public_key();
    if spki.algorithm.algorithm.to_id_string() != "1.3.101.112"
        || spki.subject_public_key.unused_bits != 0
    {
        return Err("unsupported certificate public key: expected Ed25519".into());
    }
    let key: &[u8; 32] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| "invalid Ed25519 public key length")?;
    let key = VerifyingKey::from_bytes(key)?;
    signature.payload = Some(claim.to_vec());
    key.verify_strict(
        &signature.tbs_data(&[])?,
        &Signature::from_slice(&signature.signature)?,
    )?;
    Ok(())
}

/// Verify structure, all claims' assertion references and Ed25519 signatures,
/// then the active manifest's hard binding against the current asset.
/// Historical manifests' asset hashes describe older versions, not this file.
/// Certificate paths, trust, revocation, timestamps and ingredients are NOT verified.
///
/// A blocking driver for the sans-I/O steps: [`check_store`], then
/// [`Checked::binding_task`] (or, for a BMFF hash, [`Checked::bmff_task`]) fed
/// from `asset`, then [`Checked::finish`].
pub fn validate<S: Read + Seek>(
    bytes: &[u8],
    asset: &Asset<S>,
    embedded: bool,
) -> Result<ValidationReport> {
    let checked = check_store(bytes)?;
    let mut task = match checked.bmff_task(asset)? {
        Some(task) => task,
        None => {
            let store = if embedded { asset.c2pa_item()? } else { None };
            checked.binding_task(asset, store, embedded)?
        }
    };
    feed_asset(&mut task, asset)?;
    checked.finish(task)
}

/// Validate a detached manifest store `bytes` against all of the asset in
/// `src`, whatever its format: its binding must be a data hash without
/// exclusions.
pub fn validate_detached<R: Read + Seek>(bytes: &[u8], src: &mut R) -> Result<ValidationReport> {
    let checked = check_store(bytes)?;
    let mut task = checked.detached_task(src.seek(SeekFrom::End(0))?)?;
    feed_reader(&mut task, src)?;
    checked.finish(task)
}

/// Feed `task` the bytes it needs, read from `asset`'s source.
pub fn feed_asset<S: Read + Seek>(task: &mut (impl Feed + ?Sized), asset: &Asset<S>) -> Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    while let Some(need) = task.need() {
        let mut at = need.offset;
        asset.stream_range(ByteRange::new(need.offset, need.len)?, &mut buf, |chunk| {
            task.feed_at(at, chunk);
            at += chunk.len() as u64;
            Ok(())
        })?;
        if task.need() == Some(need) {
            return Err("the asset ended before the bytes its binding covers".into());
        }
    }
    Ok(())
}

/// Validate an asset with an embedded manifest store, reading it through `io`:
/// parse it as `format`, or as the format its content shows when `None`, find
/// and check the store, then hash the active binding's coverage.
/// Run it in an asset-io [`Task`], and the caller answers every read, however it
/// likes: [`Task::run`] over a file, an `async` driver, a memory map.
pub async fn validate_async(io: &mut Io, format: Option<&str>) -> Result<ValidationReport> {
    let registry = HandlerRegistry::builtin();
    let structure = Structure::parse_async(&registry, io, format).await?;
    let item = structure.c2pa_item()?;
    let bytes = structure
        .c2pa_store_async(io)
        .await?
        .ok_or("no C2PA manifest store")?;
    let checked = check_store(&bytes)?;
    let mut task = checked.binding_task(&structure, item, true)?;
    feed_async(&mut task, io).await?;
    checked.finish(task)
}

/// Feed `task` the bytes it needs through `io`, hashing each window the caller's
/// read filled in place.
pub async fn feed_async(task: &mut (impl Feed + ?Sized), io: &mut Io) -> Result<()> {
    const WINDOW: usize = 256 * 1024;
    while let Some(need) = task.need() {
        let want = usize::try_from(need.len).unwrap_or(usize::MAX).min(WINDOW);
        let bytes = io.fetch_with(need.offset, 1, want).await?;
        task.feed(&bytes[..bytes.len().min(want)]);
    }
    Ok(())
}

/// [`validate_async`] over an asset held in memory.
pub fn validate_in_memory(data: &[u8], format: &str) -> Result<ValidationReport> {
    Task::new(data.len() as u64, |mut io| async move {
        Ok(validate_async(&mut io, Some(format)).await)
    })
    .run(&mut std::io::Cursor::new(data))?
}

/// A manifest store whose claims, assertion references and signatures have been
/// checked in memory. What is left is its active hard binding against the asset.
pub struct Checked {
    report: ValidationReport,
    binding: ActiveBinding,
    default_alg: Option<String>,
}

/// Hashing the active hard binding's coverage of the asset; feed it the bytes it
/// asks for.
pub enum BindingTask {
    Data(Box<RangeDigest>),
    Boxes(BoxHashTask),
    Bmff(Box<BmffHashTask>),
}

impl Feed for BindingTask {
    fn need(&self) -> Option<Need> {
        match self {
            Self::Data(task) => task.need(),
            Self::Boxes(task) => task.need(),
            Self::Bmff(task) => task.need(),
        }
    }

    fn feed(&mut self, data: &[u8]) -> usize {
        match self {
            Self::Data(task) => task.feed(data),
            Self::Boxes(task) => task.feed(data),
            Self::Bmff(task) => task.feed(data),
        }
    }
}

impl Checked {
    /// For a BMFF hash, the hashing it calls for in `asset`: its exclusions
    /// select boxes by what they hold, so this walks the asset's box headers and
    /// reads the bytes the exclusions compare. `None` for other bindings.
    pub fn bmff_task<S: Read + Seek>(&self, asset: &Asset<S>) -> Result<Option<BindingTask>> {
        let ActiveBinding::Bmff(binding, _) = &self.binding else {
            return Ok(None);
        };
        let boxes = asset::bmff_boxes(asset)?;
        let task = binding.task(
            asset.total_size(),
            &boxes,
            asset::read_bytes(asset),
            self.default_alg.as_deref(),
        )?;
        Ok(Some(BindingTask::Bmff(Box::new(task))))
    }

    /// The hashing the active binding calls for in the asset `structure`
    /// describes. `store` is its embedded manifest store's item, from
    /// [`Structure::c2pa_item`], when `embedded`.
    /// Reads nothing, so a BMFF hash, which must read the asset's box tree, is
    /// refused: use [`bmff_task`](Self::bmff_task).
    pub fn binding_task(
        &self,
        structure: &Structure,
        store: Option<&Item>,
        embedded: bool,
    ) -> Result<BindingTask> {
        if !embedded {
            return self.detached_task(structure.total_size());
        }
        let total = structure.total_size();
        let alg = self.default_alg.as_deref();
        Ok(match &self.binding {
            ActiveBinding::Boxes(binding) => {
                let boxes = structure.c2pa_boxes()?;
                BindingTask::Boxes(binding.task(total, &asset::asset_boxes(&boxes)?, alg)?)
            }
            ActiveBinding::Bmff(..) => {
                return Err(
                    "BMFF hash validation reads the asset's box tree; sans-I/O validation of it \
                     is not implemented"
                        .into(),
                );
            }
            ActiveBinding::Data(binding) => {
                let expected = match store {
                    Some(item) => asset::exclusions_of(structure, item)?,
                    None => Vec::new(),
                };
                if binding.exclusions.as_deref().unwrap_or_default() != expected {
                    return Err(
                        "data-hash exclusions differ from the supported container's manifest ranges"
                            .into(),
                    );
                }
                BindingTask::Data(Box::new(binding.task(total, alg)?))
            }
        })
    }

    /// The hashing the active binding calls for when the store is detached from
    /// an asset of `total` bytes: a data hash over all of it. Reads nothing.
    pub fn detached_task(&self, total: u64) -> Result<BindingTask> {
        match &self.binding {
            ActiveBinding::Boxes(_) | ActiveBinding::Bmff(..) => Err(
                "a box or BMFF hash binds an embedded manifest; detached validation needs a data \
                 hash"
                    .into(),
            ),
            ActiveBinding::Data(binding) => {
                if binding.exclusions.as_deref().is_some_and(|e| !e.is_empty()) {
                    return Err(
                        "data-hash exclusions differ from the supported container's manifest ranges"
                            .into(),
                    );
                }
                let task = binding.task(total, self.default_alg.as_deref())?;
                Ok(BindingTask::Data(Box::new(task)))
            }
        }
    }

    /// Check a fully fed [`binding_task`](Self::binding_task).
    pub fn finish(mut self, task: BindingTask) -> Result<ValidationReport> {
        match (&self.binding, task) {
            (ActiveBinding::Data(binding), BindingTask::Data(task)) => {
                binding.check(*task)?;
                self.report.binding = DataHash::LABEL;
            }
            (ActiveBinding::Boxes(binding), BindingTask::Boxes(task)) => {
                self.report.additional_exclusions = binding.check(task)?.additional_exclusions;
                self.report.binding = BoxHash::LABEL;
            }
            (ActiveBinding::Bmff(binding, label), BindingTask::Bmff(task)) => {
                self.report.additional_exclusions = binding.check(*task)?.additional_exclusions;
                self.report.binding = label;
            }
            _ => return Err("binding task does not match the active binding".into()),
        }
        Ok(self.report)
    }
}

/// Check the manifest store `bytes` in memory: label consistency, every claim's
/// signature and assertion references, and that the active manifest has one
/// supported hard binding.
pub fn check_store(bytes: &[u8]) -> Result<Checked> {
    let store = ManifestStore::parse(bytes)?;
    store.verify_label_consistency()?;
    let manifests: Vec<_> = store.manifests().collect();
    if manifests.is_empty() {
        return Err("manifest store is empty".into());
    }
    let mut report = ValidationReport {
        manifests: manifests.len(),
        assertions: 0,
        signatures: 0,
        binding: "",
        additional_exclusions: false,
    };
    let mut active_binding = None;
    for (index, manifest) in manifests.iter().enumerate() {
        let claim_bytes = manifest.claim_cbor()?;
        let claim = AnyClaim::from_cbor(claim_bytes)?;
        let target = store.resolve(&JumbfUri::parse(&claim.signature)?, manifest)?;
        let offset = (target.raw.as_ptr() as usize)
            .checked_sub(manifest.raw().as_ptr() as usize)
            .and_then(|offset| offset.checked_add(target.raw.len()));
        if target.content_type() != ContentType::Signature
            || !offset.is_some_and(|end| end <= manifest.raw().len())
        {
            return Err("claim signature URI does not point inside its own manifest".into());
        }
        let signature = if let Some(content) = target.find_content(b"cbor") {
            content.data
        } else {
            target
                .find_content(b"uuid")
                .and_then(|content| content.data.get(16..))
                .ok_or("referenced signature has no COSE payload")?
        };
        verify_signature(signature, claim_bytes)?;
        report.signatures += 1;
        let mut count = 0;
        for href in claim.assertion_refs() {
            href.verify(&store, manifest, claim.alg.as_deref())
                .map_err(|e| format!("assertion {}: {e:?}", href.url()))?;
            count += 1;
            if index + 1 == manifests.len() {
                let target = store.resolve(&href.jumbf_uri()?, manifest)?;
                let label = target.label().and_then(|label| {
                    [
                        DataHash::LABEL,
                        BoxHash::LABEL,
                        BmffHash::LABEL,
                        BmffHash::LABEL_V2,
                    ]
                    .into_iter()
                    .find(|known| *known == label)
                });
                if let Some(label) = label {
                    if target.content_type() != ContentType::Cbor {
                        return Err("hard-binding assertion has the wrong content-type UUID".into());
                    }
                    if active_binding.is_some() {
                        return Err("multiple active hard bindings are unsupported".into());
                    }
                    let content = target
                        .find_content(b"cbor")
                        .ok_or("hard binding is not CBOR")?;
                    let binding = match label {
                        DataHash::LABEL => ActiveBinding::Data(DataHash::from_cbor(content.data)?),
                        BoxHash::LABEL => ActiveBinding::Boxes(BoxHash::from_cbor(content.data)?),
                        _ => ActiveBinding::Bmff(BmffHash::from_cbor(content.data)?, label),
                    };
                    active_binding = Some((binding, claim.alg.clone()));
                } else if target.label().is_some_and(|label| {
                    // C2PA 2.5, 16.3.2.1: the original BMFF hash is ignored.
                    label.starts_with("c2pa.hash.") && label != "c2pa.hash.bmff"
                }) {
                    return Err(format!("unsupported hard binding: {:?}", target.label()).into());
                }
            }
        }
        if count == 0 {
            return Err("claim has no assertion references".into());
        }
        report.assertions += count;
    }
    let (binding, default_alg) = active_binding.ok_or(
        "active manifest has no supported, signed c2pa.hash.data, c2pa.hash.boxes or \
         c2pa.hash.bmff.v3 binding",
    )?;
    Ok(Checked {
        report,
        binding,
        default_alg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use c2pa_cbor::cose::{CoseSign1Builder, HeaderBuilder};

    #[test]
    fn unsupported_signature_algorithms_fail_explicitly() {
        let signature = CoseSign1Builder::new()
            .protected(HeaderBuilder::new().algorithm(-7).build())
            .payload(vec![0xa0])
            .build()
            .to_tagged_vec()
            .unwrap();
        let error = verify_signature(&signature, &[0xa0]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unsupported signature algorithm")
        );
    }
}
