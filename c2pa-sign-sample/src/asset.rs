//! Container access and size-stable embedding through asset-io.

use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use asset_io::{Asset, BoxInfo, Chunk, Item, Name, Structure, Updates};
use c2pa_assertions::{
    Assertion, AssetBox, BmffBox, BmffHash, BmffHashTask, BoxHash, BoxHashTask, DataHash, Feed,
    HashRange, Need, RangeDigest, Relationship, feed_reader,
};
use c2pa_store::ManifestStore;
use tempfile::NamedTempFile;

use crate::{AssetIngredient, Result, TestSigner, validation};

/// The hash algorithm for new bindings.
const ALG: &str = "sha256";

/// `asset`'s C2PA manifest store, checked to parse.
pub fn read_store<S: Read + Seek>(asset: &Asset<S>) -> Result<Vec<u8>> {
    let bytes = asset.c2pa_store()?.ok_or("no C2PA manifest store")?;
    ManifestStore::parse(&bytes)?;
    Ok(bytes)
}

/// The C2PA data-hash exclusions of the embedded manifest store, as the container
/// defines them. Containers without data-hash embedding rules are reported here.
pub fn exclusions(structure: &Structure) -> Result<Vec<HashRange>> {
    match structure.c2pa_item()? {
        Some(item) => exclusions_of(structure, item),
        None => Ok(Vec::new()),
    }
}

/// [`exclusions`] for the store's `item`. Reads nothing.
pub fn exclusions_of(structure: &Structure, item: &Item) -> Result<Vec<HashRange>> {
    let ranges = structure.c2pa_data_hash_exclusions(item).map_err(
        |e| -> Box<dyn std::error::Error + Send + Sync> {
            match e {
                asset_io::Error::UnsupportedFeature(_) => format!(
                    "{}: embedded signing/data-hash validation is not implemented ({e}); \
                     dump is supported",
                    structure.container_id()
                )
                .into(),
                e => e.into(),
            }
        },
    )?;
    Ok(ranges
        .into_iter()
        .map(|range| HashRange {
            start: range.offset(),
            length: range.len(),
        })
        .collect())
}

/// Hash every byte outside validated, ordered exclusion ranges, with bounded memory.
pub fn hash_asset<R: Read + Seek>(
    src: &mut R,
    total: u64,
    alg: &str,
    ranges: &[HashRange],
) -> Result<Vec<u8>> {
    let mut task = RangeDigest::excluding(alg, total, ranges)?;
    feed_reader(&mut task, src)?;
    Ok(task.finish().ok_or("asset hash is incomplete")?)
}

pub fn ca_path(output: &Path) -> PathBuf {
    with_suffix(output, ".ca.pem")
}

/// Where [`sign`] writes the detached manifest store of an asset it cannot embed
/// one in.
pub fn sidecar_path(output: &Path) -> PathBuf {
    with_suffix(output, ".c2pa")
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(suffix);
    PathBuf::from(path)
}

fn temporary_for(path: &Path) -> Result<NamedTempFile> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(NamedTempFile::new_in(parent)?)
}

/// Which hard binding [`sign`] uses. ISO BMFF always gets a BMFF hash, as
/// C2PA requires.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BindingChoice {
    /// A box hash for JPEG, PNG and RIFF, else a data hash.
    #[default]
    Recommended,
    /// A data hash, where the container allows one.
    Data,
}

/// The hard binding a [`Binding`] is.
#[derive(Clone, Copy)]
enum Kind {
    Data,
    Boxes,
    Bmff,
}

/// A hard binding being embedded: placeholder first, then filled in.
enum Binding {
    Data {
        binding: DataHash,
        exclusions: usize,
    },
    Boxes(BoxHash),
    Bmff(BmffHash),
}

impl Binding {
    /// A placeholder sized for the planned output.
    fn placeholder(kind: Kind, planned: &Structure) -> Result<Self> {
        Ok(match kind {
            Kind::Data => {
                let exclusions = exclusions(planned)?.len();
                let binding = DataHash::placeholder(ALG, exclusions).ok_or("unsupported hash")?;
                Self::Data {
                    binding,
                    exclusions,
                }
            }
            Kind::Boxes => {
                let boxes = planned.c2pa_boxes()?;
                let boxes = asset_boxes(&boxes)?;
                let binding = BoxHash::placeholder(ALG, boxes.iter().map(|b| b.name))
                    .ok_or("unsupported hash")?;
                Self::Boxes(binding)
            }
            Kind::Bmff => Self::Bmff(BmffHash::placeholder(ALG).ok_or("unsupported hash")?),
        })
    }

    fn assertion(&self) -> &dyn Assertion {
        match self {
            Self::Data { binding, .. } => binding,
            Self::Boxes(binding) => binding,
            Self::Bmff(binding) => binding,
        }
    }

    /// The hashing that fills in this binding for the output `written` describes,
    /// whose store is `store`: built from the planned layout, before a byte of
    /// the output exists, so it can be fed as the output is written. A BMFF hash
    /// selects boxes by what they hold, so it waits for
    /// [`task_after_write`](Self::task_after_write).
    fn task(&self, written: &Structure, store: &Item) -> Result<FillTask> {
        let total = written.total_size();
        Ok(match self {
            Self::Data { exclusions, .. } => {
                let ranges = exclusions_of(written, store)?;
                if ranges.len() != *exclusions {
                    return Err("exclusion count changed with the reserved store size".into());
                }
                let digest = RangeDigest::excluding(ALG, total, &ranges)?;
                FillTask::Data(ranges, Box::new(digest))
            }
            Self::Boxes(binding) => {
                let boxes = written.c2pa_boxes()?;
                FillTask::Boxes(binding.task(total, &asset_boxes(&boxes)?, Some(ALG))?)
            }
            Self::Bmff(_) => FillTask::Bmff(None),
        })
    }

    /// For a BMFF hash, the hashing that fills it in, built from the written
    /// output's box tree: feed it from `written`, a second read of the output.
    fn task_after_write<S: Read + Seek>(&self, written: &Asset<S>) -> Result<Option<FillTask>> {
        let Self::Bmff(binding) = self else {
            return Ok(None);
        };
        let boxes = bmff_boxes(written)?;
        let task = binding.task(written.total_size(), &boxes, read_bytes(written), Some(ALG))?;
        Ok(Some(FillTask::Bmff(Some(Box::new(task)))))
    }

    /// Fill in the real values from a fully fed [`task`](Self::task); the binding
    /// keeps its size.
    fn fill(&mut self, task: FillTask) -> Result<()> {
        match (self, task) {
            (Self::Data { binding, .. }, FillTask::Data(ranges, digest)) => {
                let hash = digest.finish().ok_or("output hash is incomplete")?;
                binding.update(ranges, hash)?;
            }
            (Self::Boxes(binding), FillTask::Boxes(task)) => binding.apply(task)?,
            (Self::Bmff(binding), FillTask::Bmff(Some(task))) => binding.apply(*task)?,
            _ => return Err("fill task does not match the binding".into()),
        }
        Ok(())
    }
}

/// The hashing a [`Binding`] is filled in from, and for a data hash the ranges
/// it excludes.
enum FillTask {
    Data(Vec<HashRange>, Box<RangeDigest>),
    Boxes(BoxHashTask),
    /// Not built until the output is written; wants nothing until then.
    Bmff(Option<Box<BmffHashTask>>),
}

impl Feed for FillTask {
    fn need(&self) -> Option<Need> {
        match self {
            Self::Data(_, task) => task.need(),
            Self::Boxes(task) => task.need(),
            Self::Bmff(task) => task.as_ref()?.need(),
        }
    }

    fn feed(&mut self, data: &[u8]) -> usize {
        match self {
            Self::Data(_, task) => task.feed(data),
            Self::Boxes(task) => task.feed(data),
            Self::Bmff(Some(task)) => task.feed(data),
            Self::Bmff(None) => 0,
        }
    }
}

/// `asset`'s box tree, as a BMFF hash takes it. Reads only box headers.
pub fn bmff_boxes<S: Read + Seek>(asset: &Asset<S>) -> Result<Vec<BmffBox>> {
    let mut boxes = Vec::new();
    asset.walk(|node| {
        let Name::FourCC(name) = node.name else {
            return Err(asset_io::Error::UnsupportedFeature(
                "BMFF box without a type",
            ));
        };
        boxes.push(BmffBox {
            name,
            range: HashRange {
                start: node.range.offset(),
                length: node.range.len(),
            },
            depth: node.depth,
            version: node.version,
            flags: node.flags,
        });
        Ok(())
    })?;
    Ok(boxes)
}

/// Reads of `asset`'s bytes, for the conditions of a BMFF hash's exclusions.
pub fn read_bytes<S: Read + Seek>(asset: &Asset<S>) -> impl FnMut(HashRange) -> Option<Vec<u8>> {
    |range| {
        let range = asset_io::ByteRange::new(range.start, range.length).ok()?;
        asset.read_range(range).ok()
    }
}

/// asset-io's boxes, with the metadata they hold, as a box hash takes them.
pub fn asset_boxes(boxes: &[BoxInfo]) -> Result<Vec<AssetBox<'_>>> {
    let range = |r: asset_io::ByteRange| HashRange {
        start: r.offset(),
        length: r.len(),
    };
    boxes
        .iter()
        .map(|b| {
            Ok(AssetBox {
                name: b.name.as_deref().ok_or("box hash requires named boxes")?,
                range: range(b.range),
                metadata: b.metadata.iter().copied().map(range).collect(),
            })
        })
        .collect()
}

/// Sign a copy of `input` with a fresh test manifest. If `input` has a manifest
/// store, it is the manifest's `parentOf` ingredient: the new store starts as a
/// copy of its store, preserving every manifest.
///
/// The source is parsed once. The output is never parsed: its layout is the write
/// plan's, and its hard binding is hashed from the bytes as they are written. A
/// BMFF hash is the exception: its exclusions select boxes by what they hold, so
/// it walks the written output's box headers and reads the output back to hash it.
/// Publish only after the signed store verifies and reads back from the output.
///
/// An asset in a format asset-io does not know cannot hold a store: it is copied
/// to `output` unchanged, with a detached store whose data hash covers all of it
/// at [`sidecar_path`].
pub fn sign(input: &Path, output: &Path, choice: BindingChoice) -> Result<()> {
    let ca = ca_path(output);
    if output.try_exists()? || ca.try_exists()? {
        return Err("output or CA file already exists; choose a new output path".into());
    }
    let mut source = File::open(input)?;
    let extension = input.extension().and_then(|extension| extension.to_str());
    let mut asset = match Asset::open(&mut source, extension) {
        Ok(asset) => asset,
        Err(asset_io::Error::UnsupportedFormat) => return sign_detached(source, output, &ca),
        Err(e) => return Err(format!("parse {}: {e}", input.display()).into()),
    };
    // ISO BMFF always gets a BMFF hash, as C2PA requires. Box hashes are
    // implemented for the containers whose boxes are tested here. Every other
    // container gets a data hash where asset-io allows one; it refuses
    // containers whose embedding rules it does not implement (PDF).
    let kind = match (asset.container_id(), choice) {
        ("bmff", _) => Kind::Bmff,
        ("jpeg" | "png" | "riff", BindingChoice::Recommended) => Kind::Boxes,
        _ => Kind::Data,
    };
    // An input with a manifest store is the parent ingredient, validated against
    // the input; its store is copied into the new one. Without a store, the
    // output is signed as a new creation.
    let mut parent = AssetIngredient::from_asset(&asset, Relationship::ParentOf)?;
    if let Some(title) = input.file_name().and_then(|name| name.to_str()) {
        parent = parent.with_title(title);
    }
    let ingredients = if parent.has_manifest_store() {
        vec![parent]
    } else {
        Vec::new()
    };
    let signer = TestSigner::new()?;
    // Plan the placement once, so the binding can size a placeholder that its
    // real values fit into: a data hash needs the number of exclusions, a box
    // hash the names of the boxes.
    let probe = DataHash::placeholder(ALG, 0).ok_or("unsupported hash algorithm")?;
    let probe = signer.build_store(&probe, &ingredients)?;
    let planned = asset.plan(&Updates::new().set_c2pa(probe))?;
    let mut binding = Binding::placeholder(kind, &planned)?;
    let mut manifest = signer.placeholder(binding.assertion(), &ingredients)?;

    // Plan the real write. The planned structure is the output's layout, so the
    // binding's hashing is set up before writing and fed as each byte is written.
    let updates = Updates::new().set_c2pa(manifest.store.clone());
    let plan = asset.write_plan(&updates)?;
    let mut fill = {
        let written = plan.structure();
        // A planned structure carries its store's type: finding it reads nothing.
        let store = written.c2pa_item()?.ok_or("planned store is missing")?;
        binding.task(written, store)?
    };
    let mut temporary = temporary_for(output)?;
    let mut sink = |chunk: Chunk<'_>| {
        fill.feed_at(chunk.offset, chunk.data);
        Ok(())
    };
    plan.execute(asset.source_mut(), temporary.as_file_mut(), &mut sink)?;
    let written = Asset::from_parts(plan.into_structure(), temporary.as_file_mut());
    if let Some(mut task) = binding.task_after_write(&written)? {
        validation::feed_asset(&mut task, &written)?;
        fill = task;
    }

    // The binding fills itself in at its placeholder's size; the store and claim
    // are then updated in place around it.
    binding.fill(fill)?;
    signer.complete(&mut manifest, binding.assertion())?;
    let item = written.c2pa_item()?.ok_or("written store is missing")?;
    written.patch_exact(item, &manifest.store)?;

    // The binding was hashed from the bytes written; check the signed store, and
    // that it is what the output now holds.
    validation::check_store(&manifest.store)?;
    if written.read_content(item)? != manifest.store {
        return Err("signed store did not read back from the output".into());
    }
    drop(written);
    publish(vec![
        (with_contents(&ca, signer.ca_pem().as_bytes())?, &ca),
        (temporary, output),
    ])
}

/// [`sign`] for an asset that cannot hold a store: copy it, and hash all of the
/// copy into a detached store.
fn sign_detached(mut source: File, output: &Path, ca: &Path) -> Result<()> {
    let sidecar = sidecar_path(output);
    if sidecar.try_exists()? {
        return Err("sidecar file already exists; choose a new output path".into());
    }
    source.rewind()?;
    let mut temporary = temporary_for(output)?;
    std::io::copy(&mut source, temporary.as_file_mut())?;
    temporary.as_file_mut().rewind()?;
    let binding = DataHash::from_reader(ALG, temporary.as_file_mut())?;
    let signer = TestSigner::new()?;
    let store = signer.build_store(&binding, &[])?;
    temporary.as_file_mut().rewind()?;
    validation::validate_detached(&store, temporary.as_file_mut())?;
    publish(vec![
        (with_contents(ca, signer.ca_pem().as_bytes())?, ca),
        (with_contents(&sidecar, &store)?, &sidecar),
        (temporary, output),
    ])
}

/// A temporary file beside `path` holding `data`.
fn with_contents(path: &Path, data: &[u8]) -> Result<NamedTempFile> {
    let mut temporary = temporary_for(path)?;
    temporary.write_all(data)?;
    Ok(temporary)
}

/// Sync each file and move it into place in order, never replacing an existing
/// file. On failure, the files already published are removed.
fn publish(files: Vec<(NamedTempFile, &Path)>) -> Result<()> {
    let mut published: Vec<&Path> = Vec::new();
    for (temporary, path) in files {
        let result = temporary.as_file().sync_all().and_then(|()| {
            temporary
                .persist_noclobber(path)
                .map(drop)
                .map_err(|e| e.error)
        });
        if let Err(error) = result {
            for done in published {
                std::fs::remove_file(done).map_err(|cleanup| {
                    format!(
                        "publish {} failed: {error}; removing {} also failed: {cleanup}",
                        path.display(),
                        done.display()
                    )
                })?;
            }
            return Err(format!("publish {}: {error}", path.display()).into());
        }
        published.push(path);
    }
    Ok(())
}
