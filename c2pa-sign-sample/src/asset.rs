//! Container access and size-stable embedding through asset-io.

use std::fs::File;
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};

use asset_io::{BoxInfo, Chunk, HandlerRegistry, Item, Structure, Updates};
use c2pa_assertions::{
    Assertion, AssetBox, BoxHash, BoxHashTask, DataHash, Feed, HashRange, Need, RangeDigest,
    feed_reader,
};
use c2pa_store::ManifestStore;
use tempfile::NamedTempFile;

use crate::{Result, TestSigner, validation};

/// The hash algorithm for new bindings.
const ALG: &str = "sha256";

pub fn open(path: &Path) -> Result<(File, Structure)> {
    let (file, structure) = parse(path)?;
    let structure = structure.map_err(|e| format!("parse {}: {e}", path.display()))?;
    Ok((file, structure))
}

/// The opened file, and its structure or why it could not be parsed.
fn parse(path: &Path) -> Result<(File, asset_io::Result<Structure>)> {
    let mut file = File::open(path)?;
    let registry = HandlerRegistry::builtin();
    let extension = path.extension().and_then(|extension| extension.to_str());
    let structure = Structure::parse(&registry, &mut file, extension);
    Ok((file, structure))
}

pub fn read_store(structure: &Structure, file: &mut File) -> Result<Vec<u8>> {
    let bytes = structure
        .c2pa_store(file)?
        .ok_or("no C2PA manifest store")?;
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
pub fn hash_asset(file: &mut File, total: u64, alg: &str, ranges: &[HashRange]) -> Result<Vec<u8>> {
    let mut task = RangeDigest::excluding(alg, total, ranges)?;
    feed_reader(&mut task, file)?;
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

/// Which hard binding [`sign`] uses.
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
}

/// A hard binding being embedded: placeholder first, then filled in.
enum Binding {
    Data {
        binding: DataHash,
        exclusions: usize,
    },
    Boxes(BoxHash),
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
        })
    }

    fn assertion(&self) -> &dyn Assertion {
        match self {
            Self::Data { binding, .. } => binding,
            Self::Boxes(binding) => binding,
        }
    }

    /// The hashing that fills in this binding for the output `written` describes,
    /// whose store is `store`: built from the planned layout, before a byte of
    /// the output exists, so it can be fed as the output is written.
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
                let boxes = written.complete_boxes(Some((store, "C2PA")), "c2pa.after")?;
                FillTask::Boxes(binding.task(total, &asset_boxes(&boxes)?, Some(ALG))?)
            }
        })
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
}

impl Feed for FillTask {
    fn need(&self) -> Option<Need> {
        match self {
            Self::Data(_, task) => task.need(),
            Self::Boxes(task) => task.need(),
        }
    }

    fn feed(&mut self, data: &[u8]) -> usize {
        match self {
            Self::Data(_, task) => task.feed(data),
            Self::Boxes(task) => task.feed(data),
        }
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

/// Preserve existing manifests and append a freshly signed test manifest.
///
/// The source is parsed once. The output is never parsed: its layout is the write
/// plan's, and its hard binding is hashed from the bytes as they are written.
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
    let (mut source, structure) = match parse(input)? {
        (source, Ok(structure)) => (source, structure),
        (source, Err(asset_io::Error::UnsupportedFormat)) => {
            return sign_detached(source, output, &ca);
        }
        (_, Err(e)) => return Err(format!("parse {}: {e}", input.display()).into()),
    };
    // Box hashes are implemented for the containers whose boxes are tested here.
    // Every other container gets a data hash where asset-io allows one; it
    // refuses containers that C2PA binds otherwise (ISO BMFF) or whose embedding
    // rules it does not implement (PDF).
    let kind = match (structure.container_id(), choice) {
        ("jpeg" | "png" | "riff", BindingChoice::Recommended) => Kind::Boxes,
        _ => Kind::Data,
    };
    let previous = structure.c2pa_store(&mut source)?;
    if let Some(previous) = &previous {
        ManifestStore::parse(previous)?;
    }
    let signer = TestSigner::new()?;
    // Plan the placement once, so the binding can size a placeholder that its
    // real values fit into: a data hash needs the number of exclusions, a box
    // hash the names of the boxes.
    let probe = DataHash::placeholder(ALG, 0).ok_or("unsupported hash algorithm")?;
    let probe = signer.build_store(&probe, previous.as_deref())?;
    let planned = structure.plan(&mut source, &Updates::new().set_c2pa(probe))?;
    let mut binding = Binding::placeholder(kind, &planned)?;
    let mut manifest = signer.placeholder(binding.assertion(), previous.as_deref())?;

    // Plan the real write. The planned structure is the output's layout, so the
    // binding's hashing is set up before writing and fed as each byte is written.
    let updates = Updates::new().set_c2pa(manifest.store.clone());
    let plan = structure.write_plan(&mut source, &updates)?;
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
    plan.execute(&mut source, temporary.as_file_mut(), &mut sink)?;
    let written = plan.into_structure();

    // The binding fills itself in at its placeholder's size; the store and claim
    // are then updated in place around it.
    binding.fill(fill)?;
    signer.complete(&mut manifest, binding.assertion())?;
    let item = written.c2pa_item()?.ok_or("written store is missing")?;
    written.patch_exact(temporary.as_file_mut(), item, &manifest.store)?;

    // The binding was hashed from the bytes written; check the signed store, and
    // that it is what the output now holds.
    validation::check_store(&manifest.store)?;
    if written.read_content(temporary.as_file_mut(), item)? != manifest.store {
        return Err("signed store did not read back from the output".into());
    }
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
    let store = signer.build_store(&binding, None)?;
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
