//! The C2PA `c2pa.hash.bmff.v3` hard-binding assertion (C2PA 2.5, 16.3.2): a
//! hash of an ISO BMFF asset (MP4, MOV, HEIF, AVIF, …) outside the boxes its
//! exclusions select, with each hashed top-level box's file offset mixed in so
//! no top-level box can move. Validation follows C2PA 2.5, 14.12.2. See
//! `C2PA_SPEC_NOTES.md` in this crate.
//!
//! Only the `hash` form is implemented. Merkle trees (fragmented MP4, and
//! piecewise `mdat` validation) are reported as unsupported.

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

use c2pa_claim::hash::{self, Hasher};

use crate::data_hash::HashRange;
use crate::feed::{Feed, Need};
use crate::Assertion;

/// The extended type of the `uuid` box a BMFF asset embeds its C2PA manifest
/// store in (C2PA 2.5, A.5.1).
pub const C2PA_UUID: [u8; 16] = [
    0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81,
];

/// Bytes a box must hold, at an offset from its start, for an exclusion to
/// select it (`data-map` in the CDDL).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataMap {
    /// Offset from the start of the box, header included.
    pub offset: u64,
    /// The bytes that must be there.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// Part of a selected box to exclude (`subset-map` in the CDDL). A `length` of
/// zero excludes the rest of the box.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsetMap {
    /// Offset from the start of the box, header included.
    pub offset: u64,
    /// Number of bytes, or zero for the rest of the box.
    pub length: u64,
}

/// Boxes, and optionally parts of them, left out of a [`BmffHash`]
/// (`exclusions-map` in the CDDL). Field names match `c2pa-rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmffExclusion {
    /// The boxes' location, such as `/uuid` or `/moov[1]/pssh`: `/`-separated
    /// four-character codes, each optionally with a 1-based `[index]`.
    pub xpath: String,
    /// The length, header included, a selected box must have.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub length: Option<u64>,
    /// Bytes a selected box must hold.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub data: Option<Vec<DataMap>>,
    /// Only these parts of a selected box are excluded.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub subset: Option<Vec<SubsetMap>>,
    /// The FullBox version a selected box must have.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub version: Option<i64>,
    /// The 3-byte FullBox flags a selected box must have.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub flags: Option<ByteBuf>,
    /// Whether `flags` must match exactly (the default), or only be set.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub exact: Option<bool>,
}

impl BmffExclusion {
    /// Exclude every box at `xpath`, whole.
    pub fn new(xpath: impl Into<String>) -> Self {
        Self {
            xpath: xpath.into(),
            length: None,
            data: None,
            subset: None,
            version: None,
            flags: None,
            exact: None,
        }
    }

    /// The exclusion of the C2PA manifest store's top-level `uuid` box,
    /// selected by its extended type, which every BMFF hash must carry.
    pub fn c2pa_uuid() -> Self {
        Self {
            data: Some(vec![DataMap {
                offset: 8,
                value: C2PA_UUID.to_vec(),
            }]),
            ..Self::new("/uuid")
        }
    }

    /// Whether this is an exclusion validators expect: one C2PA 2.5, A.5.5
    /// requires, or of a `free` or `skip` box.
    fn is_expected(&self) -> bool {
        let bare = self.length.is_none()
            && self.subset.is_none()
            && self.version.is_none()
            && self.flags.is_none()
            && self.exact.is_none();
        match self.xpath.as_str() {
            "/free" | "/skip" => true,
            "/mfra" => bare && self.data.is_none(),
            "/uuid" => bare && *self == Self::c2pa_uuid(),
            _ => false,
        }
    }
}

/// One box of an asset, as a walk of its box tree reports it: parents before
/// children, in file order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BmffBox {
    /// The box type.
    pub name: [u8; 4],
    /// The whole box, header included.
    pub range: HashRange,
    /// 1 for a top-level box, 2 for its children, and so on.
    pub depth: u32,
    /// The FullBox version, if the box is a FullBox.
    pub version: Option<u8>,
    /// The FullBox flags, if the box is a FullBox.
    pub flags: Option<u32>,
}

/// What [`BmffHash::check`] found besides a match.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BmffHashReport {
    /// The assertion excludes something besides the boxes C2PA requires, `free`
    /// and `skip`. Informational (`assertion.bmffHash.additionalExclusionsPresent`).
    pub additional_exclusions: bool,
}

/// The C2PA `c2pa.hash.bmff.v3` hard binding (`bmff-hash-map` in the CDDL).
///
/// Field names match `c2pa-rs`. The hash has a fixed length and the default
/// exclusions select boxes by content, not position, so a
/// [`placeholder`](Self::placeholder) can be embedded and then
/// [`apply`](Self::apply)'d from the written asset without changing size.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BmffHash {
    /// The boxes left out of the hash.
    pub exclusions: Vec<BmffExclusion>,

    /// The hash algorithm; the claim's when absent.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub alg: Option<String>,

    /// The hash of the asset outside the exclusions.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub hash: Option<ByteBuf>,

    /// Merkle tree rows, kept as decoded. Not supported: an assertion with
    /// them fails [`task`](Self::task).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub merkle: Option<Vec<c2pa_cbor::Value>>,

    /// Human-readable description of what the hash covers.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub name: Option<String>,

    /// For a live media segment, its sequence number.
    #[serde(
        rename = "sequenceNumber",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub sequence_number: Option<u64>,
}

impl BmffHash {
    /// The assertion label for a BMFF-hash hard binding.
    pub const LABEL: &'static str = "c2pa.hash.bmff.v3";

    /// The deprecated label of the same binding, hashed the same way.
    /// Validators still accept it; new manifests use [`LABEL`](Self::LABEL).
    pub const LABEL_V2: &'static str = "c2pa.hash.bmff.v2";

    /// A binding under `alg` with the exclusions C2PA requires (the C2PA
    /// manifest store's `uuid` box and `mfra`), and no hash yet.
    pub fn new(alg: impl Into<String>) -> Self {
        Self {
            exclusions: vec![BmffExclusion::c2pa_uuid(), BmffExclusion::new("/mfra")],
            alg: Some(alg.into()),
            hash: None,
            merkle: None,
            name: None,
            sequence_number: None,
        }
    }

    /// A [`new`](Self::new) binding with a zero hash of `alg`'s length, to
    /// embed and later [`apply`](Self::apply) at the same size. `None` if `alg`
    /// is not a supported hash algorithm.
    pub fn placeholder(alg: &str) -> Option<Self> {
        let len = hash::digest(alg, &[])?.len();
        Some(Self {
            hash: Some(ByteBuf::from(vec![0; len])),
            ..Self::new(alg)
        })
    }

    /// Hash what this assertion covers in an asset of `total` bytes, whose box
    /// tree is `boxes`, without doing the hashing I/O: feed the returned
    /// [`Feed`] the bytes it asks for, then [`check`](Self::check) or
    /// [`apply`](Self::apply) it.
    ///
    /// `read` returns the asset's bytes in a range, for the few bytes the
    /// exclusions' `data` conditions compare; `None` if they cannot be read.
    /// `default_alg` is the claim's `alg`. Malformed exclusions are reported
    /// here, before any byte is hashed.
    pub fn task(
        &self,
        total: u64,
        boxes: &[BmffBox],
        mut read: impl FnMut(HashRange) -> Option<Vec<u8>>,
        default_alg: Option<&str>,
    ) -> Result<BmffHashTask, BmffHashError> {
        use BmffHashError::Malformed;
        if self.merkle.is_some() {
            return Err(BmffHashError::Unsupported("Merkle trees"));
        }
        if self.exclusions.is_empty() {
            return Err(Malformed("no exclusions"));
        }
        let alg = self
            .alg
            .as_deref()
            .or(default_alg)
            .ok_or(BmffHashError::UnsupportedAlg(None))?;
        let hasher =
            Hasher::new(alg).ok_or_else(|| BmffHashError::UnsupportedAlg(Some(alg.to_string())))?;
        let tree = Tree::new(boxes, total)?;

        let mut excluded: Vec<HashRange> = Vec::new();
        // Top-level boxes excluded whole contribute no offset.
        let mut whole = Vec::new();
        for exclusion in &self.exclusions {
            let path = parse_xpath(&exclusion.xpath)?;
            let subsets = subsets(exclusion)?;
            let flags = match &exclusion.flags {
                Some(f) => {
                    Some(<[u8; 3]>::try_from(f.as_slice()).map_err(|_| Malformed("flags length"))?)
                }
                None => None,
            };
            for index in tree.select(&path) {
                let b = &boxes[index];
                if !matches(exclusion, flags, b, &mut read)? {
                    continue;
                }
                let (start, len) = (b.range.start, b.range.length);
                match &subsets {
                    None => {
                        excluded.push(b.range);
                        if b.depth == 1 {
                            whole.push(start);
                        }
                    }
                    Some(subsets) => {
                        for s in *subsets {
                            if s.offset >= len {
                                continue;
                            }
                            let rest = len - s.offset;
                            let length = if s.length == 0 {
                                rest
                            } else {
                                s.length.min(rest)
                            };
                            excluded.push(HashRange {
                                start: start + s.offset,
                                length,
                            });
                        }
                    }
                }
            }
        }
        excluded.sort_by_key(|r| r.start);

        let mut pieces = Vec::new();
        let mut cursor = 0;
        for &root in &tree.roots {
            let r = boxes[root].range;
            if r.start > cursor {
                push_included(&mut pieces, cursor, r.start, &excluded);
            }
            if !whole.contains(&r.start) {
                pieces.push(Piece::Offset(r.start));
            }
            push_included(&mut pieces, r.start, r.start + r.length, &excluded);
            cursor = r.start + r.length;
        }
        push_included(&mut pieces, cursor, total, &excluded);

        let mut task = BmffHashTask {
            hasher,
            pieces,
            next: 0,
            report: BmffHashReport {
                additional_exclusions: !self.exclusions.iter().all(BmffExclusion::is_expected),
            },
        };
        task.settle();
        Ok(task)
    }

    /// Check a fully fed [`task`](Self::task) against this assertion's hash.
    pub fn check(&self, task: BmffHashTask) -> Result<BmffHashReport, BmffHashError> {
        let report = task.report;
        let digest = task.finish().ok_or(BmffHashError::Incomplete)?;
        match &self.hash {
            Some(hash) if hash.as_slice() == digest.as_slice() => Ok(report),
            Some(_) => Err(BmffHashError::Mismatch),
            None => Err(BmffHashError::Malformed("no hash")),
        }
    }

    /// Set the hash from a fully fed [`task`](Self::task) of this assertion.
    /// Filling a [`placeholder`](Self::placeholder) keeps its encoded length.
    pub fn apply(&mut self, task: BmffHashTask) -> Result<(), BmffHashError> {
        let size = match self.hash {
            Some(_) => Some(self.to_cbor()?.len()),
            None => None,
        };
        let digest = task.finish().ok_or(BmffHashError::Incomplete)?;
        self.hash = Some(ByteBuf::from(digest));
        if let Some(size) = size {
            if self.to_cbor()?.len() != size {
                return Err(BmffHashError::SizeChanged);
            }
        }
        Ok(())
    }
}

impl Assertion for BmffHash {
    fn label(&self) -> &str {
        Self::LABEL
    }

    fn to_cbor(&self) -> Result<Vec<u8>, c2pa_cbor::Error> {
        c2pa_cbor::to_vec_deterministic(self)
    }

    fn from_cbor(bytes: &[u8]) -> Result<Self, c2pa_cbor::Error> {
        c2pa_cbor::from_slice(bytes)
    }
}

/// One step of a BMFF hash: a top-level box's offset, or bytes of the asset.
#[derive(Clone, Copy, Debug)]
enum Piece {
    Offset(u64),
    Range(HashRange),
}

/// Add `[start, end)` less `excluded` (sorted by start) to `pieces`.
fn push_included(pieces: &mut Vec<Piece>, start: u64, end: u64, excluded: &[HashRange]) {
    let mut cursor = start;
    for e in excluded {
        let e_end = e.start.saturating_add(e.length);
        if e_end <= cursor || e.start >= end {
            continue;
        }
        if e.start > cursor {
            pieces.push(Piece::Range(HashRange {
                start: cursor,
                length: e.start - cursor,
            }));
        }
        cursor = cursor.max(e_end);
    }
    if cursor < end {
        pieces.push(Piece::Range(HashRange {
            start: cursor,
            length: end - cursor,
        }));
    }
}

/// The hashing of a [`BmffHash`], driven by the caller; see [`BmffHash::task`].
/// Bytes are wanted front to back.
#[derive(Clone, Debug)]
pub struct BmffHashTask {
    hasher: Hasher,
    pieces: Vec<Piece>,
    /// The first piece not yet hashed; never an offset once settled.
    next: usize,
    report: BmffHashReport,
}

impl BmffHashTask {
    /// Hash any offsets due before the next bytes.
    fn settle(&mut self) {
        while let Some(Piece::Offset(offset)) = self.pieces.get(self.next) {
            self.hasher.update(&offset.to_be_bytes());
            self.next += 1;
        }
    }

    /// The digest, or `None` if not everything has been fed.
    fn finish(self) -> Option<Vec<u8>> {
        self.need().is_none().then(|| self.hasher.finalize())
    }
}

impl Feed for BmffHashTask {
    fn need(&self) -> Option<Need> {
        match self.pieces.get(self.next)? {
            Piece::Range(r) => Some(Need {
                offset: r.start,
                len: r.length,
            }),
            Piece::Offset(_) => None,
        }
    }

    fn feed(&mut self, data: &[u8]) -> usize {
        let Some(Piece::Range(r)) = self.pieces.get_mut(self.next) else {
            return 0;
        };
        let n = data
            .len()
            .min(usize::try_from(r.length).unwrap_or(usize::MAX));
        self.hasher.update(&data[..n]);
        r.start += n as u64;
        r.length -= n as u64;
        if r.length == 0 {
            self.next += 1;
            self.settle();
        }
        n
    }
}

/// One step of an xpath: a box type and, optionally, which of a parent's
/// children of that type (from 1).
type Step = ([u8; 4], Option<usize>);

/// Parse the constrained xpath syntax of C2PA 2.5, 16.3.2.2:
/// `/` then `/`-separated `box4cc` or `box4cc[n]`, `n` positive without
/// leading zeros.
fn parse_xpath(xpath: &str) -> Result<Vec<Step>, BmffHashError> {
    let malformed = BmffHashError::Malformed("xpath");
    let rest = xpath.strip_prefix('/').ok_or(malformed.clone())?;
    rest.split('/')
        .map(|node| {
            let (name, index) = match node.split_once('[') {
                Some((name, index)) => {
                    let digits = index.strip_suffix(']').ok_or(malformed.clone())?;
                    if digits.is_empty()
                        || digits.starts_with('0')
                        || !digits.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Err(malformed.clone());
                    }
                    (name, Some(digits.parse().map_err(|_| malformed.clone())?))
                }
                None => (node, None),
            };
            let name = <[u8; 4]>::try_from(name.as_bytes()).map_err(|_| malformed.clone())?;
            Ok((name, index))
        })
        .collect()
}

/// An exclusion's subsets, checked to be ordered and not overlap; only the
/// last may be open-ended.
fn subsets(exclusion: &BmffExclusion) -> Result<Option<&[SubsetMap]>, BmffHashError> {
    let Some(subsets) = &exclusion.subset else {
        return Ok(None);
    };
    if subsets.is_empty() {
        return Err(BmffHashError::Malformed("empty subset"));
    }
    for pair in subsets.windows(2) {
        let end = pair[0].offset.checked_add(pair[0].length);
        if pair[0].length == 0 || end.is_none_or(|end| end > pair[1].offset) {
            return Err(BmffHashError::Malformed("subsets overlap or are unordered"));
        }
    }
    Ok(Some(subsets))
}

/// Whether box `b` meets `exclusion`'s length, FullBox and data conditions.
fn matches(
    exclusion: &BmffExclusion,
    flags: Option<[u8; 3]>,
    b: &BmffBox,
    read: &mut impl FnMut(HashRange) -> Option<Vec<u8>>,
) -> Result<bool, BmffHashError> {
    if exclusion.length.is_some_and(|len| len != b.range.length) {
        return Ok(false);
    }
    // Version and flags conditions apply only to a FullBox.
    if let Some(want) = exclusion.version {
        if b.version.map(i64::from) != Some(want) {
            return Ok(false);
        }
    }
    if let Some(want) = flags {
        let Some(actual) = b.flags else {
            return Ok(false);
        };
        let want = u32::from_be_bytes([0, want[0], want[1], want[2]]);
        let ok = if exclusion.exact.unwrap_or(true) {
            actual == want
        } else {
            actual & want == want
        };
        if !ok {
            return Ok(false);
        }
    }
    for data in exclusion.data.iter().flatten() {
        let len = data.value.len() as u64;
        if data
            .offset
            .checked_add(len)
            .is_none_or(|end| end > b.range.length)
        {
            return Ok(false);
        }
        let range = HashRange {
            start: b.range.start + data.offset,
            length: len,
        };
        if read(range).ok_or(BmffHashError::Unreadable)? != data.value {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The asset's box tree, from [`BmffBox`]es in walk order.
struct Tree<'a> {
    boxes: &'a [BmffBox],
    roots: Vec<usize>,
    children: Vec<Vec<usize>>,
}

impl<'a> Tree<'a> {
    /// Rebuild the tree, checking the boxes nest within each other and the
    /// asset, and top-level boxes are in order without overlapping.
    fn new(boxes: &'a [BmffBox], total: u64) -> Result<Self, BmffHashError> {
        let invalid = BmffHashError::InvalidBoxes;
        let mut roots = Vec::new();
        let mut children = vec![Vec::new(); boxes.len()];
        let mut stack: Vec<usize> = Vec::new();
        let mut cursor = 0;
        for (i, b) in boxes.iter().enumerate() {
            let depth = usize::try_from(b.depth).map_err(|_| invalid.clone())?;
            if depth == 0 || depth > stack.len() + 1 {
                return Err(invalid);
            }
            stack.truncate(depth - 1);
            let end = b
                .range
                .start
                .checked_add(b.range.length)
                .ok_or(invalid.clone())?;
            match stack.last() {
                Some(&parent) => {
                    let p = boxes[parent].range;
                    if b.range.start < p.start || end > p.start + p.length {
                        return Err(invalid);
                    }
                    children[parent].push(i);
                }
                None => {
                    if b.range.start < cursor || end > total {
                        return Err(invalid);
                    }
                    cursor = end;
                    roots.push(i);
                }
            }
            stack.push(i);
        }
        Ok(Self {
            boxes,
            roots,
            children,
        })
    }

    /// The boxes `path` selects, in file order. An indexed step picks that
    /// child of each box the previous steps selected, so `/foo/bar[2]` is the
    /// second `bar` of every `foo`.
    fn select(&self, path: &[Step]) -> Vec<usize> {
        let mut current: Option<Vec<usize>> = None;
        for &(name, index) in path {
            let parents: Vec<&[usize]> = match &current {
                None => vec![self.roots.as_slice()],
                Some(nodes) => nodes.iter().map(|&n| self.children[n].as_slice()).collect(),
            };
            let mut next = Vec::new();
            for siblings in parents {
                let mut named = siblings
                    .iter()
                    .copied()
                    .filter(|&c| self.boxes[c].name == name);
                match index {
                    Some(n) => next.extend(named.nth(n - 1)),
                    None => next.extend(named),
                }
            }
            current = Some(next);
        }
        current.unwrap_or_default()
    }
}

/// Why building or checking a [`BmffHash`] failed. [`code`](Self::code) gives
/// the C2PA failure code.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum BmffHashError {
    /// The assertion is not well formed.
    Malformed(&'static str),
    /// The hash does not match the asset.
    Mismatch,
    /// No algorithm is given, or the one given is not supported.
    UnsupportedAlg(Option<String>),
    /// The assertion uses a feature this implementation does not.
    Unsupported(&'static str),
    /// The box tree given does not nest, or lies outside the asset.
    InvalidBoxes,
    /// The bytes an exclusion compares could not be read.
    Unreadable,
    /// Hashing changed the assertion's encoded length.
    SizeChanged,
    /// A task was not fed every byte it wanted.
    Incomplete,
    /// The assertion could not be encoded.
    Encode(String),
}

impl BmffHashError {
    /// The C2PA validation failure code (C2PA 2.5, 14.12.2), where there is one.
    pub fn code(&self) -> Option<&'static str> {
        Some(match self {
            Self::Malformed(_) => "assertion.bmffHash.malformed",
            Self::Mismatch => "assertion.bmffHash.mismatch",
            Self::UnsupportedAlg(_) => "algorithm.unsupported",
            _ => return None,
        })
    }
}

impl From<c2pa_cbor::Error> for BmffHashError {
    fn from(e: c2pa_cbor::Error) -> Self {
        Self::Encode(e.to_string())
    }
}

impl core::fmt::Display for BmffHashError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed BMFF hash: {why}"),
            Self::Mismatch => f.write_str("BMFF hash mismatch"),
            Self::UnsupportedAlg(Some(alg)) => write!(f, "unsupported BMFF hash algorithm {alg}"),
            Self::UnsupportedAlg(None) => f.write_str("BMFF hash has no algorithm"),
            Self::Unsupported(what) => write!(f, "BMFF hash {what} are not implemented"),
            Self::InvalidBoxes => f.write_str("the BMFF box tree is not well formed"),
            Self::Unreadable => f.write_str("could not read the BMFF bytes an exclusion compares"),
            Self::SizeChanged => f.write_str("BMFF hash changed length"),
            Self::Incomplete => f.write_str("BMFF hash task is incomplete"),
            Self::Encode(e) => write!(f, "BMFF hash encoding failed: {e}"),
        }?;
        if let Some(code) = self.code() {
            write!(f, " ({code})")?;
        }
        Ok(())
    }
}

impl core::error::Error for BmffHashError {}
