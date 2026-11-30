# C2PA specification notes: hard bindings and the general box hash

This crate family targets C2PA **2.4**. **2.5** is published; for box hashing
its changes are editorial (renumbering, "JPEG" renamed "JPEG 1", the normative
CDDL moved to Appendix G.4.4). Code comments cite 2.4 section numbers.

Specifications: `https://spec.c2pa.org/specifications/specifications/<version>/specs/C2PA_Specification.html`

## Ingredients

`Ingredient` models the core fields of `c2pa.ingredient.v3` (2.5 section 16.5):
`relationship` (`parentOf`, `componentOf`, or `inputTo`), optional `dc:title`,
`dc:format`, `instanceID`, `validationResults`, `activeManifest`,
`claimSignature`, `thumbnail`, `relatedAssertions`, and `digitalSourceType`. It
follows the permissive construction pattern used by `Actions`: callers enforce
semantic rules. `activeManifest` and `digitalSourceType` are mutually exclusive.
A thumbnail created in the new manifest must also appear in
`relatedAssertions`. Other optional fields are not modeled and are ignored on
decoding.

`validationResults` (2.5 section 14.2.2, `validation-results-map`) models only
`activeManifest`, a `status-codes-map` whose `success`, `informational`, and
`failure` lists are always written, even when empty. Each `status-map` has a
`code`, an optional JUMBF `url`, and an optional non-empty `explanation`.
`ingredientDeltas`, `specVersion`, and trust lists are not modeled yet.

Action v2 `parameters.ingredients` contains hashed URIs to ingredient assertions,
not plain URI strings. The signing sample uses `c2pa.opened` for a parent and
`c2pa.placed` for components. Manifest and signature references in ingredient
assertions are absolute URIs into the combined store.

## Section numbers

| Topic | 2.4 | 2.5 |
|---|---|---|
| Hashing using a general box hash | 9.2.2 | — |
| Multiple-step processing (padding) | 10.4 | 11.7 |
| Hashing and algorithms | 13.1 | 12.1 |
| Validating a general box hash | 15.12.3 | 14.12.3 |
| General box hash | 18.7 | 16.3.3 |
| Multi-part assets (`c2pa.after`) | 18.7.2 | 16.3.3.2 |
| Format-specific handling | 18.7.3.x | 16.3.3.3.x |
| Box hash CDDL | in 18.7 | Appendix G.4.4 |
| BMFF hash | 18.6 | 16.3.2 |
| Validating a BMFF hash | 15.12.2 | 14.12.2 |
| BMFF exclusion requirements | A.5.6 | A.5.5 |

## BMFF hash (2.5 16.3.2, validation 14.12.2, exclusions A.5.5)

`BmffHash` implements `c2pa.hash.bmff.v3` with a `hash`; validators also
accept the deprecated `c2pa.hash.bmff.v2`, which is hashed the same way. The
original `c2pa.hash.bmff` is ignored. Merkle trees (fragmented MP4, piecewise
`mdat`) are not implemented and fail as unsupported.

- Every byte of the file is hashed except what the exclusions select. Each
  top-level box not excluded whole is preceded by its absolute offset as an
  8-byte big-endian integer, so no top-level box can move.
- Required exclusions: the C2PA `uuid` box, selected by `data` = the C2PA
  UUID at offset 8, and `/mfra`. 2.5 says `ftyp` should *not* be excluded
  (older versions required it). Any exclusion besides those, `free` and
  `skip` gives informational `assertion.bmffHash.additionalExclusionsPresent`.
- xpath: `/` then `/`-separated four-character codes, each optionally
  `[n]` with `n` positive and no leading zeros; nothing else. An indexed step
  picks the n-th such child of *each* selected parent: `/foo/bar[2]` matches
  `/foo[2]/bar[2]` and `/foo[3]/bar[2]`.
- A box matches when its `length` (header included) is equal; `version`
  and `flags` conditions require a FullBox; `flags` must equal, or with
  `exact: false` the box's flags AND the given flags must equal the given
  flags; each `data` value must be at its offset in the box.
- `subset` offsets are from the box start, header included; ordered and not
  overlapping, else `assertion.bmffHash.malformed`. A zero length (last entry
  only) runs to the box end; bytes past the box are never hashed. A box
  excluded by subsets keeps its offset in the hash.
- No exclusions, or an empty array, is `assertion.bmffHash.malformed`; a
  wrong hash is `assertion.bmffHash.mismatch`.

Differences from c2pa-rs (checked against its `asset_io_parser.rs`):
c2pa-rs still excludes `/ftyp` by default, so its files report additional
exclusions here. Its indexed xpath steps count across all parents rather than
per parent. Its non-exact `flags` test accepts a box whose flags are a subset
of the given ones. It also lets `version`/`flags` conditions match boxes that
are not FullBoxes. Interop was checked both ways with c2patool 0.28.2 on an
MP4 without those features.

## Which hard binding

- ISO BMFF (MP4, MOV, HEIF, AVIF, …) must use `c2pa.hash.bmff.v3`.
- Non-BMFF box formats should use `c2pa.hash.boxes`. Formats with box-hash
  rules: JPEG 1, PNG, TIFF/DNG, GIF, RIFF (WAV, WebP, AVI), fonts and Ogg.
- Formats without meaningful boxes (SVG, unknown types) use `c2pa.hash.data`.
  A claim generator may choose a data hash instead of a box hash.
- c2pa-rs implements box hashing for JPEG, PNG, GIF and JPEG XL only, so RIFF,
  TIFF and font box hashes cannot be validated there.

## Box hash CDDL (2.4 and 2.5)

```cddl
box-map = {
  "boxes": [1* box-hash-map],
  ? "alg": tstr,                    ; for entries without their own
}
box-hash-map = {
  "names": [1* box-name],           ; box-name: tstr .size (1..10)
  ? "alg": tstr,
  "hash": bstr,
  ? "excluded": bool,
  ? "exclusions": [1* box-exclusions-map],
  ? "pad": bstr,
  ? "pad2": bstr,
}
box-exclusions-map = {
  "start": uint,                    ; offset from the start of the box
  "length": uint,
  ? "boxIndex": int,                ; into names; omittable with one name
}
```

- The C2PA Manifest Store is one box named `C2PA` in its own entry, with the
  hash `00`, even when a JPEG store spans several APP11 segments.
- An entry naming several boxes hashes from the first box's start to the last
  box's end, including any bytes between them.
- For an `excluded: true` entry a generator should still write an accurate hash
  for older validators, or `00` if it does not need them.

## Validation (2.4 15.12.3, 2.5 14.12.3)

| Condition | Result |
|---|---|
| `boxes` or an entry's `names` missing | `assertion.boxesHash.malformed` |
| A box in the asset not listed | `assertion.boxesHash.unknownBox` |
| Boxes listed out of order | `assertion.boxesHash.mismatch` |
| No algorithm, or an unsupported one | `algorithm.unsupported` |
| `boxIndex` naming no box; exclusions unordered, overlapping or negative | `assertion.boxesHash.malformed` |
| An exclusion ending past its box | `assertion.boxesHash.mismatch` |
| An exclusion covering anything but the store, padding or asset metadata | `assertion.boxesHash.mismatch` |
| A hash differing, for an entry not marked `excluded` | `assertion.boxesHash.mismatch` |
| Anything besides the store excluded (exclusions or `excluded` boxes) | informational `assertion.boxesHash.additionalExclusionsPresent` |

- Algorithm precedence: the entry's `alg`, then the box-map's, then the
  claim's. There is no other default.
- Asset metadata is EXIF, XMP and IPTC-equivalent data (2.5 12.2.2.9).
- `pad` and `pad2` contents are ignored.

## Format-specific box rules

- **JPEG 1:** boxes are named by ISO 10918-1 Table B.1 symbols. APP11 segments
  for other standards are listed like any other box. `SOS` and each `RSTn` are
  separate boxes, each including the entropy-coded data after its marker. A
  Multi-Picture Format file lists every image's boxes in order
  (`SOI` … `EOI`, `SOI` … `EOI`), unless it is treated as a multi-part asset, in
  which case `c2pa.after` covers the parts after the first image.
- **PNG:** the first box is `PNGh`, the 8-byte signature; then chunks by type.
- **RIFF:** each top-level `RIFF` chunk is a 12-byte box named by its media type
  (bytes 8–11, such as `WAVE` or `AVIX`). Each other first-level chunk is a box
  named by its chunk ID. Each first-level `LIST` chunk is a box named by its
  list type (bytes 8–11, such as `INFO` or `movi`) that includes everything
  nested in it. Padding bytes belong to the chunk before them.
- **GIF:** a block with a Packed Fields attribute includes the data it
  indicates (color tables). Blocks are named by label.
- **Fonts:** one box per table, in table-directory order; the directory itself
  is not hashed. The `head` table's checkSumAdjustment is treated as 0.
- **Ogg:** each logical bitstream is one box named `Stream-<serial>`, covering
  all its pages; the C2PA store is its own bitstream.
- **Multi-part (`c2pa.after`):** the last box, from the byte after the last box
  to the end of the file, allowed only in the hard binding for the whole asset.
