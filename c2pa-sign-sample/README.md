# Experimental C2PA signing and asset CLI

This package demonstrates `c2pa-claim` and `c2pa-store` with
[`asset-io`](https://github.com/gpeacock/asset-io). File-format code stays in
asset-io; the core crates do not gain filesystem or container dependencies.
The sample uses the released `asset-io` 0.6.0 crate from crates.io.

**Local experiments only:** every signing invocation generates a fresh Ed25519
key and CA/end-entity certificate chain. The private key is discarded. The CA
is **not trusted by default**. These are not production credentials.

## Asset commands

```sh
# Inspect a file's embedded store, or a raw .c2pa sidecar.
cargo run -p c2pa-sign-sample --bin c2pa-asset -- dump photo.jpg
cargo run -p c2pa-sign-sample --bin c2pa-asset -- dump manifest.c2pa

# Check integrity against the actual asset bytes.
cargo run -p c2pa-sign-sample --bin c2pa-asset -- validate photo.jpg

# Append a new test-signed manifest, preserving any existing store's manifests.
# Uses a box hash for JPEG, PNG and RIFF, else a data hash.
cargo run -p c2pa-sign-sample --bin c2pa-asset -- sign photo.jpg -o signed.jpg
cargo run -p c2pa-sign-sample --bin c2pa-asset -- validate signed.jpg

# Choose a data hash instead of the recommended box hash.
cargo run -p c2pa-sign-sample --bin c2pa-asset -- sign photo.jpg -o data.jpg --data-hash

# A format asset-io does not know is copied unchanged, with a detached store
# (signed.bin.c2pa) whose data hash covers the whole asset.
cargo run -p c2pa-sign-sample --bin c2pa-asset -- sign data.bin -o signed.bin

# A detached store needs the original asset for its hard-binding check.
cargo run -p c2pa-sign-sample --bin c2pa-asset -- validate signed.bin.c2pa --asset signed.bin
```

### Async validation (optional `tokio` feature)

Validation is one sans-I/O task (`validation::validate_async`): parsing,
finding the store, checking it, and hashing the active binding, with every read
answered by its driver. The blocking CLI runs it over a file; with the `tokio`
feature, `c2pa_sign_sample::tokio::validate` runs it over any tokio
`AsyncRead + AsyncSeek` through asset-io's tokio adapter. Without the feature,
nothing depends on tokio.

```sh
cargo run -p c2pa-sign-sample --example tokio_validate --features tokio -- signed.jpg data.svg
```

`sign` writes the asset and `signed.jpg.ca.pem`, plus `signed.jpg.c2pa` for a
detached store. None of them may already exist, and the input is never
overwritten. The source is parsed once and
the output is never parsed: its layout comes from asset-io's write plan, and
its hard binding is hashed from the bytes as they are written. Output files
are published only after the signed store verifies (signatures and assertion
hashes) and reads back from the patched output.
Use an output extension appropriate to the input container: signing does not
convert media formats. Content detection takes precedence; the extension is a
fallback for formats that cannot be detected.

### Format coverage

All container features in asset-io 0.6.0 are enabled:

| Container family | Dump | Embedded test signing and active hard-binding validation |
|---|---|---|
| JPEG | yes | box hash; data hash with `--data-hash` |
| PNG | yes | box hash; data hash with `--data-hash` |
| RIFF (WebP, WAV, AVI) | yes | box hash; data hash with `--data-hash` |
| SVG | yes | data hash, including base64-encoded manifest patching |
| TIFF, GIF, ID3 and other writable containers | yes | data hash |
| ISO BMFF (MP4, HEIC, AVIF, M4A, etc.) | yes | BMFF hash (`c2pa.hash.bmff.v3`, `hash` form), whatever the choice of binding; blocking validation only |
| PDF | yes | not implemented |
| Raw C2PA | yes | detached data-hash validation with `--asset`; not an asset to embed into |
| Unknown formats | no | detached store whose data hash covers the whole asset |

A data hash is embedded wherever asset-io gives the container's data-hash
exclusions; it refuses ISO BMFF, which C2PA binds with `c2pa.hash.bmff.v3`
instead, and PDF, whose embedding rules it does not implement. Box hashes are used only for
the containers whose box naming is tested here. Unsupported bindings
and signature algorithms fail explicitly; dumping does not require the
signature or binding to be supported. The store is located with asset-io's
`Structure::c2pa_store`, which selects the C2PA superbox type, ignoring
unrelated JUMBF, and combines a BMFF original/update store.

### What validation means

This is **integrity validation, not full C2PA conformance or trust evaluation**:

- Parse the store and check reserved label/type consistency.
- Verify every manifest's v1/v2 assertion hashed-URI references.
- Verify every manifest's COSE signature over its original claim bytes, using
  the Ed25519 public key parsed from its X.509 end-entity certificate.
- Check the active manifest's referenced hard binding against the current
  asset. For `c2pa.hash.data`, embedded exclusions must exactly match the
  canonical ranges returned by asset-io for the selected manifest item;
  arbitrary exclusions are rejected. For `c2pa.hash.boxes` (C2PA 2.4, 15.12.3), the
  entries must name every box asset-io lists, in order (`unknownBox`
  otherwise, `mismatch` when reordered), and every entry but the C2PA store's
  and those marked `excluded` must match. `exclusions` must be ordered, inside
  their box, and cover only asset metadata asset-io reports in it. The
  algorithm is the entry's, else the assertion's, else the claim's. Excluding
  anything besides the store is reported as
  `assertion.boxesHash.additionalExclusionsPresent`. For `c2pa.hash.bmff.v3`
  (or the deprecated, identically hashed `v2`), the box tree comes from
  asset-io's `Structure::walk`, and the exclusions are evaluated as C2PA 2.5,
  16.3.2.2 defines them. Exclusions beyond the required C2PA `uuid` box and
  `mfra`, `free` and `skip` are reported as
  `assertion.bmffHash.additionalExclusionsPresent`. Merkle trees are not
  implemented, and the sans-I/O and tokio paths refuse a BMFF hash because
  walking the box tree is blocking. The original `c2pa.hash.bmff` is ignored,
  as the specification requires.

Historical asset bindings describe earlier versions and are not compared to the
current asset. Certificate path signatures, trust anchors, certificate validity,
revocation, timestamps, ingredients, redactions and other hard-binding schemes
are **not evaluated**. Certificate trust is explicitly reported as unevaluated,
even on a successful integrity check. External manifests using other algorithms,
bindings or exclusion conventions will fail rather than receive a partial
success. Signing an asset that already has a manifest store makes it the
`parentOf` ingredient: the new store starts as a copy of its store, and a
`c2pa.ingredient.v3` assertion references its active manifest and claim
signature and carries its `validationResults`. Trust evaluation remains outside
this sample's scope.

### Signing flow

Responsibilities are split between container geometry and signing policy:

- `AssetIngredient::from_asset` reads an `asset_io::Asset` as an ingredient.
  The asset can be over any `Read + Seek` source (a file, an in-memory
  `Cursor`, …), parsed once with `Asset::open`. Its `dc:format` is the asset's
  media type, and `with_title` sets `dc:title`. Its embedded store, if any, is
  validated against the asset with the integrity checks above. The result goes in the
  ingredient's `validationResults.activeManifest`. On success it records
  `claimSignature.validated` and `assertion.dataHash.match` or
  `assertion.boxesHash.match`. On failure it records `general.error` with an
  explanation. An invalid store is still merged and referenced; one that cannot
  be parsed is recorded but not merged. `add_to(&mut builder)` merges the store
  into a `ManifestStoreBuilder` and returns the ingredient assertion to add.
  `ingredient_from_asset(&mut builder, &asset, relationship)` does both. Because
  the new manifest is streamed after the ingredients' manifests, every
  ingredient must be merged before the first assertion is added.
- `TestSigner::build_store` and `placeholder` take a slice of these
  ingredients. The parent is merged first, so the store starts as a copy of
  its store. Components follow; manifests they share with earlier ingredients
  are dropped when their hashes match, and differing ones are an error. Each
  ingredient's assertion (`c2pa.ingredient.v3`, then `__1`, `__2`, …) uses
  absolute hashed references to its active manifest and signature. The actions
  assertion opens the parent with `c2pa.opened` (or records `c2pa.created`
  without one) and places each component with `c2pa.placed`, each with a
  hashed reference to its ingredient assertion. The CLI uses only the input as
  a parent; components are available through the Rust API, not CLI flags.
- The sample chooses a BMFF hash for ISO BMFF, a box hash for JPEG, PNG and
  RIFF, and a data hash for every other container; asset-io refuses a data
  hash where it lacks the embedding rules (PDF). The caller may choose a data
  hash instead of a box hash. An asset no handler recognizes is copied unchanged
  and gets a detached store hashing all of it. asset-io finds the store
  (`c2pa_item`), lists the
  boxes (`c2pa_boxes`, with the store as one `C2PA` box and trailing data as
  `c2pa.after`) and gives the data-hash exclusions
  (`c2pa_data_hash_exclusions`).
- The binding builds its own placeholder and fills itself in. The signer
  handles every assertion through `c2pa-assertions`' common `Assertion`
  trait (label and deterministic CBOR). `DataHash::placeholder` reserves each
  exclusion at its widest deterministic-CBOR encoding, and `DataHash::update`
  sets the real values and pads back to the placeholder's length.
  `BoxHash::placeholder` lists the planned output's box names with zero
  hashes, and `BoxHash::update` hashes each box of the written asset; box
  hashes cover contents, not positions, so they have a fixed length.
  `BmffHash::placeholder` carries the required exclusions (the C2PA `uuid`
  box, by its extended type, and `mfra`) and a zero hash. Its exclusions
  select boxes by what they hold, so it is hashed after the write: the written
  output's box headers are walked and the output is read back once, with the
  store excluded, before the store is patched in place.
- `c2pa-store`'s `ManifestStoreEditor` writes the updated assertion, claim and
  signature in place, refusing any change in length, and returns the
  assertion's new hash; `Claim::update_assertion_hash` puts it in the claim.

The app plans the placement once to learn how many ranges the container
excludes or which boxes it has, builds and signs the placeholder manifest,
writes it, hashes the output in bounded chunks, then completes the binding, claim
and signature in place and uses `Structure::patch_exact` to fill the same-size
store. Nothing changes size, so no fixed-point iteration is needed. Container
checksums and transfer encoding are handled by asset-io. RIFF excludes the
manifest chunk's header and payload but keeps its alignment padding hashed. A
final re-read verifies the result before publication.

### Dump output

The fully expanded text tree includes labels, type UUIDs, superbox sizes,
content payload sizes, salts, decoded CBOR/JSON, and COSE tags/arrays. Binary
values retain their byte count but display at most **32 bytes** of hex with
`...` on longer values. Decode errors are displayed and return a nonzero exit
status.

## Original sidecar sample

The original default binary remains available. It hashes the whole input file
and writes a detached, test-signed store plus a CA PEM:

```sh
cargo run -p c2pa-sign-sample -- input.png
# Writes input.c2pa and input.ca.pem.
```

It shares the signing implementation with the asset CLI, including detached
COSE payloads. Unlike the new asset CLI, the original sidecar command retains
its existing output-overwrite behavior.

## Tests

```sh
cargo test -p c2pa-sign-sample
```

The CLI tests exercise JPEG/PNG/RIFF/SVG sign/validate/dump roundtrips with
box and data hashes, box-hash tampering and unlisted boxes,
appending without changing historical manifests, detached validation,
tampered assets/signatures/assertions, overbroad exclusions, unsupported
bindings, and no-clobber behavior.
