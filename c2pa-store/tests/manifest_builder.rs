//! Tests for `ManifestStoreBuilder`: correctness of the assertions it hashes
//! and writes, streaming vs. in-memory parity, and misuse errors.
#![cfg(all(feature = "write", feature = "std"))]

use std::io::Cursor;

use c2pa_store::{ContentType, Error, JumbfUri, ManifestStore, ManifestStoreBuilder};
use sha2::{Digest, Sha256};

const SALT: &[u8] = &[9u8; 16];

/// A builder with a fixed salt, so two builds of the same content match.
fn builder() -> ManifestStoreBuilder<Vec<u8>> {
    ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:test")
        .unwrap()
        .with_salt_source(|| SALT.to_vec())
}

#[test]
fn assertions_get_a_fresh_random_salt_unless_one_is_supplied() {
    let mut builder = ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:test").unwrap();
    builder.add_cbor_assertion("c2pa.a", &[0xa0]).unwrap();
    builder.add_cbor_assertion("c2pa.b", &[0xa0]).unwrap();
    builder.add_claim("c2pa.claim.v2", &[0xa0]).unwrap();
    let bytes = builder.finish().unwrap();
    let store = ManifestStore::parse(&bytes).unwrap();
    let manifest = store.active_manifest().unwrap();
    let salts: Vec<_> = manifest
        .assertions()
        .unwrap()
        .map(|a| a.salt().unwrap())
        .collect();
    assert_eq!(salts.len(), 2);
    assert!(salts.iter().all(|salt| salt.len() == c2pa_store::SALT_LEN));
    assert_ne!(salts[0], salts[1]);

    let mut next = 0u8;
    let mut builder = ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:test")
        .unwrap()
        .with_salt_source(move || {
            next += 1;
            // The second assertion is unsalted.
            if next == 2 {
                Vec::new()
            } else {
                vec![next; 20]
            }
        });
    builder.add_cbor_assertion("c2pa.a", &[0xa0]).unwrap();
    builder.add_cbor_assertion("c2pa.b", &[0xa0]).unwrap();
    builder.add_claim("c2pa.claim.v2", &[0xa0]).unwrap();
    let bytes = builder.finish().unwrap();
    let store = ManifestStore::parse(&bytes).unwrap();
    let manifest = store.active_manifest().unwrap();
    let salts: Vec<_> = manifest.assertions().unwrap().map(|a| a.salt()).collect();
    assert_eq!(salts, [Some(&[1u8; 20][..]), None]);
}

fn simple_store(label: &str, claim: &[u8]) -> Vec<u8> {
    let mut builder = ManifestStoreBuilder::new(Vec::new(), label).unwrap();
    builder.add_claim("c2pa.claim.v2", claim).unwrap();
    builder.add_signature(&[0x80]).unwrap();
    builder.finish().unwrap()
}

/// A store holding `parent`'s manifests followed by a new one, `label`.
fn store_with_parent(parent: &[u8], label: &str) -> Vec<u8> {
    let parent = ManifestStore::parse(parent).unwrap();
    let mut builder = ManifestStoreBuilder::new(Vec::new(), label).unwrap();
    builder.add_parent_store(&parent).unwrap();
    builder.add_claim("c2pa.claim.v2", &[0xa0]).unwrap();
    builder.finish().unwrap()
}

fn labels(bytes: &[u8]) -> Vec<String> {
    ManifestStore::parse(bytes)
        .unwrap()
        .manifests()
        .map(|m| m.label().unwrap().to_string())
        .collect()
}

#[test]
fn ingredient_stores_precede_the_new_manifest() {
    let parent_bytes = simple_store("urn:c2pa:parent", &[0xa0]);
    let parent = ManifestStore::parse(&parent_bytes).unwrap();
    // The component shares the parent's history.
    let component_bytes = store_with_parent(&parent_bytes, "urn:c2pa:component");
    let component = ManifestStore::parse(&component_bytes).unwrap();

    let mut builder = ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:new").unwrap();
    builder.add_parent_store(&parent).unwrap();
    builder.add_component_store(&component).unwrap();
    // Everything it brings is already present.
    builder.add_component_store(&component).unwrap();
    let hash = builder
        .add_cbor_assertion("c2pa.ingredient.v3", &[0xa0])
        .unwrap();
    // The new manifest is being streamed: no more ingredient stores.
    assert_eq!(
        builder.add_component_store(&parent),
        Err(Error::ManifestAlreadyStarted)
    );
    builder.add_claim("c2pa.claim.v2", &[0xa0]).unwrap();
    builder.add_signature(&[0x80]).unwrap();
    let bytes = builder.finish().unwrap();

    assert_eq!(
        labels(&bytes),
        ["urn:c2pa:parent", "urn:c2pa:component", "urn:c2pa:new"]
    );
    let store = ManifestStore::parse(&bytes).unwrap();
    assert_eq!(store.verify_label_consistency(), Ok(()));
    assert_eq!(
        store.manifest("urn:c2pa:parent").unwrap().raw(),
        parent.active_manifest().unwrap().raw()
    );
    assert_eq!(
        store.manifest("urn:c2pa:component").unwrap().raw(),
        component.active_manifest().unwrap().raw()
    );
    let manifest = store.active_manifest().unwrap();
    assert_eq!(manifest.signature_cose().unwrap(), &[0x80]);
    let target = store
        .resolve(&JumbfUri::parse(&hash.url).unwrap(), &manifest)
        .unwrap();
    assert_eq!(Sha256::digest(target.payload()).to_vec(), hash.hash);
}

#[test]
fn the_claim_also_starts_the_new_manifest() {
    let parent_bytes = simple_store("urn:c2pa:parent", &[0xa0]);
    let parent = ManifestStore::parse(&parent_bytes).unwrap();
    let mut builder = ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:new").unwrap();
    builder.add_claim("c2pa.claim.v2", &[0xa0]).unwrap();
    assert_eq!(
        builder.add_parent_store(&parent),
        Err(Error::ManifestAlreadyStarted)
    );
    let bytes = builder.finish().unwrap();
    assert_eq!(labels(&bytes), ["urn:c2pa:new"]);
    let store = ManifestStore::parse(&bytes).unwrap();
    assert_eq!(
        store
            .active_manifest()
            .unwrap()
            .assertions()
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn a_parent_must_come_first_and_conflicts_import_nothing() {
    let parent_bytes = simple_store("urn:c2pa:parent", &[0xa0]);
    let parent = ManifestStore::parse(&parent_bytes).unwrap();
    let component_bytes = simple_store("urn:c2pa:component", &[0xa0]);
    let component = ManifestStore::parse(&component_bytes).unwrap();
    // Same label as the parent's manifest, different content.
    let conflicting_bytes = store_with_parent(
        &simple_store("urn:c2pa:parent", &[0xa1, 0, 1]),
        "urn:c2pa:other",
    );
    let conflicting = ManifestStore::parse(&conflicting_bytes).unwrap();

    let mut builder = ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:new").unwrap();
    builder.add_component_store(&component).unwrap();
    assert_eq!(
        builder.add_parent_store(&parent),
        Err(Error::ParentNotFirst)
    );

    let mut builder = ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:new").unwrap();
    builder.add_parent_store(&parent).unwrap();
    assert_eq!(
        builder.add_parent_store(&parent),
        Err(Error::ParentNotFirst)
    );
    assert_eq!(
        builder.add_component_store(&conflicting),
        Err(Error::ConflictingManifest)
    );
    let own_label = simple_store("urn:c2pa:new", &[0xa0]);
    assert_eq!(
        builder.add_component_store(&ManifestStore::parse(&own_label).unwrap()),
        Err(Error::ConflictingManifest)
    );
    builder.add_claim("c2pa.claim.v2", &[0xa0]).unwrap();
    let bytes = builder.finish().unwrap();
    // The conflicting store's other manifest was not imported either.
    assert_eq!(labels(&bytes), ["urn:c2pa:parent", "urn:c2pa:new"]);
}

#[test]
fn importing_size_zero_manifest_keeps_new_manifest_separate() {
    let bytes = simple_store("urn:c2pa:parent", &[0xa0]);
    let offset = {
        let store = ManifestStore::parse(&bytes).unwrap();
        let manifest = store.active_manifest().unwrap();
        bytes.len() - manifest.raw().len()
    };
    let mut bytes = bytes;
    bytes[offset..offset + 4].copy_from_slice(&0u32.to_be_bytes());
    let merged = store_with_parent(&bytes, "urn:c2pa:new");
    let store = ManifestStore::parse(&merged).unwrap();
    assert_eq!(labels(&merged), ["urn:c2pa:parent", "urn:c2pa:new"]);
    assert_eq!(
        store
            .manifest("urn:c2pa:parent")
            .unwrap()
            .claim_cbor()
            .unwrap(),
        &[0xa0]
    );
}

#[test]
fn builds_a_store_that_round_trips_and_hashes_match_payload() {
    let mut builder = builder();

    let cbor = builder
        .add_cbor_assertion("c2pa.hash.data", &[0xA1, 0x00, 0x01])
        .unwrap();
    let icon = builder
        .add_embedded_file_assertion("com.example.icon", "image/svg+xml", None, b"<svg/>")
        .unwrap();

    assert_eq!(cbor.url, "self#jumbf=c2pa.assertions/c2pa.hash.data");
    assert_eq!(cbor.alg, "sha256");
    assert_eq!(icon.url, "self#jumbf=c2pa.assertions/com.example.icon");

    builder.add_claim("c2pa.claim.v2", &[0xA0]).unwrap();
    let bytes = builder.finish().unwrap();

    let store = ManifestStore::parse(&bytes).unwrap();
    assert_eq!(store.verify_label_consistency(), Ok(()));
    let manifest = store.active_manifest().unwrap();
    assert_eq!(manifest.label(), Some("urn:c2pa:test"));
    assert_eq!(manifest.claim_cbor().unwrap(), &[0xA0]);

    let assertions: Vec<_> = manifest.assertions().unwrap().collect();
    assert_eq!(assertions.len(), 2);

    let cbor_assertion = assertions
        .iter()
        .find(|a| a.label() == Some("c2pa.hash.data"))
        .unwrap();
    assert_eq!(cbor_assertion.payload().unwrap().data, &[0xA1, 0x00, 0x01]);

    let icon_assertion = assertions
        .iter()
        .find(|a| a.label() == Some("com.example.icon"))
        .unwrap();
    let icon_data = icon_assertion.payload().unwrap();
    assert_eq!(icon_data.content_type, ContentType::EmbeddedFile);
    assert_eq!(icon_data.media_type, Some("image/svg+xml"));
    assert_eq!(icon_data.file_name, None);
    assert_eq!(icon_data.data, b"<svg/>");

    // Independently recompute each hash from the resolved box's raw payload
    // (the same span `HashedUri::verify` would hash), to confirm the digest
    // `ManifestStoreBuilder` handed back matches what's actually on the wire.
    for hash in [&cbor, &icon] {
        let uri = JumbfUri::parse(&hash.url).unwrap();
        let target = store.resolve(&uri, &manifest).unwrap();
        assert_eq!(Sha256::digest(target.payload()).to_vec(), hash.hash);
    }
}

#[test]
fn from_reader_matches_in_memory_for_the_same_bytes() {
    let data = b"some file bytes, streamed";

    let mut a = builder();
    let hash_a = a
        .add_embedded_file_assertion("c2pa.thumbnail.ingredient", "image/jpeg", None, data)
        .unwrap();
    a.add_claim("c2pa.claim.v2", &[0xA0]).unwrap();
    let bytes_a = a.finish().unwrap();

    let mut b = builder();
    let hash_b = b
        .add_embedded_file_assertion_from_reader(
            "c2pa.thumbnail.ingredient",
            "image/jpeg",
            None,
            data.len() as u64,
            Cursor::new(data),
        )
        .unwrap();
    b.add_claim("c2pa.claim.v2", &[0xA0]).unwrap();
    let bytes_b = b.finish().unwrap();

    assert_eq!(hash_a, hash_b);
    assert_eq!(bytes_a, bytes_b);
}

#[test]
fn from_reader_rejects_a_length_mismatch() {
    let mut builder = builder();
    let data = b"twelve bytes";
    let result = builder.add_embedded_file_assertion_from_reader(
        "c2pa.thumbnail.ingredient",
        "image/jpeg",
        None,
        data.len() as u64 + 1,
        Cursor::new(data),
    );
    assert_eq!(result, Err(Error::LengthMismatch));
}

#[test]
fn streaming_writer_matches_in_memory_for_the_same_bytes() {
    let data = b"some file bytes, streamed one piece at a time";

    let mut a = builder();
    let hash_a = a
        .add_embedded_file_assertion("c2pa.thumbnail.ingredient", "image/jpeg", None, data)
        .unwrap();
    a.add_claim("c2pa.claim.v2", &[0xA0]).unwrap();
    let bytes_a = a.finish().unwrap();

    let b = builder();
    let mut writer = b
        .begin_embedded_file_assertion(
            "c2pa.thumbnail.ingredient",
            "image/jpeg",
            None,
            data.len() as u64,
        )
        .unwrap();

    // Simulate a paused/resumed, chunk-at-a-time source: some chunks land
    // together, some arrive one byte at a time, and progress is checked
    // between them.
    assert_eq!(writer.total_len(), data.len() as u64);
    let mut expected_written = 0u64;
    for chunk in [&data[..10], &data[10..11], &data[11..]] {
        writer.write_chunk(chunk).unwrap();
        expected_written += chunk.len() as u64;
        assert_eq!(writer.bytes_written(), expected_written);
    }
    let (mut b, hash_b) = writer.finish().unwrap();
    b.add_claim("c2pa.claim.v2", &[0xA0]).unwrap();
    let bytes_b = b.finish().unwrap();

    assert_eq!(hash_a, hash_b);
    assert_eq!(bytes_a, bytes_b);
}

#[test]
fn streaming_writer_reports_progress_and_rejects_overrun() {
    let data = b"twelve bytes";
    let builder = builder();
    let mut writer = builder
        .begin_embedded_file_assertion(
            "c2pa.thumbnail.ingredient",
            "image/jpeg",
            None,
            data.len() as u64,
        )
        .unwrap();

    assert_eq!(writer.bytes_written(), 0);
    writer.write_chunk(&data[..5]).unwrap();
    assert_eq!(writer.bytes_written(), 5);
    writer.write_chunk(&data[5..]).unwrap();
    assert_eq!(writer.bytes_written(), data.len() as u64);

    // One byte over the declared length is rejected rather than silently
    // accepted, so `bidb`'s already-hashed header can never be wrong.
    let err = writer.write_chunk(b"!").unwrap_err();
    assert_eq!(err, Error::LengthMismatch);
}

#[test]
fn streaming_writer_rejects_finish_before_all_bytes_written() {
    let builder = builder();
    let mut writer = builder
        .begin_embedded_file_assertion("c2pa.thumbnail.ingredient", "image/jpeg", None, 12)
        .unwrap();
    writer.write_chunk(b"not enough").unwrap();

    let err = writer.finish().unwrap_err();
    assert_eq!(err, Error::LengthMismatch);
}

#[test]
fn streaming_writer_cancel_compiles_and_drops_cleanly() {
    let builder = builder();
    let mut writer = builder
        .begin_embedded_file_assertion("c2pa.thumbnail.ingredient", "image/jpeg", None, 12)
        .unwrap();
    writer.write_chunk(b"partial").unwrap();
    writer.cancel(); // discards the builder; nothing left to assert on
}

#[test]
fn rejects_assertions_added_after_the_claim() {
    let mut builder = builder();
    builder.add_claim("c2pa.claim.v2", &[0xA0]).unwrap();

    let result = builder.add_cbor_assertion("too.late", &[0xA0]);
    assert_eq!(result, Err(Error::AssertionsAlreadyFinalized));
}
