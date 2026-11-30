//! End-to-end check that the binary's output is a *cryptographically valid*
//! Ed25519 signature over the claim, not just structurally present: runs the
//! binary against a temp file, decodes the `COSE_Sign1` from the written
//! sidecar, pulls the end-entity cert's public key out of its `x5chain`, and
//! verifies the signature against it.

use std::io::Write;
use std::process::Command;

use c2pa_cbor::Value;
use c2pa_cbor::cose::{CoseSign1, Label};
use c2pa_store::ManifestStore;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

const SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>"#;

/// Sign `input` to a new file `name` beside it.
fn sign_asset(input: &std::path::Path, name: &str) -> std::path::PathBuf {
    let output = input.with_file_name(name);
    c2pa_sign_sample::asset::sign(input, &output, Default::default()).unwrap();
    output
}

/// Parse an SVG file; the minimal SVGs here need the format hint.
fn open(path: &std::path::Path) -> asset_io::Asset<std::fs::File> {
    asset_io::Asset::open(std::fs::File::open(path).unwrap(), Some("svg")).unwrap()
}

fn active_label(path: &std::path::Path) -> String {
    let bytes = c2pa_sign_sample::asset::read_store(&open(path)).unwrap();
    let store = ManifestStore::parse(&bytes).unwrap();
    store
        .active_manifest()
        .unwrap()
        .label()
        .unwrap()
        .to_string()
}

#[test]
fn signs_with_validated_parent_and_component_ingredients() {
    use c2pa_assertions::{Action, Actions, Assertion, DataHash, Ingredient, Relationship};
    use c2pa_claim::Claim;
    use c2pa_sign_sample::{AssetIngredient, TestSigner, validation};

    let directory = tempfile::tempdir().unwrap();
    let base = directory.path().join("base.svg");
    std::fs::write(&base, SVG).unwrap();
    let parent = sign_asset(&base, "parent.svg");
    // The component's history includes the parent's manifest.
    let component = sign_asset(&parent, "component.svg");
    let (parent_label, component_label) = (active_label(&parent), active_label(&component));

    // Any seekable stream works: the component is read from memory. Listed out
    // of order: the parent is still merged first.
    let in_memory = std::io::Cursor::new(std::fs::read(&component).unwrap());
    let component = asset_io::Asset::open(in_memory, Some("svg")).unwrap();
    let ingredients = [
        AssetIngredient::from_asset(&component, Relationship::ComponentOf)
            .unwrap()
            .with_title("component.svg"),
        AssetIngredient::from_asset(&open(&parent), Relationship::ParentOf)
            .unwrap()
            .with_title("parent.svg"),
    ];
    let signer = TestSigner::new().unwrap();
    let binding = DataHash::placeholder("sha256", 0).unwrap();
    let mut placeholder = signer.placeholder(&binding, &ingredients).unwrap();
    let before = placeholder.store.len();
    let mut real_binding = binding.clone();
    real_binding
        .update(
            Vec::new(),
            c2pa_claim::hash::digest("sha256", b"new asset").unwrap(),
        )
        .unwrap();
    signer.complete(&mut placeholder, &real_binding).unwrap();
    assert_eq!(placeholder.store.len(), before);
    validation::check_store(&placeholder.store).expect("signatures and assertion hashes verify");

    let store = ManifestStore::parse(&placeholder.store).unwrap();
    let labels: Vec<_> = store.manifests().map(|m| m.label().unwrap()).collect();
    assert_eq!(labels.len(), 3, "the shared parent manifest is kept once");
    assert_eq!(
        &labels[..2],
        &[parent_label.as_str(), component_label.as_str()]
    );

    let manifest = store.active_manifest().unwrap();
    let claim = Claim::from_cbor(manifest.claim_cbor().unwrap()).unwrap();
    let alg = claim.alg.as_deref();
    let assertion = |label: &str| {
        let a = manifest
            .assertions()
            .unwrap()
            .find(|a| a.label() == Some(label))
            .unwrap();
        a.payload().unwrap().data
    };
    let expected = [
        (
            Ingredient::LABEL.to_string(),
            Relationship::ParentOf,
            "parent.svg",
            &parent_label,
        ),
        (
            format!("{}__1", Ingredient::LABEL),
            Relationship::ComponentOf,
            "component.svg",
            &component_label,
        ),
    ];
    for (label, relationship, title, manifest_label) in &expected {
        let ingredient = Ingredient::from_cbor(assertion(label)).unwrap();
        assert_eq!(ingredient.relationship, *relationship);
        assert_eq!(ingredient.title.as_deref(), Some(*title));
        assert_eq!(ingredient.format.as_deref(), Some("image/svg+xml"));
        let href = ingredient.active_manifest.as_ref().unwrap();
        assert_eq!(href.url(), format!("self#jumbf=/c2pa/{manifest_label}"));
        href.verify(&store, &manifest, alg).unwrap();
        let signature = ingredient.claim_signature.as_ref().unwrap();
        signature.verify(&store, &manifest, alg).unwrap();
        let codes = ingredient
            .validation_results
            .unwrap()
            .active_manifest
            .unwrap();
        assert!(codes.failure.is_empty(), "{:?}", codes.failure);
        let success: Vec<_> = codes.success.iter().map(|s| s.code.as_str()).collect();
        assert_eq!(
            success,
            ["claimSignature.validated", "assertion.dataHash.match"]
        );
        assert_eq!(codes.success[0].url.as_deref(), Some(signature.url()));
    }

    let actions = Actions::from_cbor(assertion(Actions::LABEL)).unwrap();
    let names: Vec<_> = actions.actions.iter().map(|a| a.action.as_str()).collect();
    assert_eq!(names, [Action::OPENED, Action::PLACED]);
    for (action, (label, ..)) in actions.actions.iter().zip(&expected) {
        let href = &action.parameters.as_ref().unwrap().ingredients[0];
        assert_eq!(href.url(), format!("self#jumbf=c2pa.assertions/{label}"));
        href.verify(&store, &manifest, alg).unwrap();
    }
}

#[test]
fn ingredients_record_invalid_or_missing_stores() {
    use c2pa_assertions::{Actions, Assertion, DataHash, Relationship};
    use c2pa_sign_sample::{AssetIngredient, TestSigner, ingredient_from_asset};
    use c2pa_store::ManifestStoreBuilder;

    let directory = tempfile::tempdir().unwrap();
    let plain = directory.path().join("plain.svg");
    std::fs::write(&plain, SVG).unwrap();
    let signed = sign_asset(&plain, "signed.svg");
    // Changing the asset outside its store breaks its data hash.
    let tampered = directory.path().join("tampered.svg");
    let bytes = String::from_utf8(std::fs::read(&signed).unwrap()).unwrap();
    assert!(bytes.contains(r#"height="1""#));
    std::fs::write(
        &tampered,
        bytes.replacen(r#"height="1""#, r#"height="2""#, 1),
    )
    .unwrap();

    let mut builder = ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:new").unwrap();
    let none =
        ingredient_from_asset(&mut builder, &open(&plain), Relationship::ComponentOf).unwrap();
    assert_eq!(none.validation_results, None);
    assert_eq!(none.active_manifest, None);

    let invalid =
        ingredient_from_asset(&mut builder, &open(&tampered), Relationship::ComponentOf).unwrap();
    let codes = invalid.validation_results.unwrap().active_manifest.unwrap();
    assert!(codes.success.is_empty());
    assert_eq!(codes.failure.len(), 1);
    assert_eq!(codes.failure[0].code, "general.error");
    assert!(codes.failure[0].explanation.is_some());
    // Invalid history is still merged and referenced.
    let label = active_label(&signed);
    assert_eq!(
        invalid.active_manifest.unwrap().url(),
        format!("self#jumbf=/c2pa/{label}")
    );
    // A parent must be merged first.
    assert!(ingredient_from_asset(&mut builder, &open(&signed), Relationship::ParentOf).is_err());
    builder.add_claim("c2pa.claim.v2", &[0xa0]).unwrap();
    let bytes = builder.finish().unwrap();
    let store = ManifestStore::parse(&bytes).unwrap();
    let labels: Vec<_> = store.manifests().map(|m| m.label().unwrap()).collect();
    assert_eq!(labels, [label.as_str(), "urn:c2pa:new"]);

    // Without a parent, the asset is created; components are placed.
    let signer = TestSigner::new().unwrap();
    let binding = DataHash::placeholder("sha256", 0).unwrap();
    let component = AssetIngredient::from_asset(&open(&signed), Relationship::ComponentOf).unwrap();
    let bytes = signer.build_store(&binding, &[component]).unwrap();
    let store = ManifestStore::parse(&bytes).unwrap();
    let manifest = store.active_manifest().unwrap();
    let actions = manifest
        .assertions()
        .unwrap()
        .find(|a| a.label() == Some(Actions::LABEL))
        .unwrap();
    let actions = Actions::from_cbor(actions.payload().unwrap().data).unwrap();
    let names: Vec<_> = actions.actions.iter().map(|a| a.action.as_str()).collect();
    assert_eq!(names, ["c2pa.created", "c2pa.placed"]);

    let parent = AssetIngredient::from_asset(&open(&signed), Relationship::ParentOf).unwrap();
    assert!(
        signer
            .build_store(&binding, &[parent.clone(), parent])
            .is_err()
    );
}

/// IANA COSE Header Parameters registry label for `x5chain`.
const COSE_HEADER_X5CHAIN: i64 = 33;

/// Pulls the raw 32-byte Ed25519 public key out of a cert's DER: finds the
/// id-Ed25519 OID (1.3.101.112), then the BIT STRING right after it that
/// holds the key (`03 21 00` = tag, 33-byte length, zero unused bits).
fn ed25519_public_key_from_der(der: &[u8]) -> [u8; 32] {
    let oid = [0x06, 0x03, 0x2B, 0x65, 0x70];
    let oid_pos = der
        .windows(oid.len())
        .position(|w| w == oid)
        .expect("ed25519 OID in cert DER");
    let bitstring_tag = [0x03, 0x21, 0x00];
    let search_from = oid_pos + oid.len();
    let rel_pos = der[search_from..]
        .windows(bitstring_tag.len())
        .position(|w| w == bitstring_tag)
        .expect("ed25519 SPKI bit string in cert DER");
    let key_start = search_from + rel_pos + bitstring_tag.len();
    der[key_start..key_start + 32].try_into().unwrap()
}

#[test]
fn signature_verifies_against_x5chain_public_key() {
    let dir = std::env::temp_dir();
    let asset_path = dir.join("c2pa-sign-sample-test-asset.txt");
    std::fs::File::create(&asset_path)
        .unwrap()
        .write_all(b"end-to-end test asset bytes")
        .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_c2pa-sign-sample"))
        .arg(&asset_path)
        .output()
        .expect("run binary");
    assert!(output.status.success(), "{:?}", output);

    let sidecar_path = asset_path.with_extension("c2pa");
    let store_bytes = std::fs::read(&sidecar_path).unwrap();
    let store = ManifestStore::parse(&store_bytes).unwrap();
    let manifest = store.active_manifest().unwrap();
    let claim_cbor = manifest.claim_cbor().unwrap().to_vec();
    let sig_cbor = manifest.signature_cose().unwrap();

    let mut sign1 = CoseSign1::from_tagged_slice(sig_cbor).unwrap();

    let (_l, x5chain_value) = sign1
        .protected
        .header
        .rest
        .iter()
        .find(|(l, _)| matches!(l, Label::Int(i) if *i == COSE_HEADER_X5CHAIN))
        .expect("x5chain header present");
    let Value::Array(certs) = x5chain_value else {
        panic!("x5chain not an array");
    };
    let Value::Bytes(ee_der) = &certs[0] else {
        panic!("x5chain[0] not bytes");
    };
    let verifying_key = VerifyingKey::from_bytes(&ed25519_public_key_from_der(ee_der)).unwrap();

    // Detached-content check: the signature box's payload is only present in
    // memory for our own convenience, so restore it from the claim box the
    // same way an external verifier would before recomputing the TBS bytes.
    sign1.payload = Some(claim_cbor);
    let tbs = sign1.tbs_data(&[]).expect("build Sig_structure");
    let signature = Signature::from_slice(&sign1.signature).unwrap();
    verifying_key
        .verify(&tbs, &signature)
        .expect("signature must verify against the x5chain's end-entity public key");

    std::fs::remove_file(&asset_path).ok();
    std::fs::remove_file(&sidecar_path).ok();
    std::fs::remove_file(asset_path.with_extension("ca.pem")).ok();
}

#[test]
fn ingredients_reference_manifests_with_v1_claims() {
    use asset_io::{Asset, NullSink, Updates};
    use c2pa_assertions::Relationship;
    use c2pa_claim::{GeneratorInfo, HashedUri};
    use c2pa_sign_sample::AssetIngredient;
    use c2pa_store::ManifestStoreBuilder;
    use std::io::Cursor;

    #[derive(serde::Serialize)]
    struct V1Claim {
        claim_generator: &'static str,
        claim_generator_info: Vec<GeneratorInfo>,
        signature: &'static str,
        assertions: Vec<HashedUri>,
        #[serde(rename = "dc:format")]
        format: &'static str,
        #[serde(rename = "instanceID")]
        instance_id: &'static str,
    }

    // An unsigned store whose only manifest has a v1 claim.
    let mut builder = ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:v1").unwrap();
    let hash = builder.add_cbor_assertion("c2pa.actions", &[0xa0]).unwrap();
    let claim = c2pa_cbor::to_vec_deterministic(&V1Claim {
        claim_generator: "old_generator/1.0",
        claim_generator_info: vec![GeneratorInfo::new("old_generator")],
        signature: "self#jumbf=c2pa.signature",
        assertions: vec![HashedUri::new(hash.url, Some(hash.alg.into()), &hash.hash)],
        format: "image/svg+xml",
        instance_id: "xmp:iid:v1",
    })
    .unwrap();
    builder.add_claim("c2pa.claim", &claim).unwrap();
    builder.add_signature(&[0x80]).unwrap();
    let store = builder.finish().unwrap();

    let mut svg = Vec::new();
    Asset::open(Cursor::new(SVG), Some("svg"))
        .unwrap()
        .write(&mut svg, &Updates::new().set_c2pa(store), &mut NullSink)
        .unwrap();
    let asset = Asset::open(Cursor::new(svg), Some("svg")).unwrap();
    let source = AssetIngredient::from_asset(&asset, Relationship::ComponentOf).unwrap();
    let ingredient = source.ingredient();
    assert_eq!(
        ingredient.active_manifest.as_ref().unwrap().url(),
        "self#jumbf=/c2pa/urn:c2pa:v1"
    );
    assert_eq!(ingredient.instance_id.as_deref(), Some("xmp:iid:v1"));
    // Referenced, though its placeholder signature does not verify.
    let codes = ingredient
        .validation_results
        .clone()
        .unwrap()
        .active_manifest
        .unwrap();
    assert_eq!(codes.failure.len(), 1);

    let mut builder = ManifestStoreBuilder::new(Vec::new(), "urn:c2pa:new").unwrap();
    source.add_to(&mut builder).unwrap();
    builder.add_claim("c2pa.claim.v2", &[0xa0]).unwrap();
    let merged = builder.finish().unwrap();
    let labels: Vec<_> = ManifestStore::parse(&merged)
        .unwrap()
        .manifests()
        .map(|m| m.label().unwrap().to_string())
        .collect();
    assert_eq!(labels, ["urn:c2pa:v1", "urn:c2pa:new"]);
}
