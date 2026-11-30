use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};

use asset_io::{Asset, ItemKind, NullSink, Updates};
use c2pa_assertions::Relationship;
use c2pa_assertions::{Assertion, DataHash, HashRange};
use c2pa_cbor::cose::CoseSign1;
use c2pa_sign_sample::{AssetIngredient, TestSigner, asset};
use c2pa_store::ManifestStore;

/// Parse the file at `path`, falling back on its extension for the format.
fn open(path: &Path) -> Asset<fs::File> {
    let extension = path.extension().and_then(|extension| extension.to_str());
    Asset::open(fs::File::open(path).unwrap(), extension).unwrap()
}

fn cli(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_c2pa-asset"))
        .args(args)
        .output()
        .unwrap()
}

fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8(output.stdout).unwrap()
}

fn failure(output: Output, expected: &str) {
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains(expected),
        "expected {expected:?} in {stderr}"
    );
}

fn sign(input: &Path, output: &Path) {
    sign_with(input, output, &[]);
}

fn sign_with(input: &Path, output: &Path, flags: &[&str]) {
    let mut args = vec![
        "sign".as_ref(),
        input.as_os_str(),
        "-o".as_ref(),
        output.as_os_str(),
    ];
    args.extend(flags.iter().map(std::ffi::OsStr::new));
    success(cli(&args));
}

fn validate(input: &Path) -> String {
    success(cli(&["validate".as_ref(), input.as_os_str()]))
}

fn svg() -> Vec<u8> {
    br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>"#.to_vec()
}

fn png() -> Vec<u8> {
    let hex = "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000b49444154789c636000020000050001a5f645400000000049454e44ae426082";
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn minimal_pdf() -> Vec<u8> {
    let body = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
                2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n";
    let xref = body.len();
    format!(
        "{body}xref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n\
         trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    )
    .into_bytes()
}

/// A box: size, type, payload.
fn bmff_box(name: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut b = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    b.extend_from_slice(name);
    b.extend_from_slice(payload);
    b
}

/// A non-fragmented MP4: `ftyp`, `moov` with an `mvhd`, and `mdat`.
fn mp4() -> Vec<u8> {
    let mut mvhd = vec![0; 4];
    mvhd.extend_from_slice(&[0; 96]);
    [
        bmff_box(b"ftyp", b"isom\0\0\0\0isommp42"),
        bmff_box(b"moov", &bmff_box(b"mvhd", &mvhd)),
        bmff_box(b"mdat", &[7; 64]),
    ]
    .concat()
}

fn wav() -> Vec<u8> {
    let mut bytes = b"RIFF".to_vec();
    bytes.extend_from_slice(&40u32.to_le_bytes());
    bytes.extend_from_slice(b"WAVEfmt ");
    bytes.extend_from_slice(&16u32.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&8000u32.to_le_bytes());
    bytes.extend_from_slice(&16000u32.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&16u16.to_le_bytes());
    bytes.extend_from_slice(b"data");
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes.extend_from_slice(&[0, 0, 1, 1]);
    bytes
}

#[test]
fn sign_validate_dump_and_append_across_container_families() {
    let directory = tempfile::tempdir().unwrap();
    // Containers with meaningful boxes get a box hash unless a data hash is asked
    // for; SVG has none, so it always gets a data hash.
    for (extension, bytes, flags, binding) in [
        (
            "jpg",
            vec![0xff, 0xd8, 0xff, 0xd9],
            &[][..],
            "c2pa.hash.boxes",
        ),
        (
            "jpg",
            vec![0xff, 0xd8, 0xff, 0xd9],
            &["--data-hash"][..],
            "c2pa.hash.data",
        ),
        ("png", png(), &[], "c2pa.hash.boxes"),
        ("png", png(), &["--data-hash"], "c2pa.hash.data"),
        ("wav", wav(), &[], "c2pa.hash.boxes"),
        ("wav", wav(), &["--data-hash"], "c2pa.hash.data"),
        ("svg", svg(), &[], "c2pa.hash.data"),
    ] {
        let tag = format!("{}{extension}", flags.len());
        let input = directory.path().join(format!("input{tag}.{extension}"));
        let output = directory.path().join(format!("signed{tag}.{extension}"));
        let appended = directory.path().join(format!("appended{tag}.{extension}"));
        fs::write(&input, &bytes).unwrap();
        sign_with(&input, &output, flags);
        assert_eq!(fs::read(&input).unwrap(), bytes);
        assert!(
            fs::read_to_string(asset::ca_path(&output))
                .unwrap()
                .contains("BEGIN CERTIFICATE")
        );
        let report = validate(&output);
        assert!(report.contains("1 manifest(s), 2 assertion hash(es), 1 Ed25519 signature(s)"));
        assert!(
            report.contains(&format!("active {binding} binding")),
            "{report}"
        );
        let dump = success(cli(&["dump".as_ref(), output.as_os_str()]));
        assert!(dump.contains(&format!("\"{binding}\"")));
        assert!(dump.contains("CBOR: map["));
        assert!(dump.contains("CBOR: tag(18)"));
        assert!(dump.contains("bytes[32]:"));
        assert!(
            dump.lines().filter(|l| l.contains("bytes[64]:")).all(|l| l
                .split(": ")
                .last()
                .unwrap()
                .trim_end_matches("...")
                .len()
                == 64)
        );

        let original_structure = open(&output);
        let original = asset::read_store(&original_structure).unwrap();
        let original_store = ManifestStore::parse(&original).unwrap();
        let original_manifest = original_store.active_manifest().unwrap();
        sign_with(&output, &appended, flags);
        assert!(
            validate(&appended)
                .contains("2 manifest(s), 5 assertion hash(es), 2 Ed25519 signature(s)")
        );
        let structure = open(&appended);
        let bytes = asset::read_store(&structure).unwrap();
        let store = ManifestStore::parse(&bytes).unwrap();
        assert_eq!(
            store
                .manifest(original_manifest.label().unwrap())
                .unwrap()
                .raw(),
            original_manifest.raw()
        );
    }
}

#[test]
fn content_detection_takes_precedence_over_the_extension() {
    let directory = tempfile::tempdir().unwrap();
    for extension in ["png", "unknown"] {
        let input = directory.path().join(format!("input.{extension}"));
        let output = directory.path().join(format!("signed.{extension}"));
        fs::write(&input, [0xff, 0xd8, 0xff, 0xd9]).unwrap();
        let structure = open(&input);
        assert_eq!(structure.container_id(), "jpeg");
        sign(&input, &output);
        assert!(validate(&output).contains("active c2pa.hash.boxes binding"));
    }
}

#[test]
fn other_containers_embed_a_data_hash() {
    let directory = tempfile::tempdir().unwrap();
    let hex = "47494638396101000100800000000000ffffff2c00000000010001000002024401003b";
    let gif: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let input = directory.path().join("input.gif");
    let output = directory.path().join("signed.gif");
    fs::write(&input, &gif).unwrap();
    sign(&input, &output);
    assert!(validate(&output).contains("active c2pa.hash.data binding"));
    assert!(!asset::sidecar_path(&output).exists());
}

#[test]
fn unknown_formats_get_a_detached_whole_asset_data_hash() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.xyz");
    let output = directory.path().join("signed.xyz");
    let bytes = b"not a format asset-io knows".to_vec();
    fs::write(&input, &bytes).unwrap();
    sign(&input, &output);
    assert_eq!(fs::read(&output).unwrap(), bytes);
    let sidecar = asset::sidecar_path(&output);
    let report = success(cli(&[
        "validate".as_ref(),
        sidecar.as_os_str(),
        "--asset".as_ref(),
        output.as_os_str(),
    ]));
    assert!(report.contains("active c2pa.hash.data binding"), "{report}");

    let mut changed = bytes.clone();
    changed[0] ^= 1;
    fs::write(&output, changed).unwrap();
    failure(
        cli(&[
            "validate".as_ref(),
            sidecar.as_os_str(),
            "--asset".as_ref(),
            output.as_os_str(),
        ]),
        "dataHash.mismatch",
    );

    // An existing sidecar is never replaced, and nothing is published.
    let other = directory.path().join("other.xyz");
    fs::write(asset::sidecar_path(&other), b"existing").unwrap();
    failure(
        cli(&[
            "sign".as_ref(),
            input.as_os_str(),
            "-o".as_ref(),
            other.as_os_str(),
        ]),
        "already exists",
    );
    assert!(!other.exists());
    assert!(!asset::ca_path(&other).exists());
    assert_eq!(fs::read(asset::sidecar_path(&other)).unwrap(), b"existing");
}

#[test]
fn detects_asset_signature_and_assertion_tampering() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.svg");
    let signed = directory.path().join("signed.svg");
    fs::write(&input, svg()).unwrap();
    sign(&input, &signed);
    let original = fs::read(&signed).unwrap();

    let mut changed = original.clone();
    let needle = b"width=\"1\"";
    let at = changed
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    changed[at + 7] = b'2';
    fs::write(&signed, changed).unwrap();
    failure(
        cli(&["validate".as_ref(), signed.as_os_str()]),
        "assertion.dataHash.mismatch",
    );
    fs::write(&signed, &original).unwrap();

    for change_signature in [true, false] {
        let structure = open(&signed);
        let mut bytes = asset::read_store(&structure).unwrap();
        let store = ManifestStore::parse(&bytes).unwrap();
        let manifest = store.active_manifest().unwrap();
        let (offset, replacement) = if change_signature {
            let old = manifest.signature_cose().unwrap();
            let mut cose = CoseSign1::from_tagged_slice(old).unwrap();
            cose.signature[0] ^= 1;
            (
                old.as_ptr() as usize - bytes.as_ptr() as usize,
                cose.to_tagged_vec().unwrap(),
            )
        } else {
            let assertion = manifest
                .assertions()
                .unwrap()
                .find(|a| a.label() == Some(DataHash::LABEL))
                .unwrap();
            let old = assertion.payload().unwrap().data;
            let mut binding = DataHash::from_cbor(old).unwrap();
            binding.hash[0] ^= 1;
            (
                old.as_ptr() as usize - bytes.as_ptr() as usize,
                binding.to_cbor().unwrap(),
            )
        };
        bytes[offset..offset + replacement.len()].copy_from_slice(&replacement);
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&signed)
            .unwrap();
        let asset = Asset::from_parts(structure.into_parts().0, file);
        let item = asset.require_item(ItemKind::C2pa).unwrap();
        asset.patch_exact(item, &bytes).unwrap();
        failure(
            cli(&["validate".as_ref(), signed.as_os_str()]),
            if change_signature {
                "signature"
            } else {
                "HashMismatch"
            },
        );
        fs::write(&signed, &original).unwrap();
    }
}

#[test]
fn rejects_overbroad_exclusions_even_with_a_valid_signature() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.svg");
    let signed = directory.path().join("signed.svg");
    fs::write(&input, svg()).unwrap();
    let mut binding = DataHash::new("sha256", vec![0; 32]);
    binding.exclusions = Some(vec![HashRange {
        start: 0,
        length: 1,
    }]);
    let bytes = TestSigner::new()
        .unwrap()
        .build_store(&binding, &[])
        .unwrap();
    let structure = open(&input);
    structure
        .write(
            &mut fs::File::create(&signed).unwrap(),
            &Updates::new().set_c2pa(bytes),
            &mut NullSink,
        )
        .unwrap();
    failure(
        cli(&["validate".as_ref(), signed.as_os_str()]),
        "exclusions differ",
    );
}

#[test]
fn sidecar_validation_requires_original_asset_and_preserves_legacy_signer() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.svg");
    fs::write(&input, svg()).unwrap();
    success(
        Command::new(env!("CARGO_BIN_EXE_c2pa-sign-sample"))
            .arg(&input)
            .output()
            .unwrap(),
    );
    let sidecar = input.with_extension("c2pa");
    failure(
        cli(&["validate".as_ref(), sidecar.as_os_str()]),
        "requires --asset",
    );
    success(cli(&[
        "validate".as_ref(),
        sidecar.as_os_str(),
        "--asset".as_ref(),
        input.as_os_str(),
    ]));
    assert!(success(cli(&["dump".as_ref(), sidecar.as_os_str()])).contains("CBOR: tag(18)"));
}

#[test]
fn appending_a_large_store_handles_multipart_jpeg_transport() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.jpg");
    let existing = directory.path().join("existing.jpg");
    let output = directory.path().join("output.jpg");
    let jpeg = [0xff, 0xd8, 0xff, 0xd9];
    fs::write(&input, jpeg).unwrap();
    let mut binding = DataHash::from_reader("sha256", std::io::Cursor::new(jpeg)).unwrap();
    binding.pad = vec![0; 160_000];
    let bytes = TestSigner::new()
        .unwrap()
        .build_store(&binding, &[])
        .unwrap();
    let structure = open(&input);
    structure
        .write(
            &mut fs::File::create(&existing).unwrap(),
            &Updates::new().set_c2pa(bytes),
            &mut NullSink,
        )
        .unwrap();
    let structure = open(&existing);
    let item = structure.require_item(ItemKind::C2pa).unwrap();
    assert!(item.extent_count() > 1);
    let previous = asset::read_store(&structure).unwrap();
    sign(&existing, &output);
    assert!(validate(&output).contains("2 manifest(s)"));
    let structure = open(&output);
    let current = asset::read_store(&structure).unwrap();
    let old_store = ManifestStore::parse(&previous).unwrap();
    let new_store = ManifestStore::parse(&current).unwrap();
    assert_eq!(
        old_store.manifests().next().unwrap().raw(),
        new_store.manifests().next().unwrap().raw(),
    );
}

#[test]
fn riff_excludes_chunk_header_and_payload_but_hashes_alignment_padding() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.wav");
    let output = directory.path().join("output.wav");
    fs::write(&input, wav()).unwrap();
    let signer = TestSigner::new().unwrap();
    let mut binding = DataHash::new("sha256", vec![0; 32]);
    let mut bytes = signer.build_store(&binding, &[]).unwrap();
    if bytes.len().is_multiple_of(2) {
        binding.pad.push(0);
        bytes = signer.build_store(&binding, &[]).unwrap();
    }
    assert_eq!(bytes.len() % 2, 1);
    let structure = open(&input);
    let written = structure
        .write(
            &mut fs::File::create(&output).unwrap(),
            &Updates::new().set_c2pa(bytes.clone()),
            &mut NullSink,
        )
        .unwrap();
    let mut file = fs::File::open(&output).unwrap();
    let ranges = asset::exclusions(&written).unwrap();
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].length, bytes.len() as u64 + 8);
    let item = written.require_item(ItemKind::C2pa).unwrap();
    let segment = written
        .segment(item.extents().next().unwrap().segment())
        .unwrap();
    assert_eq!(segment.trailer().len(), 1);
    assert_eq!(
        ranges[0].start + ranges[0].length,
        segment.trailer().offset()
    );
    let before = asset::hash_asset(&mut file, written.total_size(), "sha256", &ranges).unwrap();
    let mut changed = fs::read(&output).unwrap();
    changed[segment.trailer().offset() as usize] ^= 1;
    fs::write(&output, changed).unwrap();
    let mut file = fs::File::open(&output).unwrap();
    let after = asset::hash_asset(&mut file, written.total_size(), "sha256", &ranges).unwrap();
    assert_ne!(before, after);
}

#[test]
fn failures_never_overwrite_existing_files_or_publish_partial_output() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.svg");
    let output = directory.path().join("output.svg");
    fs::write(&input, svg()).unwrap();
    fs::write(&output, b"existing output").unwrap();
    failure(
        cli(&[
            "sign".as_ref(),
            input.as_os_str(),
            "-o".as_ref(),
            output.as_os_str(),
        ]),
        "already exists",
    );
    assert_eq!(fs::read(&output).unwrap(), b"existing output");
    fs::remove_file(&output).unwrap();
    fs::write(asset::ca_path(&output), b"existing CA").unwrap();
    failure(
        cli(&[
            "sign".as_ref(),
            input.as_os_str(),
            "-o".as_ref(),
            output.as_os_str(),
        ]),
        "already exists",
    );
    assert_eq!(fs::read(asset::ca_path(&output)).unwrap(), b"existing CA");
    assert!(!output.exists());

    // Signing a PDF fails after parsing, as its embedding is not implemented.
    let pdf = directory.path().join("input.pdf");
    fs::write(&pdf, minimal_pdf()).unwrap();
    let pdf_output = directory.path().join("output.pdf");
    for flags in [&[][..], &["--data-hash"][..]] {
        let mut args = vec![
            "sign".as_ref(),
            pdf.as_os_str(),
            "-o".as_ref(),
            pdf_output.as_os_str(),
        ];
        args.extend(flags.iter().map(std::ffi::OsStr::new));
        failure(cli(&args), "not implemented");
        assert!(!pdf_output.exists());
        assert!(!asset::ca_path(&pdf_output).exists());
    }
    let bmff = directory.path().join("input.mp4");
    fs::write(&bmff, b"\0\0\0\x18ftypisom\0\0\0\0isommp42").unwrap();
    failure(
        cli(&["dump".as_ref(), input.as_os_str()]),
        "no C2PA manifest store",
    );

    // A data hash in a BMFF can be inspected, though C2PA binds BMFF otherwise.
    let output = directory.path().join("output.mp4");
    let bytes = TestSigner::new()
        .unwrap()
        .build_store(&DataHash::new("sha256", vec![0; 32]), &[])
        .unwrap();
    let structure = Asset::open(fs::File::open(&bmff).unwrap(), None).unwrap();
    let mut destination = fs::File::create(&output).unwrap();
    structure
        .write(
            &mut destination,
            &Updates::new().set_c2pa(bytes),
            &mut NullSink,
        )
        .unwrap();
    destination.flush().unwrap();
    assert!(success(cli(&["dump".as_ref(), output.as_os_str()])).contains("CBOR: tag(18)"));
    failure(
        cli(&["validate".as_ref(), output.as_os_str()]),
        "not implemented",
    );
}

#[test]
fn bmff_assets_get_a_bmff_hash() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.mp4");
    fs::write(&input, mp4()).unwrap();
    for (name, flags) in [("signed.mp4", &[][..]), ("data.mp4", &["--data-hash"][..])] {
        let output = directory.path().join(name);
        sign_with(&input, &output, flags);
        let report = validate(&output);
        assert!(
            report.contains("1 manifest(s), 2 assertion hash(es), 1 Ed25519 signature(s), active c2pa.hash.bmff.v3 binding"),
            "{report}"
        );
        assert!(!report.contains("additionalExclusionsPresent"));
    }
    let signed = directory.path().join("signed.mp4");
    assert!(success(cli(&["dump".as_ref(), signed.as_os_str()])).contains("c2pa.hash.bmff.v3"));

    // Signed again: the larger store moves the boxes after it.
    let appended = directory.path().join("appended.mp4");
    sign(&signed, &appended);
    assert!(validate(&appended).contains("2 manifest(s), 5 assertion hash(es)"));

    // As an ingredient, its BMFF hash is validated.
    let parent = AssetIngredient::from_asset(&open(&signed), Relationship::ParentOf).unwrap();
    let codes = parent
        .ingredient()
        .validation_results
        .clone()
        .unwrap()
        .active_manifest
        .unwrap();
    let success_codes: Vec<_> = codes.success.iter().map(|s| s.code.as_str()).collect();
    assert_eq!(
        success_codes,
        ["claimSignature.validated", "assertion.bmffHash.match"]
    );

    // A changed media byte breaks the binding.
    let mut tampered = fs::read(&signed).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let tampered_path = directory.path().join("tampered.mp4");
    fs::write(&tampered_path, tampered).unwrap();
    failure(
        cli(&["validate".as_ref(), tampered_path.as_os_str()]),
        "assertion.bmffHash.mismatch",
    );
}

#[test]
fn box_hash_detects_changes_outside_the_store_only() {
    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("input.png");
    let signed = directory.path().join("signed.png");
    fs::write(&input, png()).unwrap();
    sign(&input, &signed);
    assert!(validate(&signed).contains("active c2pa.hash.boxes binding"));
    let original = fs::read(&signed).unwrap();

    // Any byte of a hashed box: here the IDAT chunk's compressed data. The
    // manifest, which comes first, also names IDAT, so search from the end.
    let mut changed = original.clone();
    let at = changed.windows(4).rposition(|w| w == b"IDAT").unwrap() + 4;
    changed[at] ^= 1;
    fs::write(&signed, &changed).unwrap();
    failure(
        cli(&["validate".as_ref(), signed.as_os_str()]),
        "box hash mismatch for IDAT",
    );

    // Adding a box that the hash does not list.
    let mut extra = original.clone();
    let iend = extra.windows(4).rposition(|w| w == b"IEND").unwrap() - 4;
    let chunk = b"\0\0\0\0teXt\x2b\x6b\x2e\x0e";
    extra.splice(iend..iend, chunk.iter().copied());
    fs::write(&signed, &extra).unwrap();
    failure(
        cli(&["validate".as_ref(), signed.as_os_str()]),
        "box hash does not list the asset's boxes",
    );
}

/// C2PA 2.4, 18.7.3: restart markers, every image of a multi-picture JPEG, and
/// RIFF LIST types are boxes of their own.
#[test]
fn box_hash_lists_restart_markers_images_and_riff_lists() {
    let directory = tempfile::tempdir().unwrap();
    let restart = [
        &[0xff, 0xd8][..],
        &[0xff, 0xdd, 0x00, 0x04, 0x00, 0x01],
        &[0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00],
        &[0x12, 0x34, 0xff, 0xd0, 0x56, 0xff, 0xd1, 0x78],
        &[0xff, 0xd9],
    ]
    .concat();
    let mpf = [[0xff, 0xd8, 0xff, 0xd9], [0xff, 0xd8, 0xff, 0xd9]].concat();
    let mut list = b"LIST".to_vec();
    list.extend_from_slice(&12u32.to_le_bytes());
    list.extend_from_slice(b"INFOINAM");
    list.extend_from_slice(&0u32.to_le_bytes());
    let mut wav = wav();
    wav.extend_from_slice(&list);
    let size = (wav.len() - 8) as u32;
    wav[4..8].copy_from_slice(&size.to_le_bytes());
    for (name, bytes, expected) in [
        ("restart.jpg", restart, &["\"RST0\"", "\"RST1\""][..]),
        ("mpf.jpg", mpf, &["\"SOI\""][..]),
        ("list.wav", wav, &["\"WAVE\"", "\"INFO\""][..]),
    ] {
        let input = directory.path().join(name);
        let output = directory.path().join(format!("signed-{name}"));
        fs::write(&input, &bytes).unwrap();
        sign(&input, &output);
        assert!(validate(&output).contains("active c2pa.hash.boxes binding"));
        let dump = success(cli(&["dump".as_ref(), output.as_os_str()]));
        for text in expected {
            assert!(dump.contains(text), "{name}: {text}");
        }
        if name == "mpf.jpg" {
            assert_eq!(dump.matches("\"SOI\"").count(), 2);
            assert!(!dump.contains("c2pa.after"));
        }
    }
}
