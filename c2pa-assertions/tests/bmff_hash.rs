//! Tests for the `c2pa.hash.bmff.v3` assertion over a hand-built BMFF file.

use c2pa_assertions::{
    feed_slice, Assertion, BmffBox, BmffExclusion, BmffHash, BmffHashError, HashRange, SubsetMap,
    C2PA_UUID,
};
use c2pa_cbor::Value;
use serde_bytes::ByteBuf;

/// A box: size, type, then `payload`.
fn bx(name: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut b = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    b.extend_from_slice(name);
    b.extend_from_slice(payload);
    b
}

/// A FullBox: version and 24-bit flags before `payload`.
fn full(name: &[u8; 4], version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![version];
    p.extend_from_slice(&flags.to_be_bytes()[1..]);
    p.extend_from_slice(payload);
    bx(name, &p)
}

const CONTAINERS: [&[u8; 4]; 2] = [b"moov", b"trak"];
const FULL_BOXES: [&[u8; 4]; 2] = [b"mvhd", b"pssh"];

/// The box tree of `data`, as a walk reports it.
fn walk(data: &[u8], start: usize, end: usize, depth: u32, out: &mut Vec<BmffBox>) {
    let mut at = start;
    while at < end {
        let size = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        let name: [u8; 4] = data[at + 4..at + 8].try_into().unwrap();
        let (version, flags) = if FULL_BOXES.contains(&&name) {
            let f = u32::from_be_bytes([0, data[at + 9], data[at + 10], data[at + 11]]);
            (Some(data[at + 8]), Some(f))
        } else {
            (None, None)
        };
        out.push(BmffBox {
            name,
            range: HashRange {
                start: at as u64,
                length: size as u64,
            },
            depth,
            version,
            flags,
        });
        if CONTAINERS.contains(&&name) {
            walk(data, at + 8, at + size, depth + 1, out);
        }
        at += size;
    }
}

fn boxes(data: &[u8]) -> Vec<BmffBox> {
    let mut out = Vec::new();
    walk(data, 0, data.len(), 1, &mut out);
    out
}

/// A non-fragmented MP4: `ftyp`, the C2PA `uuid` box holding `store`, `moov`
/// with two tracks and a `pssh`, `mdat`, and `mfra`.
fn mp4(store: &[u8]) -> Vec<u8> {
    let mut uuid = C2PA_UUID.to_vec();
    uuid.extend_from_slice(store);
    let moov = [
        full(b"mvhd", 0, 0, &[1; 12]),
        bx(b"trak", &bx(b"tkhd", &[2; 6])),
        bx(b"trak", &bx(b"tkhd", &[3; 6])),
        full(b"pssh", 1, 1, &[4; 8]),
    ]
    .concat();
    [
        bx(b"ftyp", b"isom\0\0\0\0isommp42"),
        bx(b"uuid", &uuid),
        bx(b"moov", &moov),
        bx(b"mdat", &[5; 32]),
        bx(b"mfra", &[6; 4]),
    ]
    .concat()
}

/// Run `hash`'s task over `data`, returning the task's result.
fn run(hash: &BmffHash, data: &[u8]) -> Result<c2pa_assertions::BmffHashTask, BmffHashError> {
    let read = |r: HashRange| {
        data.get(r.start as usize..(r.start + r.length) as usize)
            .map(<[u8]>::to_vec)
    };
    let mut task = hash.task(data.len() as u64, &boxes(data), read, None)?;
    assert!(feed_slice(&mut task, data));
    Ok(task)
}

/// Fill `hash` from `data` and return it.
fn signed(mut hash: BmffHash, data: &[u8]) -> BmffHash {
    let task = run(&hash, data).unwrap();
    hash.apply(task).unwrap();
    hash
}

fn root(data: &[u8], name: &[u8; 4]) -> HashRange {
    boxes(data)
        .into_iter()
        .find(|b| b.depth == 1 && &b.name == name)
        .unwrap()
        .range
}

#[test]
fn hashes_each_kept_top_level_box_after_its_offset() {
    let data = mp4(b"store");
    let hash = signed(BmffHash::placeholder("sha256").unwrap(), &data);

    // By hand: every top-level box but the C2PA `uuid` and `mfra`, each
    // preceded by its 8-byte big-endian offset.
    let mut expected = Vec::new();
    for name in [b"ftyp", b"moov", b"mdat"] {
        let r = root(&data, name);
        expected.extend_from_slice(&r.start.to_be_bytes());
        expected.extend_from_slice(&data[r.start as usize..(r.start + r.length) as usize]);
    }
    assert_eq!(
        hash.hash.clone().map(ByteBuf::into_vec),
        c2pa_claim::hash::digest("sha256", &expected)
    );
    let report = hash.check(run(&hash, &data).unwrap()).unwrap();
    assert!(!report.additional_exclusions);
}

#[test]
fn the_store_may_change_but_kept_bytes_and_positions_may_not() {
    let data = mp4(b"store");
    let hash = signed(BmffHash::placeholder("sha256").unwrap(), &data);
    // Same size, different store: excluded.
    hash.check(run(&hash, &mp4(b"STORE")).unwrap()).unwrap();
    // A larger store moves the boxes after it.
    assert!(matches!(
        hash.check(run(&hash, &mp4(b"store!")).unwrap()),
        Err(BmffHashError::Mismatch)
    ));
    // `ftyp` is hashed, as C2PA 2.5 recommends.
    let mut changed = data.clone();
    changed[root(&data, b"ftyp").start as usize + 8] ^= 1;
    let error = hash.check(run(&hash, &changed).unwrap()).unwrap_err();
    assert_eq!(error.code(), Some("assertion.bmffHash.mismatch"));
}

#[test]
fn placeholder_and_signed_binding_have_the_same_length() {
    let placeholder = BmffHash::placeholder("sha256").unwrap();
    let data = mp4(b"store");
    let hash = signed(placeholder.clone(), &data);
    assert_eq!(
        placeholder.to_cbor().unwrap().len(),
        hash.to_cbor().unwrap().len()
    );
    assert_eq!(BmffHash::from_cbor(&hash.to_cbor().unwrap()).unwrap(), hash);
}

#[test]
fn indexed_steps_subsets_and_fullbox_conditions_select_per_the_spec() {
    let data = mp4(b"store");
    let digest_without = |excluded: &[HashRange], whole_roots: &[&[u8; 4]]| {
        let mut expected = Vec::new();
        for b in boxes(&data).iter().filter(|b| b.depth == 1) {
            if whole_roots.contains(&&b.name) {
                continue;
            }
            expected.extend_from_slice(&b.range.start.to_be_bytes());
            for at in b.range.start..b.range.start + b.range.length {
                if !excluded
                    .iter()
                    .any(|e| at >= e.start && at < e.start + e.length)
                {
                    expected.push(data[at as usize]);
                }
            }
        }
        c2pa_claim::hash::digest("sha256", &expected).unwrap()
    };
    let with = |extra: BmffExclusion| {
        let mut hash = BmffHash::new("sha256");
        hash.exclusions.push(extra);
        signed(hash, &data).hash.unwrap().into_vec()
    };
    let all = boxes(&data);
    let named = |name: &[u8; 4]| -> Vec<HashRange> {
        all.iter()
            .filter(|b| &b.name == name)
            .map(|b| b.range)
            .collect()
    };

    // The second `trak` of `moov`.
    let second_trak = named(b"trak")[1];
    assert_eq!(
        with(BmffExclusion::new("/moov/trak[2]")),
        digest_without(&[second_trak], &[b"uuid", b"mfra"])
    );

    // Everything in `mdat` after its header; a subset keeps its offset.
    let mdat = root(&data, b"mdat");
    let subset = BmffExclusion {
        subset: Some(vec![SubsetMap {
            offset: 8,
            length: 0,
        }]),
        ..BmffExclusion::new("/mdat")
    };
    let payload = HashRange {
        start: mdat.start + 8,
        length: mdat.length - 8,
    };
    assert_eq!(
        with(subset),
        digest_without(&[payload], &[b"uuid", b"mfra"])
    );

    // `pssh` is a FullBox with version 1 and flags 000001.
    let pssh = named(b"pssh")[0];
    let flagged = |flags: [u8; 3], exact: Option<bool>| BmffExclusion {
        version: Some(1),
        flags: Some(ByteBuf::from(flags.to_vec())),
        exact,
        ..BmffExclusion::new("/moov/pssh")
    };
    let none = digest_without(&[], &[b"uuid", b"mfra"]);
    assert_eq!(
        with(flagged([0, 0, 1], None)),
        digest_without(&[pssh], &[b"uuid", b"mfra"])
    );
    assert_eq!(with(flagged([0, 0, 3], None)), none);
    // Not exact: the box needs at least these bits.
    assert_eq!(
        with(flagged([0, 0, 0], Some(false))),
        digest_without(&[pssh], &[b"uuid", b"mfra"])
    );
    assert_eq!(with(flagged([0, 0, 3], Some(false))), none);
    // `trak` is not a FullBox, so a version condition never selects it.
    let versioned = BmffExclusion {
        version: Some(0),
        ..BmffExclusion::new("/moov/trak")
    };
    assert_eq!(with(versioned), none);
}

#[test]
fn reports_exclusions_beyond_the_required_ones() {
    let data = mp4(b"store");
    for (xpath, additional) in [("/free", false), ("/skip", false), ("/ftyp", true)] {
        let mut hash = BmffHash::new("sha256");
        hash.exclusions.push(BmffExclusion::new(xpath));
        let hash = signed(hash, &data);
        let report = hash.check(run(&hash, &data).unwrap()).unwrap();
        assert_eq!(report.additional_exclusions, additional, "{xpath}");
    }
}

#[test]
fn rejects_malformed_and_unsupported_bindings() {
    let data = mp4(b"store");
    let malformed = |hash: BmffHash| {
        let error = run(&hash, &data).unwrap_err();
        assert_eq!(
            error.code(),
            Some("assertion.bmffHash.malformed"),
            "{error}"
        );
    };
    malformed(BmffHash {
        exclusions: Vec::new(),
        ..BmffHash::new("sha256")
    });
    for xpath in [
        "uuid",
        "/uuid[0]",
        "/uuid[01]",
        "/uu",
        "/moov//trak",
        "/uuid[x]",
    ] {
        let mut hash = BmffHash::new("sha256");
        hash.exclusions.push(BmffExclusion::new(xpath));
        malformed(hash);
    }
    let mut overlapping = BmffHash::new("sha256");
    overlapping.exclusions.push(BmffExclusion {
        subset: Some(vec![
            SubsetMap {
                offset: 0,
                length: 10,
            },
            SubsetMap {
                offset: 5,
                length: 1,
            },
        ]),
        ..BmffExclusion::new("/mdat")
    });
    malformed(overlapping);
    let mut short_flags = BmffHash::new("sha256");
    short_flags.exclusions.push(BmffExclusion {
        flags: Some(ByteBuf::from(vec![0, 1])),
        ..BmffExclusion::new("/moov/pssh")
    });
    malformed(short_flags);

    let merkle = BmffHash {
        merkle: Some(vec![Value::Null]),
        ..BmffHash::new("sha256")
    };
    assert!(matches!(
        run(&merkle, &data),
        Err(BmffHashError::Unsupported(_))
    ));
    let no_alg = BmffHash {
        alg: None,
        ..BmffHash::new("sha256")
    };
    assert_eq!(
        run(&no_alg, &data).unwrap_err().code(),
        Some("algorithm.unsupported")
    );
}

#[test]
fn uses_the_spec_field_names() {
    let hash = BmffHash::placeholder("sha256").unwrap();
    assert_eq!(hash.label(), "c2pa.hash.bmff.v3");
    let value: Value = c2pa_cbor::from_slice(&hash.to_cbor().unwrap()).unwrap();
    let map = value.as_map().unwrap();
    let mut keys: Vec<_> = map.keys().cloned().collect();
    keys.sort_by_key(|k| format!("{k:?}"));
    assert_eq!(
        keys,
        ["alg", "exclusions", "hash"].map(|k| Value::Text(k.into()))
    );
    let exclusions = map[&Value::Text("exclusions".into())].as_array().unwrap();
    let uuid = exclusions[0].as_map().unwrap();
    assert_eq!(
        uuid[&Value::Text("xpath".into())],
        Value::Text("/uuid".into())
    );
    let data = uuid[&Value::Text("data".into())].as_array().unwrap()[0]
        .as_map()
        .unwrap()
        .clone();
    assert_eq!(
        data[&Value::Text("value".into())],
        Value::Bytes(C2PA_UUID.to_vec())
    );
    assert_eq!(
        data[&Value::Text("offset".into())],
        Value::Integer(8.into())
    );
}
