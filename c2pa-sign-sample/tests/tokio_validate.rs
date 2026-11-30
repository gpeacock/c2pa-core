//! Validation through tokio gives what blocking validation gives.
#![cfg(feature = "tokio")]

use std::fs;
use std::path::Path;

use asset_io::Asset;
use c2pa_sign_sample::asset::{self, BindingChoice};
use c2pa_sign_sample::{tokio as c2pa, validation};

fn restart_jpeg() -> Vec<u8> {
    [
        &[0xff, 0xd8][..],
        &[0xff, 0xdd, 0x00, 0x04, 0x00, 0x01],
        &[0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00],
        &[0x12, 0x34, 0xff, 0xd0, 0x56, 0xff, 0xd1, 0x78],
        &[0xff, 0xd9],
    ]
    .concat()
}

/// Parse the file at `path`, falling back on its extension for the format.
fn open(path: &Path) -> Asset<fs::File> {
    let extension = path.extension().and_then(|extension| extension.to_str());
    Asset::open(fs::File::open(path).unwrap(), extension).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn tokio_validation_matches_blocking_validation() {
    let directory = tempfile::tempdir().unwrap();
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>"#;
    let cases = [
        ("jpg", restart_jpeg(), BindingChoice::Recommended),
        ("jpg", restart_jpeg(), BindingChoice::Data),
        ("svg", svg.to_vec(), BindingChoice::Recommended),
    ];
    for (i, (format, bytes, choice)) in cases.into_iter().enumerate() {
        let input = directory.path().join(format!("{i}.{format}"));
        let output = directory.path().join(format!("{i}-signed.{format}"));
        fs::write(&input, &bytes).unwrap();
        asset::sign(&input, &output, choice).unwrap();

        let structure = open(&output);
        let store = asset::read_store(&structure).unwrap();
        let want = validation::validate(&store, &structure, true).unwrap();

        let mut file = tokio::fs::File::open(&output).await.unwrap();
        let got = c2pa::validate(&mut file, Some(format)).await.unwrap();
        assert_eq!(
            format!("{got:?}"),
            format!("{want:?}"),
            "{format} {choice:?}"
        );
        if format == "jpg" {
            let got = c2pa::validate(&mut file, None).await.unwrap();
            assert_eq!(format!("{got:?}"), format!("{want:?}"), "detected");
        }

        let mut tampered = fs::read(&output).unwrap();
        let last = tampered.len() - 3;
        tampered[last] ^= 0x01;
        fs::write(&output, &tampered).unwrap();
        let mut file = tokio::fs::File::open(&output).await.unwrap();
        assert!(
            c2pa::validate(&mut file, Some(format)).await.is_err(),
            "{format} {choice:?}"
        );
    }
}

/// Files validate concurrently, each on its own task.
#[tokio::test(flavor = "multi_thread")]
async fn files_validate_concurrently() {
    let directory = tempfile::tempdir().unwrap();
    let mut paths = Vec::new();
    for i in 0..4 {
        let input = directory.path().join(format!("{i}.jpg"));
        let output = directory.path().join(format!("{i}-signed.jpg"));
        fs::write(&input, restart_jpeg()).unwrap();
        asset::sign(&input, &output, BindingChoice::Recommended).unwrap();
        paths.push(output);
    }
    let tasks: Vec<_> = paths
        .into_iter()
        .map(|path| {
            tokio::spawn(async move {
                let mut file = tokio::fs::File::open(path).await?;
                c2pa::validate(&mut file, Some("jpg")).await
            })
        })
        .collect();
    for task in tasks {
        let report = task.await.unwrap().unwrap();
        assert_eq!(report.binding, "c2pa.hash.boxes");
    }
}
