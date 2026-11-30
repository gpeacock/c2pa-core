//! Validation driven through sans-I/O steps, with every read answered from memory,
//! gives what blocking validation gives.

use std::fs;
use std::path::Path;

use asset_io::task::{Progress, Task};
use c2pa_sign_sample::asset::{self, BindingChoice};
use c2pa_sign_sample::validation::{self, ValidationReport};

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

fn png() -> Vec<u8> {
    let hex = "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000b49444154789c636000020000050001a5f645400000000049454e44ae426082";
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn wav() -> Vec<u8> {
    let mut fmt = 1u16.to_le_bytes().to_vec();
    fmt.extend_from_slice(&1u16.to_le_bytes());
    fmt.extend_from_slice(&8000u32.to_le_bytes());
    fmt.extend_from_slice(&8000u32.to_le_bytes());
    fmt.extend_from_slice(&1u16.to_le_bytes());
    fmt.extend_from_slice(&8u16.to_le_bytes());
    let mut body = b"WAVEfmt ".to_vec();
    body.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
    body.extend_from_slice(&fmt);
    body.extend_from_slice(b"data");
    body.extend_from_slice(&2u32.to_le_bytes());
    body.extend_from_slice(&[0x80, 0x80]);
    let mut riff = b"RIFF".to_vec();
    riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
    riff.extend_from_slice(&body);
    riff
}

/// Run validation as one task, answering each read with the fewest bytes it
/// accepts: the smallest reads a caller may make.
fn stingy(data: &[u8], format: &str) -> String {
    let mut task = Task::new(data.len() as u64, |mut io| async move {
        Ok(validation::validate_async(&mut io, Some(format)).await)
    });
    let report = loop {
        match task.resume() {
            Ok(Progress::Read(mut request)) => {
                let from = request.offset() as usize;
                let to = data.len().min(from + request.min_len());
                request.buffer().extend_from_slice(&data[from..to]);
            }
            Ok(Progress::Done(report)) => break report,
            Ok(_) => unreachable!(),
            Err(e) => break Err(e.into()),
        }
    };
    describe(report)
}

fn blocking(path: &Path) -> String {
    describe((|| {
        let extension = path.extension().and_then(|extension| extension.to_str());
        let asset = asset_io::Asset::open(std::fs::File::open(path)?, extension)?;
        let store = asset::read_store(&asset)?;
        validation::validate(&store, &asset, true)
    })())
}

fn describe(report: c2pa_sign_sample::Result<ValidationReport>) -> String {
    match report {
        Ok(r) => format!(
            "ok {} {} {} {} {}",
            r.manifests, r.assertions, r.signatures, r.binding, r.additional_exclusions
        ),
        Err(_) => "error".to_string(),
    }
}

#[test]
fn in_memory_validation_matches_blocking_validation() {
    let directory = tempfile::tempdir().unwrap();
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>"#;
    let cases = [
        ("jpg", restart_jpeg(), BindingChoice::Recommended),
        ("jpg", restart_jpeg(), BindingChoice::Data),
        ("png", png(), BindingChoice::Recommended),
        ("png", png(), BindingChoice::Data),
        ("wav", wav(), BindingChoice::Recommended),
        ("svg", svg.to_vec(), BindingChoice::Recommended),
    ];
    for (i, (format, bytes, choice)) in cases.into_iter().enumerate() {
        let input = directory.path().join(format!("{i}.{format}"));
        let output = directory.path().join(format!("{i}-signed.{format}"));
        fs::write(&input, &bytes).unwrap();
        asset::sign(&input, &output, choice).unwrap();
        let signed = fs::read(&output).unwrap();

        let want = blocking(&output);
        assert!(want.starts_with("ok"), "{format} {choice:?}: {want}");
        let got = describe(validation::validate_in_memory(&signed, format));
        assert_eq!(got, want, "{format} {choice:?}");
        assert_eq!(stingy(&signed, format), want, "{format} {choice:?}");

        // A change to the asset outside the store fails both ways.
        let mut tampered = signed.clone();
        let last = tampered.len() - 3;
        tampered[last] ^= 0x01;
        fs::write(&output, &tampered).unwrap();
        assert_eq!(blocking(&output), "error", "{format} {choice:?}");
        assert!(
            validation::validate_in_memory(&tampered, format).is_err(),
            "{format} {choice:?}"
        );
        assert_eq!(stingy(&tampered, format), "error", "{format} {choice:?}");
    }
}
