//! Validate assets from tokio, one spawned task per file.
//!
//! ```text
//! cargo run -p c2pa-sign-sample --example tokio_validate --features tokio -- a.jpg b.png
//! ```
//!
//! Integrity only: certificate trust, revocation, timestamps and ingredients are
//! not evaluated.

use std::path::Path;

use c2pa_sign_sample::{Result, tokio as c2pa};
use tokio::fs::File;

async fn validate(path: String) -> Result<String> {
    let mut file = File::open(&path).await?;
    let format = Path::new(&path)
        .extension()
        .and_then(|extension| extension.to_str());
    let report = c2pa::validate(&mut file, format).await?;
    Ok(format!(
        "{path}: {} manifest(s), {} assertion hash(es), {} signature(s), active {} binding",
        report.manifests, report.assertions, report.signatures, report.binding
    ))
}

#[tokio::main]
async fn main() {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: tokio_validate <file>...");
        std::process::exit(2);
    }
    let tasks: Vec<_> = paths
        .into_iter()
        .map(|path| tokio::spawn(validate(path)))
        .collect();
    let mut failed = false;
    for task in tasks {
        match task.await.expect("task panicked") {
            Ok(line) => println!("{line}"),
            Err(e) => {
                failed = true;
                eprintln!("error: {e}");
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}
