use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use asset_io::Asset;
use c2pa_sign_sample::{Result, asset, dump, validation};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    about = "Experimental c2pa-core + asset-io CLI (not a trust verifier)",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Display an expanded JUMBF/CBOR/JSON tree from a supported asset or sidecar.
    Dump { input: PathBuf },
    /// Check assertion hashes, Ed25519 signatures, and the active hard binding
    /// (data hash or box hash).
    /// Does NOT evaluate certificate trust, revocation, timestamps or ingredients.
    Validate {
        input: PathBuf,
        /// Original asset when INPUT is a raw .c2pa sidecar.
        #[arg(long)]
        asset: Option<PathBuf>,
    },
    /// Append an ephemeral test-signed manifest.
    /// Writes a new asset and OUTPUT.ca.pem; neither may already exist.
    /// Uses a box hash for JPEG, PNG and RIFF, else a data hash. An asset in an
    /// unknown format is copied unchanged, with a detached store at OUTPUT.c2pa.
    Sign {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Use a data hash even where a box hash is recommended.
        #[arg(long)]
        data_hash: bool,
    },
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Dump { input } => {
            let store = asset::read_store(&open(&input)?)?;
            dump::dump(&mut std::io::stdout().lock(), &store)?;
        }
        Command::Validate {
            input,
            asset: original,
        } => {
            eprintln!(
                "Scope: integrity only; certificate trust, revocation, timestamps and ingredients NOT evaluated."
            );
            let input = open(&input)?;
            let store = asset::read_store(&input)?;
            let report = if input.container_id() == "c2pa" {
                let original =
                    original.ok_or("raw .c2pa validation requires --asset <original-file>")?;
                validation::validate_detached(&store, &mut File::open(&original)?)?
            } else {
                if original.is_some() {
                    return Err("--asset is only supported with a raw .c2pa input".into());
                }
                validation::validate(&store, &input, true)?
            };
            println!(
                "integrity verified: {} manifest(s), {} assertion hash(es), {} Ed25519 signature(s), active {} binding",
                report.manifests, report.assertions, report.signatures, report.binding,
            );
            if let Some(code) = report.additional_exclusions_code() {
                println!(
                    "note: the binding excludes more than the C2PA store and required boxes \
                     ({code})"
                );
            }
        }
        Command::Sign {
            input,
            output,
            data_hash,
        } => {
            eprintln!("WARNING: ephemeral test credentials; output is NOT trusted by default.");
            let choice = if data_hash {
                asset::BindingChoice::Data
            } else {
                asset::BindingChoice::Recommended
            };
            asset::sign(&input, &output, choice)?;
            println!("wrote {}", output.display());
            let sidecar = asset::sidecar_path(&output);
            if sidecar.exists() {
                println!("detached store: {}", sidecar.display());
            }
            println!("test CA: {}", asset::ca_path(&output).display());
        }
    }
    Ok(())
}

/// Parse the file at `path`. Content detection takes precedence; the extension
/// is a fallback for formats that cannot be detected.
fn open(path: &Path) -> Result<Asset<File>> {
    let extension = path.extension().and_then(|extension| extension.to_str());
    Asset::open(File::open(path)?, extension)
        .map_err(|e| format!("parse {}: {e}", path.display()).into())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
