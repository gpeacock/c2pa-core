//! Async validation over tokio's [`AsyncRead`] + [`AsyncSeek`], enabled by the
//! `tokio` feature.
//!
//! The validation is the same sans-I/O task the blocking path runs
//! ([`validate_async`]); asset-io's tokio adapter answers its reads, so there is
//! no driver here and no blocking I/O.
//!
//! ```no_run
//! # async fn example() -> c2pa_sign_sample::Result<()> {
//! let mut file = tokio::fs::File::open("signed.jpg").await?;
//! let report = c2pa_sign_sample::tokio::validate(&mut file, Some("jpg")).await?;
//! println!("{} manifest(s)", report.manifests);
//! # Ok(())
//! # }
//! ```

use std::io::SeekFrom;

use ::tokio::io::{AsyncRead, AsyncSeek, AsyncSeekExt};
use asset_io::task::Task;

use crate::Result;
use crate::validation::{ValidationReport, validate_async};

/// Validate the asset `src` holds, with its embedded manifest store; see
/// [`validate_async`]. `format` is a file extension, or `None` to detect it from
/// the content. The source's length is found by seeking to its end; reads use
/// absolute offsets.
pub async fn validate<R>(src: &mut R, format: Option<&str>) -> Result<ValidationReport>
where
    R: AsyncRead + AsyncSeek + Unpin + ?Sized,
{
    let total = src.seek(SeekFrom::End(0)).await?;
    let task = Task::new(total, |mut io| async move {
        Ok(validate_async(&mut io, format).await)
    });
    asset_io::tokio::run(task, src).await?
}
