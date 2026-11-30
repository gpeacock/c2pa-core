//! Ingredients read from assets: validated against the asset, then merged into
//! a new manifest store.
//!
//! Creating an ingredient validates the asset's manifest store, if it has one,
//! and records the outcome in the ingredient's `validationResults`, so an
//! invalid history is described rather than refused. Validation is this
//! crate's integrity check (see [`validation`]); trust is not evaluated.

use std::io::{Read, Seek};

use asset_io::Asset;
use c2pa_assertions::{Ingredient, Relationship, StatusCodes, ValidationResults, ValidationStatus};
use c2pa_claim::{AnyClaim, HashedUri};
use c2pa_store::{JumbfUri, ManifestStore, ManifestStoreBuilder, SeekSink};

use crate::{Result, validation};

/// The hash algorithm for the ingredient's references to its manifest.
const ALG: &str = "sha256";

/// An asset as an ingredient: its assertion, and the manifest store it brings.
///
/// Its references to the active manifest and signature are absolute JUMBF
/// URIs, hashed over box payloads, so they hold wherever the manifest ends up
/// in the merged store.
#[derive(Clone, Debug)]
pub struct AssetIngredient {
    ingredient: Ingredient,
    /// The asset's manifest store, if it could be parsed; merged by
    /// [`add_to`](Self::add_to).
    store: Option<Vec<u8>>,
}

/// Read `asset` as an ingredient, merge its manifest store into `builder`, and
/// return the ingredient assertion to add.
///
/// A `parentOf` ingredient must be the first one merged: the store starts as a
/// copy of the parent's. Every ingredient must be merged before the first
/// assertion is added to `builder`, since the new manifest is streamed after
/// them.
pub fn ingredient_from_asset<B: SeekSink, S: Read + Seek>(
    builder: &mut ManifestStoreBuilder<B>,
    asset: &Asset<S>,
    relationship: Relationship,
) -> Result<Ingredient> {
    AssetIngredient::from_asset(asset, relationship)?.add_to(builder)
}

impl AssetIngredient {
    /// Read `asset` as an ingredient, validating its embedded manifest store
    /// against it. Its `dc:format` is the asset's media type; set a title with
    /// [`with_title`](Self::with_title).
    ///
    /// A store that cannot be parsed, or whose active manifest cannot be
    /// referenced, is recorded as a failure and not merged. A store that fails
    /// validation is recorded as a failure but still merged and referenced.
    pub fn from_asset<S: Read + Seek>(
        asset: &Asset<S>,
        relationship: Relationship,
    ) -> Result<Self> {
        let mut ingredient = Ingredient::new(relationship);
        ingredient.format = Some(asset.media_type().to_owned());
        let Some(bytes) = asset.c2pa_store()? else {
            return Ok(Self {
                ingredient,
                store: None,
            });
        };
        let mut codes = StatusCodes::default();
        let refs = ManifestStore::parse(&bytes)
            .map_err(Into::into)
            .and_then(|store| references(&store));
        let store = match refs {
            Ok(refs) => {
                match validation::validate(&bytes, asset, true) {
                    Ok(report) => {
                        codes.success.push(ValidationStatus::new(
                            "claimSignature.validated",
                            Some(refs.signature.url().to_owned()),
                        ));
                        let binding = format!("{}/c2pa.assertions/{}", refs.url, report.binding);
                        codes.success.push(ValidationStatus::new(
                            report.binding_match_code(),
                            Some(binding.clone()),
                        ));
                        if let Some(code) = report.additional_exclusions_code() {
                            codes
                                .informational
                                .push(ValidationStatus::new(code, Some(binding)));
                        }
                    }
                    Err(e) => codes.failure.push(
                        ValidationStatus::new("general.error", Some(refs.url.clone()))
                            .with_explanation(e.to_string()),
                    ),
                }
                ingredient.instance_id = refs.instance_id;
                ingredient.active_manifest = Some(refs.manifest);
                ingredient.claim_signature = Some(refs.signature);
                Some(bytes)
            }
            Err(e) => {
                codes.failure.push(
                    ValidationStatus::new("general.error", None).with_explanation(e.to_string()),
                );
                None
            }
        };
        ingredient.validation_results = Some(ValidationResults {
            active_manifest: Some(codes),
        });
        Ok(Self { ingredient, store })
    }

    /// Set the ingredient's `dc:title`, such as the asset's file name.
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.ingredient.title = Some(title.into());
        self
    }

    /// The ingredient assertion.
    pub fn ingredient(&self) -> &Ingredient {
        &self.ingredient
    }

    /// Whether the asset carries a manifest store, valid or not.
    pub fn has_manifest_store(&self) -> bool {
        self.ingredient.validation_results.is_some()
    }

    /// Merge this ingredient's manifest store into `builder` (as the parent's
    /// store, for `parentOf`) and return the ingredient assertion to add.
    pub fn add_to<S: SeekSink>(&self, builder: &mut ManifestStoreBuilder<S>) -> Result<Ingredient> {
        if let Some(bytes) = &self.store {
            let store = ManifestStore::parse(bytes)?;
            match self.ingredient.relationship {
                Relationship::ParentOf => builder.add_parent_store(&store)?,
                _ => builder.add_component_store(&store)?,
            }
        }
        Ok(self.ingredient.clone())
    }
}

/// Hashed references to a store's active manifest and its signature.
struct References {
    url: String,
    instance_id: Option<String>,
    manifest: HashedUri,
    signature: HashedUri,
}

fn references(store: &ManifestStore<'_>) -> Result<References> {
    let manifest = store.active_manifest().ok_or("manifest store is empty")?;
    let label = manifest.label().ok_or("active manifest has no label")?;
    let instance_id = AnyClaim::from_cbor(manifest.claim_cbor()?)?.instance_id;
    let url = format!("self#jumbf=/c2pa/{label}");
    let signature_url = format!("{url}/c2pa.signature");
    let hashed = |url: &str| -> Result<HashedUri> {
        let payload = store.resolve(&JumbfUri::parse(url)?, &manifest)?.payload();
        let hash = c2pa_claim::hash::digest(ALG, payload).ok_or("unsupported hash")?;
        Ok(HashedUri::new(url, Some(ALG.into()), &hash))
    };
    Ok(References {
        manifest: hashed(&url)?,
        signature: hashed(&signature_url)?,
        instance_id,
        url,
    })
}
