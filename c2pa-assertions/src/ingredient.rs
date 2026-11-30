use c2pa_claim::HashedUri;
use serde::{Deserialize, Serialize};

use crate::Assertion;

/// The ingredient's relationship to the asset being signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Relationship {
    #[serde(rename = "parentOf")]
    ParentOf,
    #[serde(rename = "componentOf")]
    ComponentOf,
    #[serde(rename = "inputTo")]
    InputTo,
}

/// A subset of the C2PA `c2pa.ingredient.v3` assertion.
///
/// References to an ingredient's manifest and signature must be absolute
/// JUMBF URIs into the assembled store. Other optional v3 fields are not
/// modeled; decoding ignores them, as with [`crate::Actions`].
/// `active_manifest` and `digital_source_type` must not both be set.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ingredient {
    pub relationship: Relationship,
    #[serde(rename = "dc:title", default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(rename = "dc:format", default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// The claim generator's validation of the ingredient's manifest store,
    /// present when the ingredient is a C2PA asset.
    #[serde(
        rename = "validationResults",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub validation_results: Option<ValidationResults>,
    #[serde(
        rename = "instanceID",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub instance_id: Option<String>,
    #[serde(
        rename = "activeManifest",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub active_manifest: Option<HashedUri>,
    #[serde(
        rename = "claimSignature",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub claim_signature: Option<HashedUri>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<HashedUri>,
    #[serde(
        rename = "relatedAssertions",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub related_assertions: Option<Vec<HashedUri>>,
    #[serde(
        rename = "digitalSourceType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub digital_source_type: Option<String>,
}

impl Ingredient {
    pub const LABEL: &'static str = "c2pa.ingredient.v3";

    /// Create an ingredient without optional metadata or manifest references.
    pub fn new(relationship: Relationship) -> Self {
        Self {
            relationship,
            title: None,
            format: None,
            validation_results: None,
            instance_id: None,
            active_manifest: None,
            claim_signature: None,
            thumbnail: None,
            related_assertions: None,
            digital_source_type: None,
        }
    }
}

/// The results of validating an ingredient (`validation-results-map`).
///
/// Only `activeManifest` is modeled; `ingredientDeltas`, `specVersion` and
/// trust lists are ignored when decoding.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ValidationResults {
    /// Status codes for the ingredient's active manifest.
    #[serde(
        rename = "activeManifest",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub active_manifest: Option<StatusCodes>,
}

/// Validation status codes, by outcome (`status-codes-map`). Each list may be
/// empty, but all three are always present on the wire.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StatusCodes {
    pub success: Vec<ValidationStatus>,
    pub informational: Vec<ValidationStatus>,
    pub failure: Vec<ValidationStatus>,
}

/// One validation status (`status-map`): a code such as
/// `claimSignature.validated`, the JUMBF URI of the box it applies to, and an
/// optional human-readable explanation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ValidationStatus {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<String>,
}

impl ValidationStatus {
    /// A status `code` about the box at `url`, without an explanation.
    pub fn new(code: impl Into<String>, url: Option<String>) -> Self {
        Self {
            code: code.into(),
            url,
            explanation: None,
        }
    }

    /// Set the explanation. An empty one is omitted, as the CDDL requires
    /// at least one character.
    pub fn with_explanation(mut self, explanation: impl Into<String>) -> Self {
        self.explanation = Some(explanation.into()).filter(|e| !e.is_empty());
        self
    }
}

impl Assertion for Ingredient {
    fn label(&self) -> &str {
        Self::LABEL
    }

    fn to_cbor(&self) -> Result<Vec<u8>, c2pa_cbor::Error> {
        c2pa_cbor::to_vec_deterministic(self)
    }

    fn from_cbor(bytes: &[u8]) -> Result<Self, c2pa_cbor::Error> {
        c2pa_cbor::from_slice(bytes)
    }
}
