use serde::Deserialize;

use crate::HashedUri;

/// A read-only view of a claim of either version: v1 (`c2pa.claim`, deprecated)
/// or v2 (`c2pa.claim.v2`). It holds the fields that reading a manifest needs:
/// the signature reference, every assertion reference, the default hash
/// algorithm and the instance ID.
///
/// Decoding is lenient: every assertion list defaults to empty, and unknown
/// fields are ignored, so a claim of either version decodes. Nothing writes v1
/// claims; new claims are v2, built with [`Claim`](crate::Claim). As with
/// `Claim`, verify a claim's signature over its original CBOR bytes, never a
/// re-encoding.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct AnyClaim {
    /// JUMBF URI of the claim's signature box.
    pub signature: String,
    /// The asset's instance ID. Both versions require it, but a claim without
    /// one still decodes.
    #[serde(rename = "instanceID", default)]
    pub instance_id: Option<String>,
    /// v2: assertions created by the claim generator.
    #[serde(default)]
    pub created_assertions: Vec<HashedUri>,
    /// v2: assertions gathered from elsewhere.
    #[serde(default)]
    pub gathered_assertions: Vec<HashedUri>,
    /// v1: every assertion.
    #[serde(default)]
    pub assertions: Vec<HashedUri>,
    /// Default hash algorithm for the claim's hashed URIs.
    #[serde(default)]
    pub alg: Option<String>,
}

impl AnyClaim {
    /// Decode a claim of either version from its CBOR bytes.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, c2pa_cbor::Error> {
        c2pa_cbor::from_slice(bytes)
    }

    /// Every assertion reference, whichever lists the claim uses: v2's created
    /// then gathered assertions, then v1's assertions.
    pub fn assertion_refs(&self) -> impl Iterator<Item = &HashedUri> {
        self.created_assertions
            .iter()
            .chain(&self.gathered_assertions)
            .chain(&self.assertions)
    }
}
