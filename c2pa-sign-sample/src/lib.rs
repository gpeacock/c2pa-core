//! Experimental manifest construction shared by the sidecar and asset CLIs.
//! Certificates are ephemeral and untrusted; this is not a production signer.

pub mod asset;
pub mod dump;
mod ephemeral_cert;
pub mod ingredient;
#[cfg(feature = "tokio")]
pub mod tokio;
pub mod validation;

use c2pa_assertions::{Action, Actions, Assertion, Ingredient, Relationship};
use c2pa_cbor::Value;
use c2pa_cbor::cose::{CoseSign1Builder, HeaderBuilder};
use c2pa_claim::{Claim, GeneratorInfo, HashedUri};
use c2pa_store::{ManifestStoreBuilder, ManifestStoreEditor};
use ed25519_dalek::Signer;

pub use ingredient::{AssetIngredient, ingredient_from_asset};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One test identity, reused while sizing and filling an embedded manifest.
pub struct TestSigner {
    chain: ephemeral_cert::EphemeralChain,
    label: String,
    instance_id: String,
}

impl TestSigner {
    pub fn new() -> Result<Self> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)?;
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let uuid = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        Ok(Self {
            chain: ephemeral_cert::generate_ephemeral_chain("c2pa-sign-sample-ephemeral.local")?,
            label: format!("urn:c2pa:{uuid}"),
            instance_id: format!("xmp:iid:{uuid}"),
        })
    }

    pub fn ca_pem(&self) -> &str {
        &self.chain.ca_pem
    }

    /// Build a signed manifest with `ingredients` (see
    /// [`placeholder`](Self::placeholder)).
    pub fn build_store(
        &self,
        binding: &dyn Assertion,
        ingredients: &[AssetIngredient],
    ) -> Result<Vec<u8>> {
        Ok(self.placeholder(binding, ingredients)?.store)
    }

    /// Build a signed manifest whose hard binding is a placeholder.
    /// [`complete`](Self::complete) fills in the real binding later without
    /// changing the store's size.
    ///
    /// The store starts as a copy of the parent ingredient's store, if there is
    /// one, followed by each component's manifests; all are merged before the
    /// first assertion, then each ingredient's assertion is added. The actions
    /// assertion opens the parent (or records a creation without one) and
    /// places each component. At most one ingredient may be `parentOf`;
    /// `inputTo` is not supported here.
    pub fn placeholder(
        &self,
        binding: &dyn Assertion,
        ingredients: &[AssetIngredient],
    ) -> Result<Placeholder> {
        let is_parent =
            |i: &&AssetIngredient| i.ingredient().relationship == Relationship::ParentOf;
        let parents: Vec<_> = ingredients.iter().filter(is_parent).collect();
        if parents.len() > 1 {
            return Err("at most one parentOf ingredient is allowed".into());
        }
        let components = ingredients.iter().filter(|i| !is_parent(i));

        let mut builder = ManifestStoreBuilder::new(Vec::new(), &self.label)?;
        let mut info = GeneratorInfo::new("c2pa-sign-sample");
        info.version = Some(env!("CARGO_PKG_VERSION").to_string());
        let mut claim = Claim::new(&self.label, &self.instance_id, info);
        claim.alg = Some("sha256".to_string());

        let mut add = |builder: &mut ManifestStoreBuilder<Vec<u8>>,
                       label: &str,
                       cbor: &[u8]|
         -> Result<HashedUri> {
            let hash = builder.add_cbor_assertion(label, cbor)?;
            let href = HashedUri::new(hash.url, Some(hash.alg.into()), &hash.hash);
            claim.add_created_assertion(href.clone());
            Ok(href)
        };

        // The parent goes first, so the store starts as a copy of its store.
        // Every ingredient store is merged before the first assertion starts
        // the new manifest.
        let merged = parents
            .into_iter()
            .chain(components)
            .map(|source| source.add_to(&mut builder))
            .collect::<Result<Vec<_>>>()?;
        let mut actions = Actions::new();
        let mut placed = Vec::new();
        for (index, ingredient) in merged.into_iter().enumerate() {
            let label = match index {
                0 => Ingredient::LABEL.to_string(),
                n => format!("{}__{n}", Ingredient::LABEL),
            };
            let href = add(&mut builder, &label, &ingredient.to_cbor()?)?;
            match ingredient.relationship {
                Relationship::ParentOf => {
                    actions.add_action(Action::new(Action::OPENED).with_ingredients(vec![href]));
                }
                Relationship::ComponentOf => {
                    placed.push(Action::new(Action::PLACED).with_ingredients(vec![href]));
                }
                Relationship::InputTo => {
                    return Err("inputTo ingredients are not supported by this signer".into());
                }
            }
        }
        if actions.actions.is_empty() {
            actions.add_action(
                Action::new(Action::CREATED)
                    .with_digital_source_type(Action::DIGITAL_SOURCE_TYPE_EMPTY),
            );
        }
        actions.actions.extend(placed);

        // Every assertion is added the same way, whatever its type.
        for assertion in [binding, &actions as &dyn Assertion] {
            add(&mut builder, assertion.label(), &assertion.to_cbor()?)?;
        }
        let claim_cbor = claim.to_cbor()?;
        builder.add_claim("c2pa.claim.v2", &claim_cbor)?;
        builder.add_signature(&self.sign(&claim_cbor)?)?;
        let store = builder.finish()?;
        Ok(Placeholder { store, claim })
    }

    /// Replace the placeholder's hard binding with `binding`, which the binding
    /// has kept the same length, then update the claim's reference to it and
    /// re-sign. Each box is rewritten in place, so nothing in the store moves.
    pub fn complete(&self, placeholder: &mut Placeholder, binding: &dyn Assertion) -> Result<()> {
        let mut editor = ManifestStoreEditor::new(&mut placeholder.store);
        let hash = editor.update_assertion(&self.label, binding.label(), &binding.to_cbor()?)?;
        if !placeholder
            .claim
            .update_assertion_hash(&hash.url, &hash.hash)
        {
            return Err("claim does not reference the hard binding".into());
        }
        let claim_cbor = placeholder.claim.to_cbor()?;
        editor.update_claim(&self.label, &claim_cbor)?;
        editor.update_signature(&self.label, &self.sign(&claim_cbor)?)?;
        Ok(())
    }

    /// A detached `COSE_Sign1` over `claim_cbor`. Ed25519 signatures and these
    /// headers have a fixed length, so re-signing a same-length claim keeps the
    /// signature box the same size.
    fn sign(&self, claim_cbor: &[u8]) -> Result<Vec<u8>> {
        let protected = HeaderBuilder::new()
            .algorithm(-8) // EdDSA
            .value(
                33,
                Value::Array(vec![
                    Value::Bytes(self.chain.ee_der.clone()),
                    Value::Bytes(self.chain.ca_der.clone()),
                ]),
            )
            .build();
        let mut signature = CoseSign1Builder::new()
            .protected(protected)
            .payload(claim_cbor.to_vec())
            .build();
        signature.signature = self
            .chain
            .ee_signing_key
            .sign(&signature.tbs_data(&[])?)
            .to_bytes()
            .to_vec();
        signature.payload = None;
        Ok(signature.to_tagged_vec()?)
    }
}

/// A manifest store whose hard binding is a placeholder, and the claim it was
/// signed with, ready for [`TestSigner::complete`].
pub struct Placeholder {
    /// The whole store, including any retained manifests.
    pub store: Vec<u8>,
    claim: Claim,
}
