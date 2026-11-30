use c2pa_assertions::{
    Action, Actions, Assertion, Ingredient, Relationship, StatusCodes, ValidationResults,
    ValidationStatus,
};
use c2pa_cbor::Value;
use c2pa_claim::HashedUri;

#[test]
fn ingredient_uses_v3_wire_names_and_round_trips() {
    let href = HashedUri::new(
        "self#jumbf=/c2pa/urn:c2pa:parent",
        Some("sha256".into()),
        &[7; 32],
    );
    let mut ingredient = Ingredient::new(Relationship::ParentOf);
    ingredient.title = Some("parent.jpg".into());
    ingredient.format = Some("image/jpeg".into());
    ingredient.instance_id = Some("xmp:iid:parent".into());
    ingredient.active_manifest = Some(href.clone());
    ingredient.claim_signature = Some(href);
    let bytes = ingredient.to_cbor().unwrap();
    assert_eq!(Ingredient::from_cbor(&bytes).unwrap(), ingredient);
    let value: Value = c2pa_cbor::from_slice(&bytes).unwrap();
    let map = value.as_map().expect("ingredient map");
    for key in [
        "relationship",
        "dc:title",
        "dc:format",
        "instanceID",
        "activeManifest",
        "claimSignature",
    ] {
        assert!(map.contains_key(&Value::Text(key.into())), "{key}");
    }
    assert_eq!(map.len(), 6);
    assert_eq!(
        map.get(&Value::Text("relationship".into())),
        Some(&Value::Text("parentOf".into()))
    );
}

#[test]
fn minimal_ingredients_omit_optional_fields() {
    for (relationship, wire) in [
        (Relationship::ParentOf, "parentOf"),
        (Relationship::ComponentOf, "componentOf"),
        (Relationship::InputTo, "inputTo"),
    ] {
        let ingredient = Ingredient::new(relationship);
        let bytes = ingredient.to_cbor().unwrap();
        let value: Value = c2pa_cbor::from_slice(&bytes).unwrap();
        let map = value.as_map().expect("ingredient map");
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.get(&Value::Text("relationship".into())),
            Some(&Value::Text(wire.into()))
        );
        assert_eq!(Ingredient::from_cbor(&bytes).unwrap(), ingredient);
    }
}

#[test]
fn actions_reference_ingredients_as_hashed_uris() {
    let href = HashedUri::new(
        "self#jumbf=c2pa.assertions/c2pa.ingredient.v3",
        Some("sha256".into()),
        &[1; 32],
    );
    let mut actions = Actions::new();
    actions.add_action(Action::new(Action::OPENED).with_ingredients(vec![href.clone()]));
    let decoded = Actions::from_cbor(&actions.to_cbor().unwrap()).unwrap();
    assert_eq!(
        decoded.actions[0].parameters.as_ref().unwrap().ingredients,
        vec![href]
    );
}

#[test]
fn validation_results_use_status_map_wire_names() {
    let mut ingredient = Ingredient::new(Relationship::ComponentOf);
    ingredient.validation_results = Some(ValidationResults {
        active_manifest: Some(StatusCodes {
            failure: vec![ValidationStatus::new(
                "general.error",
                Some("self#jumbf=/c2pa/urn:c2pa:x".into()),
            )
            .with_explanation("bad")],
            ..StatusCodes::default()
        }),
    });
    let bytes = ingredient.to_cbor().unwrap();
    assert_eq!(Ingredient::from_cbor(&bytes).unwrap(), ingredient);
    let value: Value = c2pa_cbor::from_slice(&bytes).unwrap();
    let results = value.as_map().unwrap()[&Value::Text("validationResults".into())].clone();
    let codes = results.as_map().unwrap()[&Value::Text("activeManifest".into())].clone();
    let codes = codes.as_map().unwrap();
    // Empty lists are still written: the CDDL requires all three keys.
    for key in ["success", "informational", "failure"] {
        assert!(codes.contains_key(&Value::Text(key.into())), "{key}");
    }
    let status = codes[&Value::Text("failure".into())].as_array().unwrap()[0].clone();
    let status = status.as_map().unwrap();
    assert_eq!(status.len(), 3);
    assert_eq!(
        ValidationStatus::new("general.error", None).with_explanation(""),
        ValidationStatus::new("general.error", None)
    );
}
