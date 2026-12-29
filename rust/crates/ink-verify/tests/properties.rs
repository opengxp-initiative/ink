//! Property tests on canonicalisation (plan Section 10.2): canonical text is a fixed point, independent of member
//! order and formatting, and numbers round-trip through the ECMAScript form.
use ink_verify::jcs::{canonical, format_f64};
use proptest::prelude::*;
use serde_json::{Map, Value};

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<f64>().prop_filter("finite", |f| f.is_finite()).prop_map(Value::from),
        "\\PC{0,12}".prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::vec(("\\PC{0,8}", inner), 0..6)
                .prop_map(|members| Value::Object(members.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

/// The same value with every object's members inserted in reverse order and printed with indentation.
fn reordered(value: &Value) -> String {
    fn walk(value: &Value) -> Value {
        match value {
            Value::Array(items) => Value::Array(items.iter().map(walk).collect()),
            Value::Object(map) => Value::Object(map.iter().rev().map(|(k, v)| (k.clone(), walk(v))).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string_pretty(&walk(value)).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// @req INK-FR-01
    #[test]
    fn canonical_text_is_a_fixed_point_and_ignores_order_and_whitespace(value in json_value()) {
        let text = canonical(&value);
        let reparsed: Value = serde_json::from_str(&text).unwrap();
        prop_assert_eq!(canonical(&reparsed), text.clone());
        let pretty: Value = serde_json::from_str(&reordered(&value)).unwrap();
        prop_assert_eq!(canonical(&pretty), text);
    }

    /// @req INK-FR-01
    #[test]
    fn ecmascript_number_text_round_trips_to_the_same_double(bits in any::<u64>()) {
        let value = f64::from_bits(bits);
        prop_assume!(value.is_finite());
        let text = format_f64(value);
        let back: f64 = text.parse().unwrap();
        prop_assert!(back == value || (value == 0.0 && back == 0.0), "{} -> {}", value, text);
    }
}
