use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

struct Unique;

impl<'de> DeserializeSeed<'de> for Unique {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Unique {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON with unique keys")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<Value, M::Error> {
        let mut object = serde_json::Map::new();
        while let Some(key) = m.next_key::<String>()? {
            match object.entry(key) {
                serde_json::map::Entry::Vacant(slot) => {
                    slot.insert(m.next_value_seed(Unique)?);
                }
                serde_json::map::Entry::Occupied(slot) => {
                    let name: String = slot.key().chars().take(64).collect();
                    return Err(M::Error::custom(format!("duplicate JSON field {name:?}")));
                }
            }
        }
        Ok(Value::Object(object))
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut s: S) -> Result<Value, S::Error> {
        let mut items = Vec::new();
        while let Some(item) = s.next_element_seed(Unique)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
}

pub fn parse(bytes: &[u8]) -> serde_json::Result<Value> {
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let value = Unique.deserialize(&mut d)?;
    d.end()?;
    Ok(value)
}

#[test]
fn keys_are_unique_by_decoded_name_per_object() {
    for data in [
        r#"{"op":"discover","\u006fp":"discover"}"#,
        r#"{"agents":{"a":{"expires":1,"expires":2}}}"#,
        r#"[{"id":0,"id":0}]"#,
        "{} {}",
    ] {
        assert!(parse(data.as_bytes()).is_err());
    }
    let data = br#"[{"id":18446744073709551615},{"id":-1,"extra":[1.5,true,null,"x"]}]"#;
    assert_eq!(
        parse(data).unwrap(),
        serde_json::from_slice::<Value>(data).unwrap()
    );
    assert!(parse(&[b'['; 1024]).is_err());
}
