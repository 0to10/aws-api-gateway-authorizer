use std::collections::HashMap;
use std::fmt::{Formatter, Result as FmtResult};
use std::future::Future;

use serde::de::value::{MapAccessDeserializer, SeqAccessDeserializer};
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use uuid::Uuid;

use crate::error::AuthorizerError;
use crate::event::Event;

/// What a route requires, as stored. An unknown option is refused, because it can be a misspelled
/// requirement.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteDefinition {
    #[serde(default, deserialize_with = "null_as_default")]
    pub scopes: Scopes,
    pub oid: Option<String>,
    pub permission: Option<u8>,
}

impl RouteDefinition {
    pub fn parse(json: &str) -> Result<Self, AuthorizerError> {
        // A derived struct would also accept an array, listing the values without their names.
        if !json.trim_ascii_start().starts_with('{') {
            return Err(failed("the route definition is not an object"));
        }

        // The parser's own error can quote the definition, so it is dropped.
        serde_json::from_str(json)
            .map_err(|_: serde_json::Error| failed("the route definition is not valid"))
    }
}

/// The scopes a user must have, all of them.
#[derive(Debug)]
pub enum Scopes {
    EveryMethod(Vec<String>),
    PerMethod(MethodScopes),
}

impl Scopes {
    /// `None` when the route has no scopes for the method, which is not the same as needing none.
    pub fn of(&self, method: &str) -> Option<&[String]> {
        match self {
            Self::EveryMethod(scopes) => Some(scopes),
            Self::PerMethod(scopes) => scopes.of(method),
        }
    }
}

impl Default for Scopes {
    fn default() -> Self {
        Self::EveryMethod(Vec::new())
    }
}

/// Written out, because a derived choice would also accept an array of arrays as the methods.
impl<'de> Deserialize<'de> for Scopes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ScopesVisitor;

        impl<'de> Visitor<'de> for ScopesVisitor {
            type Value = Scopes;

            fn expecting(&self, formatter: &mut Formatter) -> FmtResult {
                formatter.write_str("an array of scopes, or an object with one per method")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, scopes: A) -> Result<Scopes, A::Error> {
                Vec::deserialize(SeqAccessDeserializer::new(scopes)).map(Scopes::EveryMethod)
            }

            fn visit_map<A: MapAccess<'de>>(self, methods: A) -> Result<Scopes, A::Error> {
                MethodScopes::deserialize(MapAccessDeserializer::new(methods))
                    .map(Scopes::PerMethod)
            }
        }

        deserializer.deserialize_any(ScopesVisitor)
    }
}

/// A struct rather than a map, which would accept unknown methods and let the last of two equal
/// keys win.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "UPPERCASE")]
pub struct MethodScopes {
    #[serde(default, deserialize_with = "not_null")]
    get: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    head: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    post: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    put: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    patch: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    delete: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    options: Option<Vec<String>>,
    #[serde(default, deserialize_with = "not_null")]
    any: Option<Vec<String>>,
}

impl MethodScopes {
    /// The entry of the method replaces that of `ANY`; they are never combined. `ANY` stands for the
    /// methods listed here, so `get` cannot get around the entry of `GET`.
    fn of(&self, method: &str) -> Option<&[String]> {
        let entry: &Option<Vec<String>> = match method {
            "GET" => &self.get,
            "HEAD" => &self.head,
            "POST" => &self.post,
            "PUT" => &self.put,
            "PATCH" => &self.patch,
            "DELETE" => &self.delete,
            "OPTIONS" => &self.options,
            _ => return None,
        };

        entry.as_deref().or(self.any.as_deref())
    }
}

pub trait RouteStore: Send + Sync {
    /// `None` when the route does not exist; an error when that is not known.
    fn find(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<RouteDefinition>, AuthorizerError>> + Send;
}

/// The SSM parameter of the requested route.
pub fn parameter_name(event: &Event) -> Result<String, AuthorizerError> {
    // The catch-all stands for every path, so each path has its own definition.
    let route: &str = if event.resource == "/{proxy+}" {
        &event.path
    } else {
        &event.resource
    };

    // A UUID has only characters that Parameter Store allows in a name.
    Ok(format!(
        "arn:aws:ssm:{}:{}:parameter/api-gateway/{}/routes/{}",
        event.region()?,
        event.request_context.account_id,
        event.request_context.api_id,
        Uuid::new_v5(&Uuid::NAMESPACE_URL, route.as_bytes())
    ))
}

/// Replaces each `{name}` that has a value. The values come from the caller, so they are never
/// scanned for placeholders themselves.
pub fn fill_placeholders(template: &str, values: &HashMap<String, String>) -> String {
    let mut filled: String = String::new();
    let mut rest: &str = template;

    while let Some((before, opened)) = rest.split_once('{') {
        let Some((name, after)): Option<(&str, &str)> = opened.split_once('}') else {
            break;
        };

        filled.push_str(before);
        match values.get(name) {
            Some(value) => filled.push_str(value),
            None => {
                filled.push('{');
                filled.push_str(name);
                filled.push('}');
            }
        }
        rest = after;
    }
    filled.push_str(rest);

    filled
}

/// An option that is `null` counts as absent.
fn null_as_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    Option::deserialize(deserializer).map(Option::unwrap_or_default)
}

/// A method that is `null` is refused: as an absent one, it would fall back to `ANY`.
fn not_null<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(deserializer).map(Some)
}

fn failed(reason: &'static str) -> AuthorizerError {
    AuthorizerError::Failed(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const PREFIX: &str = "arn:aws:ssm:eu-west-1:000000000000:parameter/api-gateway/abc123/routes/";

    fn event(resource: &str, path: &str) -> Event {
        serde_json::from_value(json!({
            "methodArn": "arn:aws:execute-api:eu-west-1:000000000000:abc123/live/GET/items",
            "resource": resource,
            "path": path,
            "requestContext": {
                "accountId": "000000000000", "apiId": "abc123", "httpMethod": "GET"
            }
        }))
        .unwrap()
    }

    fn values(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value): &(&str, &str)| -> (String, String) {
                ((*key).to_owned(), (*value).to_owned())
            })
            .collect()
    }

    fn name(resource: &str, path: &str) -> String {
        parameter_name(&event(resource, path)).unwrap()
    }

    fn assert_fails(definitions: &[&str]) {
        for json in definitions {
            let result: Result<RouteDefinition, AuthorizerError> = RouteDefinition::parse(json);

            assert!(
                matches!(result, Err(AuthorizerError::Failed(_))),
                "{json}: {result:?}"
            );
        }
    }

    #[test]
    fn parses_a_full_definition() {
        let route: RouteDefinition = RouteDefinition::parse(
            r#" {"scopes":["ROLE_AUTHENTICATED","OTHER"],
                "oid":"Item|{id}","permission":255}"#,
        )
        .unwrap();

        assert_eq!(
            route.scopes.of("GET").unwrap(),
            ["ROLE_AUTHENTICATED", "OTHER"]
        );
        assert_eq!(route.oid.as_deref(), Some("Item|{id}"));
        assert_eq!(route.permission, Some(255));
    }

    #[test]
    fn treats_absent_and_null_options_as_absent() {
        for json in ["{}", r#"{"scopes":null,"oid":null,"permission":null}"#] {
            let route: RouteDefinition = RouteDefinition::parse(json).unwrap();

            assert_eq!(route.oid, None, "{json}");
            assert_eq!(route.permission, None, "{json}");
        }
    }

    #[test]
    fn treats_absent_null_and_empty_scopes_as_the_default() {
        for json in ["{}", r#"{"scopes":null}"#, r#"{"scopes":[]}"#] {
            let route: RouteDefinition = RouteDefinition::parse(json).unwrap();

            assert_eq!(route.scopes.of("GET"), Some([].as_slice()), "{json}");
        }
    }

    #[test]
    fn reads_scopes_per_method() {
        let route: RouteDefinition = RouteDefinition::parse(
            r#"{"scopes":{"GET":["A"],"HEAD":["B"],"POST":["C"],"PUT":["D"],"PATCH":["E"],
                "DELETE":["F"],"OPTIONS":["G","H"],"ANY":["I"]}}"#,
        )
        .unwrap();

        for (method, expected) in [
            ("GET", ["A"].as_slice()),
            ("HEAD", &["B"]),
            ("POST", &["C"]),
            ("PUT", &["D"]),
            ("PATCH", &["E"]),
            ("DELETE", &["F"]),
            ("OPTIONS", &["G", "H"]),
        ] {
            assert_eq!(route.scopes.of(method).unwrap(), expected, "{method}");
        }
        for method in ["get", "TRACE", "ANY", ""] {
            assert_eq!(route.scopes.of(method), None, "{method}");
        }
    }

    #[test]
    fn fails_on_an_invalid_definition() {
        assert_fails(&[
            "",
            "[]",
            "[[],null,null]",
            "null",
            r#""text""#,
            "{} {}",
            r#"{"permission":256}"#,
            r#"{"permission":-1}"#,
            r#"{"scopes":"ROLE_AUTHENTICATED"}"#,
            r#"{"scopes":false}"#,
            r#"{"scopes":[null]}"#,
            r#"{"scopes":[["ROLE_ADMIN"]]}"#,
            r#"{"scopes":[[],[],[],[],[],[],[],[]]}"#,
            r#"{"oid":1}"#,
        ]);
    }

    #[test]
    fn fails_on_an_unknown_option() {
        assert_fails(&[
            r#"{"auth_only":true}"#,
            r#"{"auth_only":null}"#,
            r#"{"scope":["ROLE_ADMIN"]}"#,
            r#"{"Oid":"Item|{id}"}"#,
            r#"{"path":"/items/{id}"}"#,
        ]);
    }

    #[test]
    fn fails_on_an_unknown_method() {
        assert_fails(&[
            r#"{"scopes":{"get":["ROLE_ADMIN"]}}"#,
            r#"{"scopes":{"GET":[],"TRACE":[]}}"#,
            r#"{"scopes":{"":[]}}"#,
            r#"{"scopes":{"any":[]}}"#,
        ]);
    }

    #[test]
    fn fails_on_a_repeated_key() {
        assert_fails(&[
            r#"{"scopes":["ROLE_ADMIN"],"scopes":[]}"#,
            r#"{"scopes":["ROLE_ADMIN"],"scopes":null}"#,
            r#"{"oid":"Item|{id}","oid":null}"#,
            r#"{"scopes":{"GET":["ROLE_ADMIN"],"GET":[]}}"#,
            r#"{"scopes":{"ANY":["ROLE_ADMIN"],"ANY":[]}}"#,
        ]);
    }

    #[test]
    fn fails_on_a_method_without_an_array() {
        assert_fails(&[
            r#"{"scopes":{"GET":null}}"#,
            r#"{"scopes":{"GET":null,"ANY":[]}}"#,
            r#"{"scopes":{"ANY":null}}"#,
            r#"{"scopes":{"GET":"ROLE_ADMIN"}}"#,
            r#"{"scopes":{"GET":{}}}"#,
            r#"{"scopes":{"GET":[null]}}"#,
        ]);
    }

    #[test]
    fn keeps_the_value_out_of_the_reason() {
        for json in [
            r#"{"permission":"some-secret-text"}"#,
            r#"["some-secret-text"]"#,
            r#"{"some-secret-text":1}"#,
            r#"{"scopes":{"some-secret-text":[]}}"#,
        ] {
            let error: AuthorizerError = RouteDefinition::parse(json).unwrap_err();

            assert!(
                !error.reason().contains("some-secret-text"),
                "{}",
                error.reason()
            );
        }
    }

    #[test]
    fn names_the_parameter_after_the_resource() {
        assert_eq!(
            name("/items/{id}", "/items/7"),
            format!("{PREFIX}006055a4-552d-5951-86ee-d78044f10eec")
        );
    }

    #[test]
    fn names_the_parameter_of_a_catch_all_after_the_path() {
        assert_eq!(
            name("/{proxy+}", "/files/a.txt"),
            format!("{PREFIX}2226426b-44fa-5248-8c5e-579dac3b17d6")
        );
        // Only the catch-all of the whole API goes by its path.
        assert_eq!(
            name("/files/{proxy+}", "/files/a.txt"),
            format!("{PREFIX}0fcc050d-c481-56b1-aa20-07319dc3f28f")
        );
    }

    #[test]
    fn fills_in_placeholders() {
        let values: HashMap<String, String> = values(&[("id", "1"), ("part", "a")]);

        assert_eq!(fill_placeholders("Item|{id}|{part}", &values), "Item|1|a");
    }

    #[test]
    fn keeps_unknown_placeholders() {
        let values: HashMap<String, String> = values(&[("id", "1")]);

        for (template, expected) in [
            ("Item|{other}", "Item|{other}"),
            ("Item|{other}|{id}", "Item|{other}|1"),
            ("Item|{id", "Item|{id"),
            ("Item|{id}|{", "Item|1|{"),
            ("Item|id}", "Item|id}"),
        ] {
            assert_eq!(fill_placeholders(template, &values), expected);
        }
    }

    #[test]
    fn does_not_fill_in_values_twice() {
        let values: HashMap<String, String> = values(&[("id", "{part}"), ("part", "a")]);

        assert_eq!(fill_placeholders("Item|{id}", &values), "Item|{part}");
    }
}
