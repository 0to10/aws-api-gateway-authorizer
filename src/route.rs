use std::collections::HashMap;
use std::future::Future;

use serde::{Deserialize, Deserializer};
use uuid::Uuid;

use crate::error::AuthorizerError;
use crate::event::Event;

/// What a route requires, as stored. Unknown fields are ignored, so that others can use them.
#[derive(Debug, Deserialize)]
pub struct RouteDefinition {
    #[serde(default, deserialize_with = "null_as_default")]
    pub auth_only: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub scopes: Vec<String>,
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

/// A field that is `null` counts as absent.
fn null_as_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    Option::deserialize(deserializer).map(Option::unwrap_or_default)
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

    #[test]
    fn parses_a_full_definition() {
        let route: RouteDefinition = RouteDefinition::parse(
            r#" {"auth_only":true,"scopes":["ROLE_AUTHENTICATED","OTHER"],
                "oid":"Item|{id}","permission":255}"#,
        )
        .unwrap();

        assert!(route.auth_only);
        assert_eq!(route.scopes, ["ROLE_AUTHENTICATED", "OTHER"]);
        assert_eq!(route.oid.as_deref(), Some("Item|{id}"));
        assert_eq!(route.permission, Some(255));
    }

    #[test]
    fn treats_absent_null_and_unknown_fields_as_absent() {
        for json in [
            "{}",
            r#"{"auth_only":null,"scopes":null,"oid":null,"permission":null}"#,
            r#"{"unknown":{"auth_only":true}}"#,
        ] {
            let route: RouteDefinition = RouteDefinition::parse(json).unwrap();

            assert!(!route.auth_only, "{json}");
            assert!(route.scopes.is_empty(), "{json}");
            assert_eq!(route.oid, None, "{json}");
            assert_eq!(route.permission, None, "{json}");
        }
    }

    #[test]
    fn fails_on_an_invalid_definition() {
        for json in [
            "",
            "[]",
            "[false,[],null,null]",
            "null",
            r#""text""#,
            "{} {}",
            r#"{"permission":256}"#,
            r#"{"permission":-1}"#,
            r#"{"auth_only":"true"}"#,
            r#"{"scopes":"ROLE_AUTHENTICATED"}"#,
            r#"{"oid":1}"#,
        ] {
            let result: Result<RouteDefinition, AuthorizerError> = RouteDefinition::parse(json);

            assert!(
                matches!(result, Err(AuthorizerError::Failed(_))),
                "{json}: {result:?}"
            );
        }
    }

    #[test]
    fn keeps_the_value_out_of_the_reason() {
        for json in [
            r#"{"permission":"some-secret-text"}"#,
            r#"["some-secret-text"]"#,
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
