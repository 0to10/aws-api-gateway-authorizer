use std::collections::HashMap;

use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

use crate::error::AuthorizerError;

/// The fields needed from an API Gateway REST "REQUEST" authorizer event.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub method_arn: String,
    pub resource: String,
    pub path: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub headers: HashMap<String, String>,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub query_string_parameters: HashMap<String, String>,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub path_parameters: HashMap<String, String>,
    pub request_context: RequestContext,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestContext {
    pub account_id: String,
    pub api_id: String,
    pub http_method: String,
}

impl Event {
    /// Parsed here rather than by the runtime, whose error would not be one of ours.
    pub fn parse(payload: &RawValue) -> Result<Self, AuthorizerError> {
        serde_json::from_str(payload.get()).map_err(|e: serde_json::Error| -> AuthorizerError {
            // The error's own text can quote values from the event, which must not be logged.
            AuthorizerError::Failed(format!(
                "cannot parse the event: {:?} error at line {} column {}",
                e.classify(),
                e.line(),
                e.column()
            ))
        })
    }

    /// Header names are case-insensitive, and API Gateway passes them on as the client sent them.
    /// One that occurs in several casings is refused, because the backend could read another one.
    pub fn header(&self, name: &str) -> Result<Option<&str>, AuthorizerError> {
        let mut values = self
            .headers
            .iter()
            .filter(|(key, _): &(&String, &String)| -> bool { key.eq_ignore_ascii_case(name) })
            .map(|(_, value): (&String, &String)| -> &str { value });
        let first: Option<&str> = values.next();

        if values.next().is_some() {
            return Err(AuthorizerError::Unauthorized(format!(
                "the header {name} occurs more than once"
            )));
        }

        Ok(first)
    }

    pub fn region(&self) -> Result<&str, AuthorizerError> {
        self.method_arn
            .split(':')
            .nth(3)
            .filter(|region: &&str| -> bool { !region.is_empty() })
            .ok_or_else(|| -> AuthorizerError {
                AuthorizerError::Failed("the method ARN has no region".to_owned())
            })
    }
}

/// API Gateway sends `null`, not `{}`, for a request without headers or parameters.
fn null_as_empty<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<HashMap<String, String>, D::Error> {
    Option::deserialize(deserializer).map(Option::unwrap_or_default)
}

#[cfg(test)]
mod tests {
    use lambda_runtime::Diagnostic;

    use super::*;

    const EVENT: &str = r#"{
        "type": "REQUEST",
        "methodArn": "arn:aws:execute-api:eu-west-1:000000000000:abc123/live/GET/items",
        "resource": "/items/{id}",
        "path": "/items/7",
        "headers": {"AUTHORIZATION": "example"},
        "queryStringParameters": {"page": "2"},
        "pathParameters": {"id": "7"},
        "requestContext": {"accountId": "000000000000", "apiId": "abc123", "httpMethod": "GET"}
    }"#;

    fn parse(payload: &str) -> Result<Event, AuthorizerError> {
        let payload: Box<RawValue> = RawValue::from_string(payload.to_owned()).unwrap();

        Event::parse(&payload)
    }

    fn assert_failed(error: AuthorizerError) {
        assert!(matches!(error, AuthorizerError::Failed(_)), "{error:?}");
    }

    #[test]
    fn parses_an_event() {
        let event: Event = parse(EVENT).unwrap();

        assert_eq!(
            event.method_arn,
            "arn:aws:execute-api:eu-west-1:000000000000:abc123/live/GET/items"
        );
        assert_eq!(event.resource, "/items/{id}");
        assert_eq!(event.path, "/items/7");
        assert_eq!(event.headers["AUTHORIZATION"], "example");
        assert_eq!(event.query_string_parameters["page"], "2");
        assert_eq!(event.path_parameters["id"], "7");
        assert_eq!(event.request_context.account_id, "000000000000");
        assert_eq!(event.request_context.api_id, "abc123");
        assert_eq!(event.request_context.http_method, "GET");
    }

    #[test]
    fn treats_null_maps_as_empty() {
        let context: &str = r#""requestContext":{"accountId":"a","apiId":"b","httpMethod":"GET"}"#;
        let null: String = format!(
            r#"{{"methodArn":"arn","resource":"/","path":"/","headers":null,
                "queryStringParameters":null,"pathParameters":null,{context}}}"#
        );
        let absent: String =
            format!(r#"{{"methodArn":"arn","resource":"/","path":"/",{context}}}"#);

        for payload in [null, absent] {
            let event: Event = parse(&payload).unwrap();

            assert!(event.headers.is_empty());
            assert!(event.query_string_parameters.is_empty());
            assert!(event.path_parameters.is_empty());
        }
    }

    #[test]
    fn finds_a_header_in_any_case() {
        let event: Event = parse(EVENT).unwrap();

        assert_eq!(event.header("authorization").unwrap(), Some("example"));
        assert_eq!(event.header("x-missing").unwrap(), None);
    }

    #[test]
    fn refuses_a_header_in_two_casings() {
        let mut event: Event = parse(EVENT).unwrap();
        event
            .headers
            .insert("Authorization".to_owned(), "example".to_owned());

        assert!(matches!(
            event.header("authorization"),
            Err(AuthorizerError::Unauthorized(_))
        ));
        assert_eq!(event.header("x-missing").unwrap(), None);
    }

    #[test]
    fn reads_the_region_from_the_method_arn() {
        let event: Event = parse(EVENT).unwrap();

        assert_eq!(event.region().unwrap(), "eu-west-1");
    }

    #[test]
    fn fails_without_a_region() {
        for method_arn in ["arn", "arn:aws:execute-api::000000000000:abc123"] {
            let mut event: Event = parse(EVENT).unwrap();
            event.method_arn = method_arn.to_owned();

            assert_failed(event.region().unwrap_err());
        }
    }

    #[test]
    fn fails_when_a_field_is_missing() {
        let payload: String = EVENT.replace(r#""path": "/items/7","#, "");

        assert_failed(parse(&payload).err().unwrap());
    }

    #[test]
    fn describes_a_parse_failure_without_quoting_the_event() {
        let payload: String = EVENT.replace(r#"{"id": "7"}"#, r#""example-secret""#);
        let error: AuthorizerError = parse(&payload).err().unwrap();

        assert!(
            !error.reason().contains("example-secret"),
            "{}",
            error.reason()
        );
        assert!(error.reason().contains("line "), "{}", error.reason());

        let diagnostic: Diagnostic = error.into_diagnostic("example-id");
        assert!(!diagnostic.error_message.contains("example-secret"));
    }
}
