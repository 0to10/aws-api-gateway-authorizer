use aws_sdk_ssm::error::{DisplayErrorContext, SdkError};
use aws_sdk_ssm::operation::get_parameter::builders::GetParameterInputBuilder;
use aws_sdk_ssm::operation::get_parameter::{
    GetParameterError, GetParameterInput, GetParameterOutput,
};
use aws_sdk_ssm::types::Parameter;
use aws_sdk_ssm::Client;

use crate::error::AuthorizerError;
use crate::route::{RouteDefinition, RouteStore};

/// Finds routes in SSM Parameter Store.
pub struct SsmRouteStore {
    client: Client,
}

impl SsmRouteStore {
    pub fn new(client: Client) -> Self {
        Self { client }
    }
}

impl RouteStore for SsmRouteStore {
    async fn find(&self, name: &str) -> Result<Option<RouteDefinition>, AuthorizerError> {
        route(name, request(name).send_with(&self.client).await)
    }
}

/// Without decryption, because a route is a plain `String`.
fn request(name: &str) -> GetParameterInputBuilder {
    GetParameterInput::builder().name(name)
}

/// Only a missing parameter means that there is no route. Anything else leaves that unknown.
fn route(
    name: &str,
    result: Result<GetParameterOutput, SdkError<GetParameterError>>,
) -> Result<Option<RouteDefinition>, AuthorizerError> {
    let output: GetParameterOutput = match result {
        Ok(output) => output,
        Err(e)
            if e.as_service_error()
                .is_some_and(GetParameterError::is_parameter_not_found) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(failed(name, &DisplayErrorContext(e).to_string())),
    };
    let value: &str = output
        .parameter()
        .and_then(Parameter::value)
        .ok_or_else(|| -> AuthorizerError { failed(name, "it has no value") })?;

    RouteDefinition::parse(value)
        .map(Some)
        .map_err(|e: AuthorizerError| -> AuthorizerError { failed(name, e.reason()) })
}

fn failed(name: &str, details: &str) -> AuthorizerError {
    AuthorizerError::Failed(format!("cannot read route {name}: {details}"))
}

#[cfg(test)]
mod tests {
    use aws_sdk_ssm::config::http::HttpResponse;
    use aws_sdk_ssm::error::ErrorMetadata;
    use aws_sdk_ssm::types::error::{ParameterNotFound, ParameterVersionNotFound};

    use super::*;

    const NAME: &str = "example-route";

    fn found(parameter: Parameter) -> Result<Option<RouteDefinition>, AuthorizerError> {
        route(
            NAME,
            Ok(GetParameterOutput::builder().parameter(parameter).build()),
        )
    }

    fn rejected(error: GetParameterError) -> SdkError<GetParameterError> {
        SdkError::service_error(error, HttpResponse::new(400.try_into().unwrap(), "".into()))
    }

    fn assert_failed(result: Result<Option<RouteDefinition>, AuthorizerError>, expected: &str) {
        match result {
            Err(AuthorizerError::Failed(reason)) => {
                assert!(reason.contains(expected), "{reason}");
                assert!(reason.contains(NAME), "{reason}");
            }
            other => panic!("not failed: {other:?}"),
        }
    }

    #[test]
    fn asks_for_the_name_without_decryption() {
        assert_eq!(
            request("example-route").build().unwrap(),
            GetParameterInput::builder()
                .name("example-route")
                .build()
                .unwrap()
        );
    }

    #[test]
    fn finds_a_route() {
        let definition: RouteDefinition = found(
            Parameter::builder()
                .value(r#"{"oid":"Item|{id}","permission":4}"#)
                .build(),
        )
        .unwrap()
        .unwrap();

        assert_eq!(definition.oid.as_deref(), Some("Item|{id}"));
        assert_eq!(definition.permission, Some(4));
    }

    #[test]
    fn reports_a_missing_parameter_as_no_route() {
        let error: GetParameterError =
            GetParameterError::ParameterNotFound(ParameterNotFound::builder().build());

        assert!(route(NAME, Err(rejected(error))).unwrap().is_none());
    }

    #[test]
    fn fails_on_any_other_error() {
        let denied: GetParameterError = GetParameterError::generic(
            ErrorMetadata::builder()
                .code("AccessDeniedException")
                .build(),
        );
        let no_version: GetParameterError = GetParameterError::ParameterVersionNotFound(
            ParameterVersionNotFound::builder().build(),
        );

        for (error, expected) in [
            (rejected(denied), "AccessDeniedException"),
            (rejected(no_version), "ParameterVersionNotFound"),
            (
                SdkError::timeout_error("example timeout"),
                "example timeout",
            ),
        ] {
            assert_failed(route(NAME, Err(error)), expected);
        }
    }

    #[test]
    fn fails_on_a_parameter_without_a_value() {
        assert_failed(found(Parameter::builder().build()), "no value");
        assert_failed(
            route(NAME, Ok(GetParameterOutput::builder().build())),
            "no value",
        );
    }

    #[test]
    fn fails_on_an_unreadable_definition() {
        assert_failed(
            found(Parameter::builder().value("example").build()),
            "the route definition is not an object",
        );
    }
}
