#![deny(dead_code)]
#![deny(unsafe_code)]

mod certificate;
mod config;
mod credential;
mod decision;
mod dynamodb_ownership_store;
mod error;
mod event;
mod ownership;
mod request_log;
mod response;
mod route;
mod ssm_route_store;
mod user;

use std::time::{Duration, SystemTime, SystemTimeError};

use aws_config::{BehaviorVersion, SdkConfig};
use lambda_runtime::{service_fn, Diagnostic, Error, LambdaEvent};
use rustls_pki_types::CertificateDer;
use serde_json::value::RawValue;

use crate::certificate::CertificateVerifier;
use crate::config::Config;
use crate::credential::Credential;
use crate::decision::{decide, Decision};
use crate::dynamodb_ownership_store::DynamoDbOwnershipStore;
use crate::error::AuthorizerError;
use crate::event::Event;
use crate::ownership::OwnershipStore;
use crate::request_log::RequestLog;
use crate::response::Response;
use crate::route::RouteStore;
use crate::ssm_route_store::SsmRouteStore;
use crate::user::User;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let config: Config = Config::from_env()?;
    let verifier: CertificateVerifier = verifier(&config.authorities, config.intermediates)?;

    let aws: SdkConfig = aws_config::load_defaults(BehaviorVersion::latest()).await;
    let routes: SsmRouteStore = SsmRouteStore::new(aws_sdk_ssm::Client::new(&aws));
    let ownerships: DynamoDbOwnershipStore =
        DynamoDbOwnershipStore::new(aws_sdk_dynamodb::Client::new(&aws), config.ownership_table);

    lambda_runtime::run(service_fn(
        async |event: LambdaEvent<Box<RawValue>>| -> Result<Response, Diagnostic> {
            let request_id: String = event.context.request_id;
            let log: RequestLog = RequestLog::new(request_id.clone());

            respond(
                &verifier,
                &routes,
                &ownerships,
                &log,
                &event.payload,
                SystemTime::now(),
            )
            .await
            .map_err(|e: AuthorizerError| -> Diagnostic {
                log.error(e.reason());

                e.into_diagnostic(&request_id)
            })
        },
    ))
    .await
}

/// The verifier's own errors do not know where its certificates came from.
fn verifier(
    authorities: &[CertificateDer<'static>],
    intermediates: Vec<CertificateDer<'static>>,
) -> Result<CertificateVerifier, String> {
    CertificateVerifier::new(authorities, intermediates)
        .map_err(|e: String| -> String { format!("CA_PATHNAME or INTERMEDIATE_PATHS: {e}") })
}

async fn respond<R: RouteStore, O: OwnershipStore>(
    verifier: &CertificateVerifier,
    routes: &R,
    ownerships: &O,
    log: &RequestLog,
    payload: &RawValue,
    time: SystemTime,
) -> Result<Response, AuthorizerError> {
    let event: Event = Event::parse(payload)?;
    let (user, decision): (User, Decision) =
        authorize(verifier, routes, ownerships, &event, since_epoch(time)?).await?;

    if let Decision::Deny(reason) = &decision {
        log.info(&format!("denied: {reason}"));
    }

    Ok(Response::new(&user, &decision, &event.method_arn))
}

/// The credential is verified first, so an invalid one never reaches a store.
async fn authorize<R: RouteStore, O: OwnershipStore>(
    verifier: &CertificateVerifier,
    routes: &R,
    ownerships: &O,
    event: &Event,
    now: Duration,
) -> Result<(User, Decision), AuthorizerError> {
    let credential: Credential = Credential::from_event(event)?;
    let signed_text: String = credential.signed_text(
        &event.request_context.http_method,
        host(event)?,
        &event.path,
    );

    let user: User = verifier.verify(&credential, &signed_text, now)?;
    let decision: Decision = decide(routes, ownerships, event, &user).await?;

    Ok((user, decision))
}

/// A host with a `/` could hold part of a signed path, so that one signature covers another path.
fn host(event: &Event) -> Result<&str, AuthorizerError> {
    let host: &str = event
        .header("host")?
        .filter(|host: &&str| -> bool { !host.is_empty() })
        .ok_or_else(|| -> AuthorizerError {
            AuthorizerError::Unauthorized("there is no host".to_owned())
        })?;

    if host.contains('/') {
        return Err(AuthorizerError::Unauthorized(
            "the host contains a slash".to_owned(),
        ));
    }

    Ok(host)
}

fn since_epoch(time: SystemTime) -> Result<Duration, AuthorizerError> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_: SystemTimeError| -> AuthorizerError {
            AuthorizerError::Failed("the clock is before 1970".to_owned())
        })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rustls_pki_types::pem::PemObject;
    use serde_json::{json, Value};

    use super::*;
    use crate::route::RouteDefinition;

    const NOW: Duration = Duration::from_secs(1_893_456_100);
    const CREDENTIAL: &str = include_str!("../tests/fixtures/user-p521.txt");

    /// The parameter of `/items/{id}`.
    const NAME: &str = "arn:aws:ssm:eu-west-1:000000000000:parameter/api-gateway/abc123/routes/\
                        006055a4-552d-5951-86ee-d78044f10eec";

    /// Has one definition for every route, and records what it was asked.
    struct Routes {
        definition: &'static str,
        asked: Mutex<Vec<String>>,
    }

    impl Routes {
        fn new(definition: &'static str) -> Self {
            Self {
                definition,
                asked: Mutex::new(Vec::new()),
            }
        }

        fn asked(self) -> Vec<String> {
            self.asked.into_inner().unwrap()
        }
    }

    impl RouteStore for Routes {
        async fn find(&self, name: &str) -> Result<Option<RouteDefinition>, AuthorizerError> {
            self.asked.lock().unwrap().push(name.to_owned());

            RouteDefinition::parse(self.definition).map(Some)
        }
    }

    /// Nobody owns anything.
    struct NoOwnerships;

    impl OwnershipStore for NoOwnerships {
        async fn owns(&self, _: &str, _: &str) -> Result<bool, AuthorizerError> {
            Ok(false)
        }
    }

    fn certificate(pem: &[u8]) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem).unwrap()
    }

    fn test_verifier() -> CertificateVerifier {
        verifier(
            &[certificate(include_bytes!("../tests/fixtures/ca.crt"))],
            vec![certificate(include_bytes!(
                "../tests/fixtures/intermediate.crt"
            ))],
        )
        .unwrap()
    }

    /// The request that the fixture is signed for.
    fn signed_request() -> Value {
        json!({
            "methodArn": "arn:aws:execute-api:eu-west-1:000000000000:abc123/live/GET/items/1",
            "resource": "/items/{id}",
            "path": "/items/1",
            "headers": {"authorization": CREDENTIAL, "host": "api.example.com"},
            "pathParameters": {"id": "1"},
            "requestContext": {
                "accountId": "000000000000", "apiId": "abc123", "httpMethod": "GET"
            }
        })
    }

    async fn run(routes: &Routes, event: Value) -> Result<(User, Decision), AuthorizerError> {
        let event: Event = serde_json::from_value(event).unwrap();

        authorize(&test_verifier(), routes, &NoOwnerships, &event, NOW).await
    }

    async fn run_payload(
        definition: &'static str,
        payload: String,
        time: SystemTime,
    ) -> Result<Value, AuthorizerError> {
        respond(
            &test_verifier(),
            &Routes::new(definition),
            &NoOwnerships,
            &RequestLog::new("example-id".to_owned()),
            &RawValue::from_string(payload).unwrap(),
            time,
        )
        .await
        .map(|response: Response| -> Value { serde_json::to_value(response).unwrap() })
    }

    /// The caller gets a 401, and no store was asked anything.
    async fn assert_unauthorized(event: Value, expected: &str) {
        let routes: Routes = Routes::new("{}");
        let error: AuthorizerError = run(&routes, event).await.err().expect("it was accepted");

        assert_eq!(error.reason(), expected);
        assert_eq!(
            error.into_diagnostic("example-id").error_message,
            "Unauthorized"
        );
        assert!(routes.asked().is_empty());
    }

    #[tokio::test]
    async fn authorizes_a_signed_request() {
        let routes: Routes = Routes::new("{}");
        let (user, decision): (User, Decision) = run(&routes, signed_request()).await.unwrap();

        assert_eq!(user.id, "example-user");
        assert_eq!(decision, Decision::Allow);
        assert_eq!(routes.asked(), [NAME]);
    }

    #[tokio::test]
    async fn rejects_a_request_without_credentials() {
        let mut event: Value = signed_request();
        event["headers"] = json!({"host": "api.example.com"});

        assert_unauthorized(event, "there is no certificate").await;
    }

    #[tokio::test]
    async fn rejects_a_request_without_a_host() {
        for headers in [
            json!({ "authorization": CREDENTIAL }),
            json!({"authorization": CREDENTIAL, "host": ""}),
        ] {
            let mut event: Value = signed_request();
            event["headers"] = headers;

            assert_unauthorized(event, "there is no host").await;
        }
    }

    #[tokio::test]
    async fn rejects_a_repeated_authorization_or_host() {
        for (name, value, expected) in [
            (
                "Authorization",
                CREDENTIAL,
                "the header authorization occurs more than once",
            ),
            (
                "AUTHORIZATION",
                "",
                "the header authorization occurs more than once",
            ),
            (
                "Host",
                "api.example.com",
                "the header host occurs more than once",
            ),
            ("HOST", "", "the header host occurs more than once"),
        ] {
            let mut event: Value = signed_request();
            event["headers"][name] = json!(value);

            assert_unauthorized(event, expected).await;
        }
    }

    #[tokio::test]
    async fn allows_other_repeated_headers() {
        let mut event: Value = signed_request();
        event["headers"]["X-Example"] = json!("a");
        event["headers"]["x-example"] = json!("b");

        let (_, decision): (User, Decision) = run(&Routes::new("{}"), event).await.unwrap();

        assert_eq!(decision, Decision::Allow);
    }

    #[tokio::test]
    async fn rejects_a_host_with_a_slash() {
        for host in ["api.example.com/", "api.example.com_/items", "/"] {
            let mut event: Value = signed_request();
            event["headers"]["host"] = json!(host);

            assert_unauthorized(event, "the host contains a slash").await;
        }
    }

    #[tokio::test]
    async fn does_not_look_up_routes_for_invalid_credentials() {
        let mut host: Value = signed_request();
        host["headers"]["host"] = json!("other.example.com");
        let mut method: Value = signed_request();
        method["requestContext"]["httpMethod"] = json!("POST");
        let mut path: Value = signed_request();
        path["path"] = json!("/items/2");

        for event in [host, method, path] {
            assert_unauthorized(event, "the signature is not valid").await;
        }
    }

    #[tokio::test]
    async fn responds_with_a_policy() {
        for (definition, effect) in [("{}", "Allow"), (r#"{"oid":"Item|{id}"}"#, "Deny")] {
            let response: Value = run_payload(
                definition,
                signed_request().to_string(),
                SystemTime::UNIX_EPOCH + NOW,
            )
            .await
            .unwrap();

            assert_eq!(response["principalId"], "Account#example-user");
            assert_eq!(
                response["policyDocument"]["Statement"],
                json!([{
                    "Effect": effect,
                    "Action": ["execute-api:Invoke"],
                    "Resource": ["arn:aws:execute-api:eu-west-1:000000000000:abc123/live/GET/items/1"]
                }])
            );
        }
    }

    #[tokio::test]
    async fn fails_on_an_unreadable_event() {
        let result: Result<Value, AuthorizerError> =
            run_payload("{}", "{}".to_owned(), SystemTime::UNIX_EPOCH + NOW).await;

        assert!(
            matches!(result, Err(AuthorizerError::Failed(_))),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn fails_on_a_clock_before_the_epoch() {
        let result: Result<Value, AuthorizerError> = run_payload(
            "{}",
            signed_request().to_string(),
            SystemTime::UNIX_EPOCH - Duration::from_secs(1),
        )
        .await;

        assert!(
            matches!(result, Err(AuthorizerError::Failed(_))),
            "{result:?}"
        );
    }

    #[test]
    fn names_the_variables_of_an_unusable_certificate() {
        let result: Result<CertificateVerifier, String> =
            verifier(&[CertificateDer::from(b"example".to_vec())], Vec::new());

        assert_eq!(
            result.err().expect("it started"),
            "CA_PATHNAME or INTERMEDIATE_PATHS: CA certificate 1 cannot be used: TrailingData"
        );
    }
}
