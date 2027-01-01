use crate::error::AuthorizerError;
use crate::event::Event;
use crate::ownership::OwnershipStore;
use crate::route::{fill_placeholders, parameter_name, RouteDefinition, RouteStore};
use crate::user::User;

/// The only scope there is a source for: every user with a valid credential has it.
const AUTHENTICATED_SCOPE: &str = "ROLE_AUTHENTICATED";

/// An owner has every permission, and this one every user has.
const NO_PERMISSION: u8 = 0;

#[derive(Debug, PartialEq)]
pub enum Decision {
    Allow,
    /// The reason is for the log only.
    Deny(String),
}

/// An unknown route is denied, but a route without requirements is open to every valid user.
/// Every scope of a route is required.
pub async fn decide<R: RouteStore, O: OwnershipStore>(
    routes: &R,
    ownerships: &O,
    event: &Event,
    user: &User,
) -> Result<Decision, AuthorizerError> {
    let name: String = parameter_name(event)?;
    let Some(route): Option<RouteDefinition> = routes.find(&name).await? else {
        return Ok(deny(format!("there is no route {name}")));
    };

    if route.auth_only {
        return Ok(Decision::Allow);
    }

    if !route
        .scopes
        .iter()
        .all(|scope: &String| -> bool { scope == AUTHENTICATED_SCOPE })
    {
        return Ok(deny("a scope of the route is not granted"));
    }

    let Some(template): Option<String> = route.oid else {
        return Ok(match route.permission {
            None | Some(NO_PERMISSION) => Decision::Allow,
            Some(_) => deny("the route has a permission but no object"),
        });
    };

    if route.permission == Some(NO_PERMISSION) {
        return Ok(Decision::Allow);
    }

    let object: String = fill_placeholders(&template, &event.path_parameters);

    if ownerships.owns(&user.principal(), &object).await? {
        Ok(Decision::Allow)
    } else {
        Ok(deny("the user does not own the object"))
    }
}

fn deny(reason: impl Into<String>) -> Decision {
    Decision::Deny(reason.into())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::json;

    use super::*;

    /// The parameter of `/items/{id}`.
    const NAME: &str = "arn:aws:ssm:eu-west-1:000000000000:parameter/api-gateway/abc123/routes/\
                        006055a4-552d-5951-86ee-d78044f10eec";
    const PRINCIPAL: &str = "Account#example-user";

    /// Holds the definition of one route, or fails.
    struct Routes {
        definition: Option<&'static str>,
        fails: bool,
    }

    impl RouteStore for Routes {
        async fn find(&self, name: &str) -> Result<Option<RouteDefinition>, AuthorizerError> {
            if self.fails {
                return Err(AuthorizerError::Failed("no routes".to_owned()));
            }

            self.definition
                .filter(|_: &&str| -> bool { name == NAME })
                .map(RouteDefinition::parse)
                .transpose()
        }
    }

    /// Holds at most one object of the user, and records what it was asked.
    #[derive(Default)]
    struct Ownerships {
        owned: Option<&'static str>,
        fails: bool,
        asked: Mutex<Vec<(String, String)>>,
    }

    impl OwnershipStore for Ownerships {
        async fn owns(&self, principal: &str, object: &str) -> Result<bool, AuthorizerError> {
            self.asked
                .lock()
                .unwrap()
                .push((principal.to_owned(), object.to_owned()));

            if self.fails {
                return Err(AuthorizerError::Failed("no ownerships".to_owned()));
            }

            Ok(principal == PRINCIPAL && self.owned == Some(object))
        }
    }

    fn event() -> Event {
        serde_json::from_value(json!({
            "methodArn": "arn:aws:execute-api:eu-west-1:000000000000:abc123/live/GET/items/1",
            "resource": "/items/{id}",
            "path": "/items/1",
            "pathParameters": {"id": "1"},
            "requestContext": {
                "accountId": "000000000000", "apiId": "abc123", "httpMethod": "GET"
            }
        }))
        .unwrap()
    }

    async fn run(routes: &Routes, ownerships: &Ownerships) -> Result<Decision, AuthorizerError> {
        let user: User = User {
            id: "example-user".to_owned(),
        };

        decide(routes, ownerships, &event(), &user).await
    }

    /// The decision for a route, and what the ownership store was asked for it.
    async fn decided(
        definition: Option<&'static str>,
        owned: Option<&'static str>,
    ) -> (Decision, Vec<(String, String)>) {
        let routes: Routes = Routes {
            definition,
            fails: false,
        };
        let ownerships: Ownerships = Ownerships {
            owned,
            ..Ownerships::default()
        };
        let decision: Decision = run(&routes, &ownerships).await.unwrap();

        (decision, ownerships.asked.into_inner().unwrap())
    }

    fn asked(object: &str) -> Vec<(String, String)> {
        vec![(PRINCIPAL.to_owned(), object.to_owned())]
    }

    async fn assert_allows(definition: &'static str, owned: Option<&'static str>) {
        let (decision, _): (Decision, _) = decided(Some(definition), owned).await;

        assert_eq!(decision, Decision::Allow, "{definition}");
    }

    async fn assert_denies(definition: &'static str, owned: Option<&'static str>) {
        let (decision, _): (Decision, _) = decided(Some(definition), owned).await;

        assert!(
            matches!(decision, Decision::Deny(_)),
            "{definition}: {decision:?}"
        );
    }

    #[tokio::test]
    async fn denies_an_unknown_route() {
        let (decision, asked): (Decision, _) = decided(None, Some("Item|1")).await;

        assert_eq!(
            decision,
            Decision::Deny(format!("there is no route {NAME}"))
        );
        assert!(asked.is_empty());
    }

    #[tokio::test]
    async fn allows_auth_only() {
        let definition: &str = r#"{"auth_only":true,"scopes":["OTHER"],"oid":"Item|{id}"}"#;
        let (decision, asked): (Decision, _) = decided(Some(definition), None).await;

        assert_eq!(decision, Decision::Allow);
        assert!(asked.is_empty());
    }

    #[tokio::test]
    async fn allows_a_route_without_requirements() {
        assert_allows("{}", None).await;
    }

    #[tokio::test]
    async fn allows_the_authenticated_scope() {
        assert_allows(r#"{"scopes":["ROLE_AUTHENTICATED"]}"#, None).await;
    }

    #[tokio::test]
    async fn denies_any_other_scope() {
        for definition in [
            r#"{"scopes":["OTHER"],"oid":"Item|{id}"}"#,
            r#"{"scopes":["ROLE_AUTHENTICATED","OTHER"],"oid":"Item|{id}"}"#,
            r#"{"scopes":["OTHER","ROLE_AUTHENTICATED"],"auth_only":false}"#,
            r#"{"scopes":["OTHER"],"permission":0}"#,
        ] {
            assert_denies(definition, Some("Item|1")).await;
        }
    }

    #[tokio::test]
    async fn compares_scopes_exactly() {
        for definition in [
            r#"{"scopes":["role_authenticated"]}"#,
            r#"{"scopes":["ROLE_AUTHENTICATED_X"]}"#,
            r#"{"scopes":["ROLE_AUTHENTICATED "]}"#,
            r#"{"scopes":[""]}"#,
        ] {
            assert_denies(definition, None).await;
        }
    }

    #[tokio::test]
    async fn checks_ownership_after_scopes() {
        assert_denies(
            r#"{"scopes":["ROLE_AUTHENTICATED"],"oid":"Item|{id}"}"#,
            None,
        )
        .await;
    }

    #[tokio::test]
    async fn allows_an_owner() {
        for definition in [
            r#"{"oid":"Item|{id}"}"#,
            r#"{"oid":"Item|{id}","permission":255}"#,
        ] {
            let (decision, store): (Decision, _) = decided(Some(definition), Some("Item|1")).await;

            assert_eq!(decision, Decision::Allow, "{definition}");
            assert_eq!(store, asked("Item|1"), "{definition}");
        }
    }

    #[tokio::test]
    async fn denies_anyone_else() {
        for definition in [
            r#"{"oid":"Item|{id}"}"#,
            r#"{"oid":"Item|{id}","permission":1}"#,
        ] {
            let (decision, _): (Decision, _) = decided(Some(definition), Some("Item|2")).await;

            assert_eq!(
                decision,
                Decision::Deny("the user does not own the object".to_owned()),
                "{definition}"
            );
        }
    }

    #[tokio::test]
    async fn grants_permission_zero() {
        let definition: &str = r#"{"oid":"Item|{id}","permission":0}"#;
        let (decision, asked): (Decision, _) = decided(Some(definition), None).await;

        assert_eq!(decision, Decision::Allow);
        assert!(asked.is_empty());
    }

    #[tokio::test]
    async fn denies_a_permission_without_an_object() {
        for definition in [r#"{"permission":1}"#, r#"{"permission":255}"#] {
            assert_denies(definition, Some("Item|1")).await;
        }
    }

    #[tokio::test]
    async fn allows_permission_zero_without_an_object() {
        assert_allows(r#"{"permission":0}"#, None).await;
    }

    #[tokio::test]
    async fn denies_an_unfilled_placeholder() {
        let (decision, store): (Decision, _) =
            decided(Some(r#"{"oid":"Item|{other}"}"#), Some("Item|1")).await;

        assert!(matches!(decision, Decision::Deny(_)), "{decision:?}");
        assert_eq!(store, asked("Item|{other}"));
    }

    #[tokio::test]
    async fn passes_on_a_failing_store() {
        for (routes_fail, ownerships_fail) in [(true, false), (false, true)] {
            let routes: Routes = Routes {
                definition: Some(r#"{"oid":"Item|{id}"}"#),
                fails: routes_fail,
            };
            let ownerships: Ownerships = Ownerships {
                owned: Some("Item|1"),
                fails: ownerships_fail,
                ..Ownerships::default()
            };

            let result: Result<Decision, AuthorizerError> = run(&routes, &ownerships).await;

            assert!(
                matches!(result, Err(AuthorizerError::Failed(_))),
                "{result:?}"
            );
        }
    }
}
