use serde::Serialize;

use crate::decision::Decision;
use crate::user::User;

/// What API Gateway expects of an authorizer: an IAM policy, and values for the backend.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    principal_id: String,
    policy_document: PolicyDocument,
    context: Context,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct PolicyDocument {
    version: &'static str,
    statement: [Statement; 1],
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Statement {
    effect: &'static str,
    action: [&'static str; 1],
    resource: [String; 1],
}

/// Both hold the user ID; backends read either name.
#[derive(Serialize)]
struct Context {
    #[serde(rename = "identityId")]
    identity_id: String,
    security_identity: String,
}

impl Response {
    /// The policy covers this one request, because the answer is not cached.
    pub fn new(user: &User, decision: &Decision, method_arn: &str) -> Self {
        let effect: &'static str = match decision {
            Decision::Allow => "Allow",
            Decision::Deny(_) => "Deny",
        };

        Self {
            principal_id: user.principal(),
            policy_document: PolicyDocument {
                version: "2012-10-17",
                statement: [Statement {
                    effect,
                    action: ["execute-api:Invoke"],
                    resource: [method_arn.to_owned()],
                }],
            },
            context: Context {
                identity_id: user.id.clone(),
                security_identity: user.id.clone(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const METHOD_ARN: &str = "arn:aws:execute-api:eu-west-1:000000000000:abc123/live/GET/items/1";

    fn response(decision: &Decision) -> Value {
        let user: User = User {
            id: "example-user".to_owned(),
        };

        serde_json::to_value(Response::new(&user, decision, METHOD_ARN)).unwrap()
    }

    #[test]
    fn allows_only_the_method_arn() {
        assert_eq!(
            response(&Decision::Allow),
            json!({
                "principalId": "Account#example-user",
                "policyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": ["execute-api:Invoke"],
                        "Resource": ["arn:aws:execute-api:eu-west-1:000000000000:abc123/live/GET/items/1"]
                    }]
                },
                "context": {"identityId": "example-user", "security_identity": "example-user"}
            })
        );
    }

    /// The reason is for the log, so it is nowhere in the response.
    #[test]
    fn denies_only_the_method_arn() {
        assert_eq!(
            response(&Decision::Deny("example reason".to_owned())),
            json!({
                "principalId": "Account#example-user",
                "policyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Deny",
                        "Action": ["execute-api:Invoke"],
                        "Resource": ["arn:aws:execute-api:eu-west-1:000000000000:abc123/live/GET/items/1"]
                    }]
                },
                "context": {"identityId": "example-user", "security_identity": "example-user"}
            })
        );
    }
}
