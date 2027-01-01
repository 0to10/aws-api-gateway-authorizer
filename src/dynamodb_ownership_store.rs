use aws_sdk_dynamodb::error::{DisplayErrorContext, SdkError};
use aws_sdk_dynamodb::operation::query::builders::QueryInputBuilder;
use aws_sdk_dynamodb::operation::query::{QueryError, QueryInput, QueryOutput};
use aws_sdk_dynamodb::types::AttributeValue;
use aws_sdk_dynamodb::Client;

use crate::config::OwnershipTable;
use crate::error::AuthorizerError;
use crate::ownership::OwnershipStore;

/// Finds ownerships in an index of a DynamoDB table.
pub struct DynamoDbOwnershipStore {
    client: Client,
    table: Option<OwnershipTable>,
}

impl DynamoDbOwnershipStore {
    /// The table is optional, because only routes with an object need it.
    pub fn new(client: Client, table: Option<OwnershipTable>) -> Self {
        Self { client, table }
    }
}

impl OwnershipStore for DynamoDbOwnershipStore {
    async fn owns(&self, principal: &str, object: &str) -> Result<bool, AuthorizerError> {
        let table: &OwnershipTable = self.table.as_ref().ok_or_else(|| -> AuthorizerError {
            AuthorizerError::Failed(
                "the route has an object, but AUTH_DDB_TABLE and AUTH_DDB_INDEX are not set"
                    .to_owned(),
            )
        })?;

        has_item(
            request(table, principal, object)
                .send_with(&self.client)
                .await,
        )
    }
}

/// An item for both the object and the user means ownership, so one is enough.
fn request(table: &OwnershipTable, principal: &str, object: &str) -> QueryInputBuilder {
    QueryInput::builder()
        .table_name(&table.table)
        .index_name(&table.index)
        .key_condition_expression("#object = :object AND #user = :user")
        .expression_attribute_names("#object", &table.hash_key)
        .expression_attribute_names("#user", &table.range_key)
        .expression_attribute_values(":object", AttributeValue::S(object.to_owned()))
        .expression_attribute_values(":user", AttributeValue::S(principal.to_owned()))
        .limit(1)
}

fn has_item(result: Result<QueryOutput, SdkError<QueryError>>) -> Result<bool, AuthorizerError> {
    result
        .map(|output: QueryOutput| -> bool { !output.items().is_empty() })
        .map_err(|e: SdkError<QueryError>| -> AuthorizerError {
            AuthorizerError::Failed(format!(
                "cannot look up the ownership: {}",
                DisplayErrorContext(e)
            ))
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use aws_sdk_dynamodb::config::http::HttpResponse;
    use aws_sdk_dynamodb::config::{BehaviorVersion, Config};
    use aws_sdk_dynamodb::error::ErrorMetadata;

    use super::*;

    fn assert_failed(result: Result<bool, AuthorizerError>, expected: &str) {
        match result {
            Err(AuthorizerError::Failed(reason)) => {
                assert!(reason.contains(expected), "{reason}");
            }
            other => panic!("not failed: {other:?}"),
        }
    }

    #[tokio::test]
    async fn fails_without_a_table() {
        let config: Config = Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .build();
        let store: DynamoDbOwnershipStore =
            DynamoDbOwnershipStore::new(Client::from_conf(config), None);

        assert_failed(
            store.owns("Account#example-user", "Item|1").await,
            "AUTH_DDB_TABLE and AUTH_DDB_INDEX",
        );
    }

    #[test]
    fn asks_for_the_object_by_hash_key_and_the_user_by_range_key() {
        let table: OwnershipTable = OwnershipTable {
            table: "example-table".to_owned(),
            index: "example-index".to_owned(),
            hash_key: "example-hash-key".to_owned(),
            range_key: "example-range-key".to_owned(),
        };
        let input: QueryInput = request(&table, "Account#example-user", "Item|1")
            .build()
            .unwrap();

        let expected: QueryInput = QueryInput::builder()
            .table_name("example-table")
            .index_name("example-index")
            .key_condition_expression("#object = :object AND #user = :user")
            .expression_attribute_names("#object", "example-hash-key")
            .expression_attribute_names("#user", "example-range-key")
            .expression_attribute_values(":object", AttributeValue::S("Item|1".to_owned()))
            .expression_attribute_values(
                ":user",
                AttributeValue::S("Account#example-user".to_owned()),
            )
            .limit(1)
            .build()
            .unwrap();

        assert_eq!(input, expected);
    }

    #[test]
    fn takes_an_item_as_ownership() {
        let item: HashMap<String, AttributeValue> = HashMap::from([(
            "example-hash-key".to_owned(),
            AttributeValue::S("Item|1".to_owned()),
        )]);

        assert!(has_item(Ok(QueryOutput::builder().items(item).build())).unwrap());
    }

    #[test]
    fn takes_no_item_as_no_ownership() {
        for output in [
            QueryOutput::builder().build(),
            QueryOutput::builder().set_items(Some(Vec::new())).build(),
        ] {
            assert!(!has_item(Ok(output)).unwrap());
        }
    }

    #[test]
    fn fails_on_any_error() {
        let error: QueryError = QueryError::generic(
            ErrorMetadata::builder()
                .code("AccessDeniedException")
                .build(),
        );
        let response: HttpResponse = HttpResponse::new(400.try_into().unwrap(), "".into());

        assert_failed(
            has_item(Err(SdkError::service_error(error, response))),
            "AccessDeniedException",
        );
        assert_failed(
            has_item(Err(SdkError::timeout_error("example timeout"))),
            "example timeout",
        );
    }
}
