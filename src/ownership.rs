use std::future::Future;

use crate::error::AuthorizerError;

pub trait OwnershipStore: Send + Sync {
    /// Whether the principal owns the object; an error when that is not known.
    fn owns(
        &self,
        principal: &str,
        object: &str,
    ) -> impl Future<Output = Result<bool, AuthorizerError>> + Send;
}
