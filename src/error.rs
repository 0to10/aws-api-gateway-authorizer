use lambda_runtime::Diagnostic;

/// Why a request was not authorized. Each holds the reason, which is for the log only.
#[derive(Debug)]
pub enum AuthorizerError {
    Unauthorized(String),
    Failed(String),
}

impl AuthorizerError {
    pub fn reason(&self) -> &str {
        match self {
            Self::Unauthorized(reason) | Self::Failed(reason) => reason,
        }
    }

    /// The reason stays out of the response, so a caller learns nothing about the checks.
    pub fn into_diagnostic(self, request_id: &str) -> Diagnostic {
        let (error_type, error_message): (&str, String) = match self {
            // API Gateway answers 401 only to exactly this message.
            Self::Unauthorized(_) => ("Unauthorized", "Unauthorized".to_owned()),
            Self::Failed(_) => (
                "Failed",
                format!("the request could not be authorized (request id: {request_id})"),
            ),
        };

        Diagnostic {
            error_type: error_type.to_owned(),
            error_message,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauthorized_has_the_exact_text_api_gateway_expects() {
        let error: AuthorizerError = AuthorizerError::Unauthorized("bad signature".to_owned());

        assert_eq!(error.reason(), "bad signature");
        assert_eq!(
            error.into_diagnostic("example-id").error_message,
            "Unauthorized"
        );
    }

    #[test]
    fn failures_end_with_the_request_id_and_hide_the_reason() {
        let error: AuthorizerError = AuthorizerError::Failed("table x is down".to_owned());

        assert_eq!(error.reason(), "table x is down");
        assert_eq!(
            error.into_diagnostic("example-id").error_message,
            "the request could not be authorized (request id: example-id)"
        );
    }
}
