use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;

use crate::error::AuthorizerError;
use crate::event::Event;

/// The signed header of a credential. `alg` and `typ` are kept as sent, because they are signed.
#[derive(Deserialize)]
pub struct CredentialHeader {
    pub alg: String,
    pub typ: String,
    pub iat: u64,
    pub nbf: u64,
    pub exp: u64,
}

/// A parsed, not yet verified credential. No `Debug`, so that it cannot end up in a log.
pub struct Credential {
    pub header: CredentialHeader,
    pub certificate: Vec<u8>,
    pub intermediates: Vec<Vec<u8>>,
    pub signature: Vec<u8>,
}

impl Credential {
    /// A present `Authorization` header is final: a bad one never falls back to the query.
    pub fn from_event(event: &Event) -> Result<Self, AuthorizerError> {
        match event.header("authorization")? {
            Some(value) => Self::from_header(value),
            None => Self::from_query(event),
        }
    }

    pub fn signed_text(&self, method: &str, host: &str, path: &str) -> String {
        let CredentialHeader {
            alg,
            typ,
            iat,
            nbf,
            exp,
        } = &self.header;

        format!("{alg}_{typ}_{iat}_{nbf}_{exp}_{method}_https_{host}_{path}")
    }

    fn from_header(value: &str) -> Result<Self, AuthorizerError> {
        let (header, rest): (&str, &str) = value
            .split_once('.')
            .ok_or_else(|| unauthorized("the credential has too few parts"))?;
        let (certificates, signature): (&str, &str) = rest
            .rsplit_once('.')
            .ok_or_else(|| unauthorized("the credential has too few parts"))?;

        let header: Vec<u8> = decode(header, "the header is not base64url")?;
        // A derived struct would also accept an array, listing the values without their names.
        if !header.trim_ascii_start().starts_with(b"{") {
            return Err(unauthorized("the header is not an object"));
        }
        // The parser's own error can quote the header, so it is dropped.
        let header: CredentialHeader = serde_json::from_slice(&header)
            .map_err(|_: serde_json::Error| unauthorized("the header is not valid"))?;

        if !header.typ.eq_ignore_ascii_case("ID") {
            return Err(unauthorized("the type is not ID"));
        }

        Self::decoded(header, certificates, signature)
    }

    fn from_query(event: &Event) -> Result<Self, AuthorizerError> {
        let parameter = |name: &str| -> Option<&str> {
            event.query_string_parameters.get(name).map(String::as_str)
        };

        let header: CredentialHeader = CredentialHeader {
            alg: parameter("X-Ten-Alg").unwrap_or("UNKNOWN").to_owned(),
            typ: "ID".to_owned(),
            iat: query_time(parameter("X-Ten-Issued"))?,
            nbf: query_time(parameter("X-Ten-NotBefore"))?,
            exp: query_time(parameter("X-Ten-Expires"))?,
        };
        let certificates: &str = parameter("X-Ten-Certificate")
            .ok_or_else(|| unauthorized("there is no certificate"))?;
        let signature: &str =
            parameter("X-Ten-Signature").ok_or_else(|| unauthorized("there is no signature"))?;

        Self::decoded(header, certificates, signature)
    }

    /// `certificates` is the certificate, optionally followed by `.` and intermediates.
    fn decoded(
        header: CredentialHeader,
        certificates: &str,
        signature: &str,
    ) -> Result<Self, AuthorizerError> {
        // `_` separates the signed fields. In `alg`, which comes first and is free text, it would
        // let one signature cover another path and expiry.
        if header.alg.contains('_') {
            return Err(unauthorized("the algorithm contains an underscore"));
        }

        let mut parts = certificates
            .split('.')
            .map(|part: &str| decode(part, "a certificate is empty or not base64url"));
        // `split` always yields a first part, even of an empty text.
        let certificate: Vec<u8> = parts
            .next()
            .ok_or_else(|| unauthorized("there is no certificate"))??;
        let intermediates: Vec<Vec<u8>> = parts.collect::<Result<_, _>>()?;
        let signature: Vec<u8> = decode(signature, "the signature is empty or not base64url")?;

        Ok(Self {
            header,
            certificate,
            intermediates,
            signature,
        })
    }
}

/// An empty part decodes to nothing, which is refused like any other bad part.
fn decode(part: &str, reason: &'static str) -> Result<Vec<u8>, AuthorizerError> {
    URL_SAFE_NO_PAD
        .decode(part)
        .ok()
        .filter(|bytes: &Vec<u8>| -> bool { !bytes.is_empty() })
        .ok_or_else(|| unauthorized(reason))
}

/// Anything but a whole number counts as 0, as it always has; a negative one is refused.
fn query_time(value: Option<&str>) -> Result<u64, AuthorizerError> {
    let time: i64 = value.and_then(|text: &str| text.parse().ok()).unwrap_or(0);

    u64::try_from(time).map_err(|_: std::num::TryFromIntError| unauthorized("a time is negative"))
}

/// The reason is logged, so it is always fixed text and never part of the credential.
fn unauthorized(reason: &'static str) -> AuthorizerError {
    AuthorizerError::Unauthorized(reason.to_owned())
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    use base64::Engine;
    use serde_json::{json, Value};

    use super::*;

    const HEADER: &str = r#"{"alg":"ES512","typ":"ID","iat":10,"nbf":20,"exp":30}"#;

    fn encode(bytes: &str) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn compact(header: &str, rest: &[&str]) -> String {
        std::iter::once(header)
            .chain(rest.iter().copied())
            .map(encode)
            .collect::<Vec<String>>()
            .join(".")
    }

    fn event(headers: Value, query: Value) -> Event {
        serde_json::from_value(json!({
            "methodArn": "arn",
            "resource": "/",
            "path": "/",
            "headers": headers,
            "queryStringParameters": query,
            "requestContext": {"accountId": "a", "apiId": "b", "httpMethod": "GET"}
        }))
        .unwrap()
    }

    fn from_header(value: &str) -> Result<Credential, AuthorizerError> {
        Credential::from_event(&event(json!({ "authorization": value }), Value::Null))
    }

    fn query() -> Value {
        json!({
            "X-Ten-Alg": "ES256",
            "X-Ten-Issued": "10",
            "X-Ten-NotBefore": "20",
            "X-Ten-Expires": "30",
            "X-Ten-Certificate": format!("{}.{}", encode("cert"), encode("intermediate")),
            "X-Ten-Signature": encode("signature")
        })
    }

    fn from_query(query: Value) -> Result<Credential, AuthorizerError> {
        Credential::from_event(&event(Value::Null, query))
    }

    /// `Credential` has no `Debug`, so `unwrap_err` is not available.
    fn assert_unauthorized(result: Result<Credential, AuthorizerError>, input: &str) {
        assert!(
            matches!(result, Err(AuthorizerError::Unauthorized(_))),
            "accepted or failed: {input}"
        );
    }

    #[test]
    fn reads_the_authorization_header() {
        let credential: Credential = from_header(&compact(HEADER, &["cert", "signature"])).unwrap();

        assert_eq!(credential.header.alg, "ES512");
        assert_eq!(credential.header.typ, "ID");
        assert_eq!(credential.header.iat, 10);
        assert_eq!(credential.header.nbf, 20);
        assert_eq!(credential.header.exp, 30);
        assert_eq!(credential.certificate, b"cert");
        assert!(credential.intermediates.is_empty());
        assert_eq!(credential.signature, b"signature");
    }

    #[test]
    fn reads_supplied_intermediates_in_order() {
        let value: String = compact(HEADER, &["cert", "first", "second", "signature"]);
        let credential: Credential = from_header(&value).unwrap();

        assert_eq!(credential.certificate, b"cert");
        assert_eq!(
            credential.intermediates,
            [b"first".to_vec(), b"second".to_vec()]
        );
        assert_eq!(credential.signature, b"signature");
    }

    #[test]
    fn accepts_typ_in_any_case() {
        let header: String = HEADER.replace(r#""ID""#, r#""id""#);
        let credential: Credential =
            from_header(&compact(&header, &["cert", "signature"])).unwrap();

        assert!(credential
            .signed_text("GET", "api.example.com", "/")
            .starts_with("ES512_id_"));
    }

    #[test]
    fn builds_the_signed_text() {
        let credential: Credential = from_header(&compact(HEADER, &["cert", "signature"])).unwrap();

        assert_eq!(
            credential.signed_text("GET", "api.example.com", "/items/1"),
            "ES512_ID_10_20_30_GET_https_api.example.com_/items/1"
        );
    }

    #[test]
    fn reads_the_query_parameters() {
        let credential: Credential = from_query(query()).unwrap();

        assert_eq!(
            credential.signed_text("GET", "api.example.com", "/"),
            "ES256_ID_10_20_30_GET_https_api.example.com_/"
        );
        assert_eq!(credential.certificate, b"cert");
        assert_eq!(credential.intermediates, [b"intermediate".to_vec()]);
        assert_eq!(credential.signature, b"signature");
    }

    #[test]
    fn prefers_the_header_over_the_query() {
        let value: String = compact(HEADER, &["header-cert", "signature"]);
        let event: Event = event(json!({ "Authorization": value }), query());
        let credential: Credential = Credential::from_event(&event).unwrap();

        assert_eq!(credential.certificate, b"header-cert");
    }

    #[test]
    fn never_falls_back_to_the_query_from_a_bad_header() {
        for value in ["", "a.b"] {
            let event: Event = event(json!({ "Authorization": value }), query());

            assert_unauthorized(Credential::from_event(&event), value);
        }
    }

    #[test]
    fn defaults_missing_query_values() {
        let credential: Credential = from_query(json!({
            "X-Ten-Certificate": encode("cert"),
            "X-Ten-Signature": encode("signature")
        }))
        .unwrap();

        assert_eq!(
            credential.signed_text("GET", "api.example.com", "/"),
            "UNKNOWN_ID_0_0_0_GET_https_api.example.com_/"
        );
        assert!(credential.intermediates.is_empty());
    }

    #[test]
    fn reads_times_after_2038() {
        for (value, expected) in [
            ("4102444800", 4_102_444_800),
            ("9223372036854775807", i64::MAX as u64),
        ] {
            let mut parameters: Value = query();
            parameters["X-Ten-Expires"] = json!(value);

            assert_eq!(from_query(parameters).unwrap().header.exp, expected);
        }
    }

    #[test]
    fn counts_a_query_time_that_is_no_number_as_zero() {
        for value in ["soon", "", "1.5", "-1.5", "9223372036854775808"] {
            let mut parameters: Value = query();
            parameters["X-Ten-Expires"] = json!(value);

            assert_eq!(from_query(parameters).unwrap().header.exp, 0, "{value}");
        }
    }

    #[test]
    fn rejects_malformed_credentials() {
        let valid: String = compact(HEADER, &["cert", "signature"]);
        let header: String = encode(HEADER);
        let certificate: String = encode("cert");
        let signature: String = encode("signature");
        let with_header = |json: &str| -> String { compact(json, &["cert", "signature"]) };

        let values: [String; 14] = [
            String::new(),
            "a".to_owned(),
            "a.b".to_owned(),
            format!("Bearer {valid}"),
            format!("{header}.{}.{signature}", URL_SAFE.encode("cert")),
            "!.!.!".to_owned(),
            with_header("not JSON"),
            with_header(r#"{"alg":"ES512","typ":"ID","iat":10,"nbf":20}"#),
            with_header(&HEADER.replace("30", "-1")),
            with_header(&HEADER.replace(r#""ID""#, r#""JWT""#)),
            format!("{header}.{certificate}.!"),
            format!("{header}.{certificate}."),
            format!("{header}..{signature}"),
            format!("{header}.{certificate}..{signature}"),
        ];

        for value in values {
            assert_unauthorized(from_header(&value), &value);
        }
    }

    #[test]
    fn refuses_an_underscore_in_alg_from_the_header() {
        let header: String = HEADER.replace("ES512", "ES_512");
        let value: String = compact(&header, &["cert", "signature"]);

        assert_unauthorized(from_header(&value), &value);
    }

    #[test]
    fn refuses_an_underscore_in_alg_from_the_query() {
        let mut parameters: Value = query();
        parameters["X-Ten-Alg"] = json!("ES_256");

        assert_unauthorized(from_query(parameters), "X-Ten-Alg");
    }

    #[test]
    fn refuses_a_forged_credential_with_the_signed_text_of_another() {
        let host: &str = "api.example.com";
        let signed_path: &str = "/items/x_ID_0_0_9999999999_GET_https_api.example.com_/admin";
        let forged_alg: &str = "ES512_ID_10_20_30_GET_https_api.example.com_/items/x";
        let original: Credential = from_header(&compact(HEADER, &["cert", "signature"])).unwrap();
        // Built by hand, because `from_event` must not produce it.
        let forged: Credential = Credential {
            header: CredentialHeader {
                alg: forged_alg.to_owned(),
                typ: "ID".to_owned(),
                iat: 0,
                nbf: 0,
                exp: 9_999_999_999,
            },
            certificate: original.certificate.clone(),
            intermediates: Vec::new(),
            signature: original.signature.clone(),
        };

        assert_eq!(
            original.signed_text("GET", host, signed_path),
            forged.signed_text("GET", host, "/admin")
        );

        let header: String = json!({
            "alg": forged_alg, "typ": "ID", "iat": 0, "nbf": 0, "exp": 9_999_999_999_u64
        })
        .to_string();
        let value: String = compact(&header, &["cert", "signature"]);

        assert_unauthorized(from_header(&value), &value);
    }

    #[test]
    fn refuses_a_header_that_is_not_an_object() {
        let value: String = compact(r#"["EC512","ID",10,20,30]"#, &["cert", "signature"]);

        assert_unauthorized(from_header(&value), &value);
    }

    #[test]
    fn keeps_a_malformed_header_out_of_the_reason() {
        let header: String = HEADER.replace("30", r#""some-secret-text""#);
        let error: AuthorizerError = from_header(&compact(&header, &["cert", "signature"]))
            .err()
            .unwrap();

        assert!(!error.reason().contains("some-secret-text"));
    }

    #[test]
    fn rejects_malformed_query_credentials() {
        let cases: [(&str, Option<&str>); 7] = [
            ("X-Ten-Certificate", None),
            ("X-Ten-Signature", None),
            ("X-Ten-Certificate", Some("")),
            ("X-Ten-Certificate", Some("Y2VydA.")),
            ("X-Ten-Signature", Some("")),
            ("X-Ten-Expires", Some("-1")),
            ("X-Ten-Issued", Some("-9223372036854775808")),
        ];

        for (name, value) in cases {
            let mut parameters: Value = query();

            match value {
                Some(value) => parameters[name] = json!(value),
                None => {
                    parameters.as_object_mut().unwrap().remove(name);
                }
            }

            assert_unauthorized(from_query(parameters), name);
        }
    }
}
