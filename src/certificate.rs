use std::time::Duration;

use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, TrustAnchor, UnixTime};
use webpki::aws_lc_rs::{ECDSA_P256_SHA512, ECDSA_P384_SHA512, ECDSA_P521_SHA512};
use webpki::{
    anchor_from_trusted_cert, EndEntityCert, KeyUsage, VerifiedPath, ALL_VERIFICATION_ALGS,
};
use x509_parser::nom;
use x509_parser::oid_registry::OID_USERID;
use x509_parser::prelude::{AttributeTypeAndValue, FromDer, X509Certificate, X509Error};

use crate::credential::Credential;
use crate::error::AuthorizerError;
use crate::user::User;

/// The key in the certificate decides which one applies; `alg` in the credential does not.
static SIGNATURE_ALGORITHMS: [&dyn SignatureVerificationAlgorithm; 3] =
    [ECDSA_P521_SHA512, ECDSA_P384_SHA512, ECDSA_P256_SHA512];

/// Decides whether a credential is valid, and whose it is.
pub struct CertificateVerifier {
    authorities: Vec<TrustAnchor<'static>>,
    intermediates: Vec<CertificateDer<'static>>,
}

impl CertificateVerifier {
    pub fn new(
        authorities: &[CertificateDer<'static>],
        intermediates: Vec<CertificateDer<'static>>,
    ) -> Result<Self, String> {
        if authorities.is_empty() {
            return Err("there is no CA certificate".to_owned());
        }

        let authorities: Vec<TrustAnchor<'static>> = authorities
            .iter()
            .enumerate()
            .map(|(index, authority): (usize, &CertificateDer<'static>)| {
                anchor_from_trusted_cert(authority)
                    .map(|anchor: TrustAnchor<'_>| anchor.to_owned())
                    .map_err(|e: webpki::Error| unusable("CA", index, &e))
            })
            .collect::<Result<_, _>>()?;

        // Building a chain skips an unusable intermediate, which would reject every user instead.
        // Read as an end entity, because reading it as an authority would also accept version 1.
        for (index, intermediate) in intermediates.iter().enumerate() {
            EndEntityCert::try_from(intermediate)
                .map_err(|e: webpki::Error| unusable("intermediate", index, &e))?;
        }

        Ok(Self {
            authorities,
            intermediates,
        })
    }

    /// `now` is the time since the Unix epoch.
    pub fn verify(
        &self,
        credential: &Credential,
        signed_text: &str,
        now: Duration,
    ) -> Result<User, AuthorizerError> {
        let der: CertificateDer<'_> = CertificateDer::from(credential.certificate.as_slice());
        let certificate: EndEntityCert<'_> =
            EndEntityCert::try_from(&der).map_err(|e: webpki::Error| {
                unauthorized(format!(
                    "the certificate cannot be read: {}",
                    error_name(&e)
                ))
            })?;

        self.verify_chain(&certificate, &credential.intermediates, now)?;
        verify_signature(&certificate, signed_text, &credential.signature)?;
        verify_times(credential, now)?;

        Ok(User { id: user_id(&der)? })
    }

    fn verify_chain(
        &self,
        certificate: &EndEntityCert<'_>,
        supplied: &[Vec<u8>],
        now: Duration,
    ) -> Result<(), AuthorizerError> {
        let intermediates: Vec<CertificateDer<'_>> = self
            .intermediates
            .iter()
            .map(|configured: &CertificateDer<'static>| CertificateDer::from(configured.as_ref()))
            .chain(
                supplied
                    .iter()
                    .map(|der: &Vec<u8>| CertificateDer::from(der.as_slice())),
            )
            .collect();

        certificate
            .verify_for_usage(
                ALL_VERIFICATION_ALGS,
                &self.authorities,
                &intermediates,
                UnixTime::since_unix_epoch(now),
                KeyUsage::client_auth(),
                None,
                None,
            )
            .map(|_: VerifiedPath<'_>| ())
            .map_err(|e: webpki::Error| {
                unauthorized(format!(
                    "the certificate is not trusted: {}",
                    error_name(&e)
                ))
            })
    }
}

fn verify_signature(
    certificate: &EndEntityCert<'_>,
    signed_text: &str,
    signature: &[u8],
) -> Result<(), AuthorizerError> {
    let valid: bool =
        SIGNATURE_ALGORITHMS
            .iter()
            .any(|algorithm: &&dyn SignatureVerificationAlgorithm| {
                certificate
                    .verify_signature(*algorithm, signed_text.as_bytes(), signature)
                    .is_ok()
            });

    if valid {
        Ok(())
    } else {
        Err(unauthorized("the signature is not valid"))
    }
}

/// Times are whole seconds, and both bounds are inclusive.
fn verify_times(credential: &Credential, now: Duration) -> Result<(), AuthorizerError> {
    let now: u64 = now.as_secs();

    if now < credential.header.nbf {
        return Err(unauthorized("the credential is not valid yet"));
    }

    if now > credential.header.exp {
        return Err(unauthorized("the credential has expired"));
    }

    Ok(())
}

/// Only the first UID counts: a blank one is refused, rather than looking for another.
fn user_id(der: &CertificateDer<'_>) -> Result<String, AuthorizerError> {
    // The parser's own error can quote the certificate, so it is dropped.
    let (_, certificate): (&[u8], X509Certificate<'_>) =
        X509Certificate::from_der(der).map_err(|_: nom::Err<X509Error>| {
            unauthorized("the subject of the certificate cannot be read")
        })?;
    let first: Option<&AttributeTypeAndValue<'_>> =
        certificate.subject().iter_by_oid(&OID_USERID).next();

    first
        .and_then(|uid: &AttributeTypeAndValue<'_>| uid.as_str().ok())
        .filter(|id: &&str| -> bool { !id.trim().is_empty() })
        .map(str::to_owned)
        .ok_or_else(|| unauthorized("the certificate has no user ID"))
}

fn unusable(kind: &str, index: usize, error: &webpki::Error) -> String {
    format!(
        "{kind} certificate {} cannot be used: {}",
        index + 1,
        error_name(error)
    )
}

/// Without the details that some errors carry, which come from the certificate.
fn error_name(error: &webpki::Error) -> String {
    format!("{error:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// The reason is logged, so it never contains any part of the credential.
fn unauthorized(reason: impl Into<String>) -> AuthorizerError {
    AuthorizerError::Unauthorized(reason.into())
}

#[cfg(test)]
mod tests {
    use rustls_pki_types::pem::PemObject;
    use serde_json::json;

    use super::*;
    use crate::event::Event;

    const NOW: u64 = 1_893_456_100;
    const SIGNED_TEXT: &str =
        "ES512_ID_1893456000_1893456000_1893456300_GET_https_api.example.com_/items/1";

    const CA: &[u8] = include_bytes!("../tests/fixtures/ca.crt");
    const INTERMEDIATE: &[u8] = include_bytes!("../tests/fixtures/intermediate.crt");
    const INTERMEDIATE_V1: &[u8] = include_bytes!("../tests/fixtures/intermediate-v1.crt");

    const P521: &str = include_str!("../tests/fixtures/user-p521.txt");
    const P521_WITH_INTERMEDIATE: &str =
        include_str!("../tests/fixtures/user-p521-with-intermediate.txt");
    const P384: &str = include_str!("../tests/fixtures/user-p384.txt");
    const P256: &str = include_str!("../tests/fixtures/user-p256.txt");
    const OTHER_USER_P256: &str = include_str!("../tests/fixtures/other-user-p256.txt");
    const USER_IS_CA: &str = include_str!("../tests/fixtures/user-is-ca.txt");
    const EXPIRED: &str = include_str!("../tests/fixtures/user-expired.txt");
    const SERVER_ONLY: &str = include_str!("../tests/fixtures/user-server-only.txt");
    const OTHER_CA: &str = include_str!("../tests/fixtures/user-other-ca.txt");
    const NO_UID: &str = include_str!("../tests/fixtures/user-no-uid.txt");
    const EMPTY_UID: &str = include_str!("../tests/fixtures/user-empty-uid.txt");
    const BLANK_FIRST_UID: &str = include_str!("../tests/fixtures/user-blank-first-uid.txt");

    fn certificate(pem: &[u8]) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem).unwrap()
    }

    fn credential(value: &str) -> Credential {
        let event: Event = serde_json::from_value(json!({
            "methodArn": "arn",
            "resource": "/items/{id}",
            "path": "/items/1",
            "headers": {"Authorization": value},
            "requestContext": {"accountId": "a", "apiId": "b", "httpMethod": "GET"}
        }))
        .unwrap();

        Credential::from_event(&event).unwrap()
    }

    /// Trusts the CA and has its intermediate configured.
    fn verifier() -> CertificateVerifier {
        CertificateVerifier::new(&[certificate(CA)], vec![certificate(INTERMEDIATE)]).unwrap()
    }

    fn verifier_without_intermediates() -> CertificateVerifier {
        CertificateVerifier::new(&[certificate(CA)], Vec::new()).unwrap()
    }

    fn verify(credential: &Credential) -> Result<User, AuthorizerError> {
        verifier().verify(credential, SIGNED_TEXT, Duration::from_secs(NOW))
    }

    fn assert_example_user(result: Result<User, AuthorizerError>) {
        let user: User = result.unwrap_or_else(|e: AuthorizerError| panic!("{}", e.reason()));

        assert_eq!(user.id, "example-user");
        assert_eq!(user.principal(), "Account#example-user");
    }

    /// The reason is compared too, so that no check can hide that another one is missing.
    fn assert_unauthorized(result: Result<User, AuthorizerError>, expected: &str) {
        match result {
            Err(AuthorizerError::Unauthorized(reason)) => assert_eq!(reason, expected),
            Err(AuthorizerError::Failed(reason)) => panic!("failed: {reason}"),
            Ok(user) => panic!("accepted {:?}, expected: {expected}", user.id),
        }
    }

    #[test]
    fn accepts_p521_p384_and_p256() {
        for value in [P521, P384, P256] {
            assert_example_user(verify(&credential(value)));
        }
    }

    #[test]
    fn accepts_a_supplied_intermediate() {
        assert_example_user(verifier_without_intermediates().verify(
            &credential(P521_WITH_INTERMEDIATE),
            SIGNED_TEXT,
            Duration::from_secs(NOW),
        ));
    }

    #[test]
    fn accepts_both_time_bounds() {
        for now in [
            Duration::from_secs(1_893_456_000),
            Duration::from_secs(1_893_456_300),
            // Still the last second, because times are whole seconds.
            Duration::from_millis(1_893_456_300_999),
        ] {
            assert_example_user(verifier().verify(&credential(P521), SIGNED_TEXT, now));
        }
    }

    #[test]
    fn rejects_times_outside_the_bounds() {
        for (now, expected) in [
            (1_893_455_999, "the credential is not valid yet"),
            (1_893_456_301, "the credential has expired"),
        ] {
            assert_unauthorized(
                verifier().verify(&credential(P521), SIGNED_TEXT, Duration::from_secs(now)),
                expected,
            );
        }
    }

    #[test]
    fn rejects_a_missing_intermediate() {
        assert_unauthorized(
            verifier_without_intermediates().verify(
                &credential(P521),
                SIGNED_TEXT,
                Duration::from_secs(NOW),
            ),
            "the certificate is not trusted: UnknownIssuer",
        );
    }

    #[test]
    fn rejects_an_unknown_authority() {
        assert_unauthorized(
            verify(&credential(OTHER_CA)),
            "the certificate is not trusted: UnknownIssuer",
        );
    }

    #[test]
    fn rejects_an_expired_certificate() {
        assert_unauthorized(
            verify(&credential(EXPIRED)),
            "the certificate is not trusted: CertExpired",
        );
    }

    #[test]
    fn rejects_a_server_certificate() {
        assert_unauthorized(
            verify(&credential(SERVER_ONLY)),
            "the certificate is not trusted: RequiredEkuNotFoundContext",
        );
    }

    #[test]
    fn rejects_an_authority_used_as_a_user() {
        assert_unauthorized(
            verify(&credential(USER_IS_CA)),
            "the certificate is not trusted: CaUsedAsEndEntity",
        );
    }

    #[test]
    fn rejects_another_method_host_or_path() {
        for signed_text in [
            "ES512_ID_1893456000_1893456000_1893456300_POST_https_api.example.com_/items/1",
            "ES512_ID_1893456000_1893456000_1893456300_GET_https_other.example.com_/items/1",
            "ES512_ID_1893456000_1893456000_1893456300_GET_https_api.example.com_/items/2",
        ] {
            assert_unauthorized(
                verifier().verify(&credential(P521), signed_text, Duration::from_secs(NOW)),
                "the signature is not valid",
            );
        }
    }

    #[test]
    fn rejects_a_changed_signature() {
        for value in [P521, P384, P256] {
            let mut flipped: Credential = credential(value);
            *flipped.signature.last_mut().unwrap() ^= 1;
            let mut empty: Credential = credential(value);
            empty.signature.clear();

            for changed in [flipped, empty] {
                assert_unauthorized(verify(&changed), "the signature is not valid");
            }
        }
    }

    #[test]
    fn rejects_a_signature_of_another_user() {
        for (certificate, signature) in [(P521, P256), (P384, P256), (P256, P384)] {
            let mut mixed: Credential = credential(certificate);
            mixed.signature = credential(signature).signature;

            assert_unauthorized(verify(&mixed), "the signature is not valid");
        }
    }

    /// The same curve and text, so only the key differs.
    #[test]
    fn rejects_a_signature_of_another_user_on_the_same_curve() {
        let other: Credential = credential(OTHER_USER_P256);
        let other_user: User =
            verify(&other).unwrap_or_else(|e: AuthorizerError| panic!("{}", e.reason()));
        assert_eq!(other_user.id, "other-example-user");

        let mut mixed: Credential = credential(P256);
        mixed.signature = other.signature;

        assert_unauthorized(verify(&mixed), "the signature is not valid");
    }

    #[test]
    fn rejects_a_missing_or_empty_uid() {
        for value in [NO_UID, EMPTY_UID, BLANK_FIRST_UID] {
            assert_unauthorized(verify(&credential(value)), "the certificate has no user ID");
        }
    }

    #[test]
    fn rejects_bytes_that_are_no_certificate() {
        let mut broken: Credential = credential(P521);
        broken.certificate = b"no certificate".to_vec();

        assert_unauthorized(
            verify(&broken),
            "the certificate cannot be read: TrailingData",
        );
    }

    fn start_error(
        authorities: &[CertificateDer<'static>],
        intermediates: Vec<CertificateDer<'static>>,
    ) -> String {
        CertificateVerifier::new(authorities, intermediates)
            .err()
            .expect("it started")
    }

    fn no_certificate() -> CertificateDer<'static> {
        CertificateDer::from(b"no certificate".to_vec())
    }

    #[test]
    fn refuses_to_start_without_authorities() {
        assert_eq!(start_error(&[], Vec::new()), "there is no CA certificate");
    }

    #[test]
    fn refuses_to_start_with_an_unusable_authority() {
        assert_eq!(
            start_error(&[certificate(CA), no_certificate()], Vec::new()),
            "CA certificate 2 cannot be used: TrailingData"
        );
    }

    /// Version 1 is fine for an authority, but not for an intermediate.
    #[test]
    fn refuses_to_start_with_an_unusable_intermediate() {
        for (unusable, expected) in [
            (
                no_certificate(),
                "intermediate certificate 2 cannot be used: TrailingData",
            ),
            (
                certificate(INTERMEDIATE_V1),
                "intermediate certificate 2 cannot be used: UnsupportedCertVersion",
            ),
        ] {
            assert_eq!(
                start_error(
                    &[certificate(CA)],
                    vec![certificate(INTERMEDIATE), unusable]
                ),
                expected
            );
        }
    }
}
