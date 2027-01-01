use std::borrow::Cow;
use std::fs;
use std::io;

use rustls_pki_types::pem::{self, PemObject};
use rustls_pki_types::CertificateDer;

const DEFAULT_HASH_KEY: &str = "objectIdentity";
const DEFAULT_RANGE_KEY: &str = "securityIdentity";

const BROKEN: &str = "it holds something other than whole certificates";

/// Where the ownerships are. The hash key holds the object and the range key the user.
#[derive(Debug, PartialEq)]
pub struct OwnershipTable {
    pub table: String,
    pub index: String,
    pub hash_key: String,
    pub range_key: String,
}

pub struct Config {
    pub authorities: Vec<CertificateDer<'static>>,
    pub intermediates: Vec<CertificateDer<'static>>,
    pub ownership_table: Option<OwnershipTable>,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::load(|name: &str| -> Option<String> { std::env::var(name).ok() })
    }

    /// An empty variable counts as not set, so that an option can be left empty.
    fn load(variable: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let variable = |name: &str| -> Option<String> {
            variable(name).filter(|value: &String| -> bool { !value.is_empty() })
        };

        let authorities: String = variable("CA_PATHNAME")
            .ok_or_else(|| -> String { "CA_PATHNAME is not set".to_owned() })?;
        let intermediates: String = variable("INTERMEDIATE_PATHS").unwrap_or_default();

        Ok(Self {
            authorities: read_certificates("CA_PATHNAME", &authorities)?,
            intermediates: intermediates
                .split(',')
                .map(str::trim)
                .filter(|path: &&str| -> bool { !path.is_empty() })
                .map(
                    |path: &str| -> Result<Vec<CertificateDer<'static>>, String> {
                        read_certificates("INTERMEDIATE_PATHS", path)
                    },
                )
                .collect::<Result<Vec<Vec<CertificateDer<'static>>>, String>>()?
                .concat(),
            ownership_table: ownership_table(variable)?,
        })
    }
}

/// Half a table is refused, because every route with an object would fail on it.
fn ownership_table(
    variable: impl Fn(&str) -> Option<String>,
) -> Result<Option<OwnershipTable>, String> {
    match (variable("AUTH_DDB_TABLE"), variable("AUTH_DDB_INDEX")) {
        (Some(table), Some(index)) => Ok(Some(OwnershipTable {
            table,
            index,
            hash_key: variable("AUTH_DDB_HASH_KEY").unwrap_or_else(|| DEFAULT_HASH_KEY.to_owned()),
            range_key: variable("AUTH_DDB_RANGE_KEY")
                .unwrap_or_else(|| DEFAULT_RANGE_KEY.to_owned()),
        })),
        (None, None) => Ok(None),
        _ => Err("AUTH_DDB_TABLE and AUTH_DDB_INDEX must be set together".to_owned()),
    }
}

fn read_certificates(variable: &str, path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let refused = |reason: &str| -> String { format!("{variable}: cannot use {path}: {reason}") };
    let pem: Vec<u8> =
        fs::read(path).map_err(|e: io::Error| -> String { refused(&e.to_string()) })?;

    parse_certificates(&pem).map_err(refused)
}

/// Every certificate in the PEM text, or why it is refused.
fn parse_certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, &'static str> {
    // The parser's own error can quote the file, so it is dropped.
    let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .map_err(|_: pem::Error| BROKEN)?;

    // The parser skips what it does not recognise, such as a certificate with a damaged marker.
    let text: Cow<'_, str> = String::from_utf8_lossy(pem);
    let whole: bool = ["-BEGIN ", "-END "]
        .iter()
        .all(|marker: &&str| -> bool { text.matches(marker).count() == certificates.len() });

    if !whole {
        return Err(BROKEN);
    }

    if certificates.is_empty() {
        return Err("it holds no certificate");
    }

    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA: &str = "tests/fixtures/ca.crt";
    const CA_PEM: &str = include_str!("../tests/fixtures/ca.crt");
    const INTERMEDIATE: &str = "tests/fixtures/intermediate.crt";
    const INTERMEDIATE_PEM: &str = include_str!("../tests/fixtures/intermediate.crt");
    const OTHER_CA_PEM: &str = include_str!("../tests/fixtures/other-ca.crt");

    fn load(variables: &[(&str, &str)]) -> Result<Config, String> {
        Config::load(|name: &str| -> Option<String> {
            variables
                .iter()
                .find(|(key, _): &&(&str, &str)| -> bool { *key == name })
                .map(|(_, value): &(&str, &str)| -> String { (*value).to_owned() })
        })
    }

    /// Loads with a valid CA, so that only the given variables can be wrong.
    fn load_with_ca(variables: &[(&str, &str)]) -> Result<Config, String> {
        load(&[&[("CA_PATHNAME", CA)], variables].concat())
    }

    fn certificate(pem: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
    }

    fn assert_refused(result: Result<Config, String>, expected: &str) {
        assert_eq!(result.err().expect("it loaded"), expected);
    }

    #[test]
    fn loads_certificates() {
        for intermediates in [&[][..], &[("INTERMEDIATE_PATHS", "")]] {
            let config: Config = load_with_ca(intermediates).unwrap();

            assert_eq!(config.authorities, [certificate(CA_PEM)]);
            assert!(config.intermediates.is_empty());
        }
    }

    #[test]
    fn loads_several_intermediate_files() {
        for paths in [
            "tests/fixtures/intermediate.crt,tests/fixtures/other-ca.crt",
            " tests/fixtures/intermediate.crt , ,tests/fixtures/other-ca.crt,",
        ] {
            let config: Config = load_with_ca(&[("INTERMEDIATE_PATHS", paths)]).unwrap();

            assert_eq!(config.authorities, [certificate(CA_PEM)]);
            assert_eq!(
                config.intermediates,
                [certificate(INTERMEDIATE_PEM), certificate(OTHER_CA_PEM)]
            );
        }
    }

    #[test]
    fn ignores_the_unused_variables() {
        assert!(load_with_ca(&[
            ("JWKS_STRING", "not json"),
            ("VALID_ISSUERS", "not json"),
            ("ENV_NAME", "unknown"),
            ("OMIT_EXP_CHECK", "true"),
        ])
        .is_ok());
    }

    #[test]
    fn names_the_variable_that_is_wrong() {
        assert_refused(load(&[]), "CA_PATHNAME is not set");
        assert_refused(load(&[("CA_PATHNAME", "")]), "CA_PATHNAME is not set");
        assert_refused(
            load(&[("CA_PATHNAME", "tests/fixtures/none.crt")]),
            "CA_PATHNAME: cannot use tests/fixtures/none.crt: \
             No such file or directory (os error 2)",
        );
        assert_refused(
            load(&[("CA_PATHNAME", "tests/fixtures/user-p521.txt")]),
            "CA_PATHNAME: cannot use tests/fixtures/user-p521.txt: it holds no certificate",
        );

        let paths: String = format!("{INTERMEDIATE},tests/fixtures/none.crt");
        assert_refused(
            load_with_ca(&[("INTERMEDIATE_PATHS", &paths)]),
            "INTERMEDIATE_PATHS: cannot use tests/fixtures/none.crt: \
             No such file or directory (os error 2)",
        );
        let paths: String = format!("{INTERMEDIATE},tests/fixtures/user-p521.txt");
        assert_refused(
            load_with_ca(&[("INTERMEDIATE_PATHS", &paths)]),
            "INTERMEDIATE_PATHS: cannot use tests/fixtures/user-p521.txt: it holds no certificate",
        );
    }

    #[test]
    fn reads_every_certificate_in_a_file() {
        let bundle: String = format!("Example CAs\n{CA_PEM}\n{OTHER_CA_PEM}");

        assert_eq!(
            parse_certificates(bundle.as_bytes()),
            Ok(vec![certificate(CA_PEM), certificate(OTHER_CA_PEM)])
        );
    }

    /// The parser skips most of these without an error.
    #[test]
    fn refuses_a_file_with_one_broken_certificate() {
        for broken in [
            OTHER_CA_PEM.replacen("MII", "M!I", 1),
            OTHER_CA_PEM.replace("-----END CERTIFICATE-----", ""),
            OTHER_CA_PEM.replace("-----BEGIN CERTIFICATE-----", ""),
            OTHER_CA_PEM.replace("-----BEGIN", "----BEGIN"),
            OTHER_CA_PEM.replace("-----BEGIN", "\u{feff}-----BEGIN"),
            OTHER_CA_PEM.replace("CERTIFICATE", "TRUSTED CERTIFICATE"),
        ] {
            for bundle in [format!("{CA_PEM}{broken}"), format!("{broken}{CA_PEM}")] {
                assert_eq!(
                    parse_certificates(bundle.as_bytes()),
                    Err("it holds something other than whole certificates"),
                    "{bundle}"
                );
            }
        }
    }

    #[test]
    fn defaults_the_key_names() {
        for keys in [
            &[][..],
            &[("AUTH_DDB_HASH_KEY", ""), ("AUTH_DDB_RANGE_KEY", "")],
        ] {
            let names: [(&str, &str); 2] = [
                ("AUTH_DDB_TABLE", "example-table"),
                ("AUTH_DDB_INDEX", "example-index"),
            ];
            let config: Config = load_with_ca(&[&names, keys].concat()).unwrap();

            assert_eq!(
                config.ownership_table,
                Some(OwnershipTable {
                    table: "example-table".to_owned(),
                    index: "example-index".to_owned(),
                    hash_key: "objectIdentity".to_owned(),
                    range_key: "securityIdentity".to_owned(),
                })
            );
        }
    }

    #[test]
    fn reads_all_ownership_names() {
        let config: Config = load_with_ca(&[
            ("AUTH_DDB_TABLE", "example-table"),
            ("AUTH_DDB_INDEX", "example-index"),
            ("AUTH_DDB_HASH_KEY", "example-object"),
            ("AUTH_DDB_RANGE_KEY", "example-user"),
        ])
        .unwrap();

        assert_eq!(
            config.ownership_table,
            Some(OwnershipTable {
                table: "example-table".to_owned(),
                index: "example-index".to_owned(),
                hash_key: "example-object".to_owned(),
                range_key: "example-user".to_owned(),
            })
        );
    }

    #[test]
    fn has_no_ownership_table_without_names() {
        for names in [
            &[][..],
            &[("AUTH_DDB_TABLE", ""), ("AUTH_DDB_INDEX", "")],
            // The module always passes the key names.
            &[
                ("AUTH_DDB_HASH_KEY", "example-object"),
                ("AUTH_DDB_RANGE_KEY", "example-user"),
            ],
        ] {
            assert_eq!(load_with_ca(names).unwrap().ownership_table, None);
        }
    }

    #[test]
    fn refuses_a_table_without_an_index() {
        for names in [
            &[("AUTH_DDB_TABLE", "example-table")][..],
            &[("AUTH_DDB_TABLE", "example-table"), ("AUTH_DDB_INDEX", "")],
            &[("AUTH_DDB_INDEX", "example-index")],
        ] {
            assert_refused(
                load_with_ca(names),
                "AUTH_DDB_TABLE and AUTH_DDB_INDEX must be set together",
            );
        }
    }
}
