//! The server certificate check an OpenVPN client makes (`ssl_verify.c`): a
//! chain to the config's `<ca>` and no host name — OpenVPN never matches the
//! remote's name — then, on the server's own certificate,
//! `remote-cert-tls server` (server key usage bits present, extended key usage
//! TLS Web Server Authentication) and `verify-x509-name` (complete Subject DN,
//! Common Name, or Common Name prefix).

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::server::ParsedCertificate;
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use super::config::X509Name;

#[derive(Debug)]
pub(super) struct ServerVerifier {
    roots: RootCertStore,
    name: Option<X509Name>,
    server_usage: bool,
    provider: Arc<CryptoProvider>,
}

impl ServerVerifier {
    pub(super) fn new(
        ca: &[CertificateDer<'static>],
        name: Option<X509Name>,
        server_usage: bool,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        let (added, _) = roots.add_parsable_certificates(ca.iter().cloned());
        if added == 0 {
            return Err("<ca> holds no usable certificate".into());
        }
        Ok(Self {
            roots,
            name,
            server_usage,
            provider,
        })
    }
}

fn refuse(reason: &str) -> rustls::Error {
    rustls::Error::General(format!("OpenVPN server certificate: {reason}"))
}

impl ServerCertVerifier for ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let parsed = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        let leaf = Leaf::parse(end_entity.as_ref()).ok_or_else(|| refuse("unreadable"))?;
        if self.server_usage && !(leaf.key_usage && leaf.server_auth) {
            return Err(refuse(
                "remote-cert-tls server wants server key usage and TLS Web Server Authentication",
            ));
        }
        match &self.name {
            None => {}
            Some(X509Name::Subject(expected)) => {
                if &leaf.subject != expected {
                    return Err(refuse(&format!(
                        "subject {:?} fails verify-x509-name",
                        leaf.subject
                    )));
                }
            }
            Some(X509Name::CommonName(expected)) => {
                if leaf.common_name.as_deref() != Some(expected.as_str()) {
                    return Err(refuse(&format!(
                        "common name {:?} fails verify-x509-name",
                        leaf.common_name.unwrap_or_default()
                    )));
                }
            }
            Some(X509Name::CommonNamePrefix(prefix)) => {
                if !leaf
                    .common_name
                    .as_deref()
                    .is_some_and(|name| name.starts_with(prefix.as_str()))
                {
                    return Err(refuse(&format!(
                        "common name {:?} fails verify-x509-name",
                        leaf.common_name.unwrap_or_default()
                    )));
                }
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// What the checks read from the server's certificate (RFC 5280 §4.1).
#[derive(Debug, Default, PartialEq, Eq)]
struct Leaf {
    /// Complete Subject DN formatted like OpenSSL `XN_FLAG_SEP_CPLUS_SPC | XN_FLAG_FN_SN`.
    subject: String,
    /// The subject's last common name, as OpenSSL's lookup returns it.
    common_name: Option<String>,
    key_usage: bool,
    server_auth: bool,
}

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SURNAME: &[u8] = &[0x55, 0x04, 0x04];
const OID_SERIAL_NUMBER: &[u8] = &[0x55, 0x04, 0x05];
const OID_COUNTRY_NAME: &[u8] = &[0x55, 0x04, 0x06];
const OID_LOCALITY_NAME: &[u8] = &[0x55, 0x04, 0x07];
const OID_STATE_OR_PROVINCE_NAME: &[u8] = &[0x55, 0x04, 0x08];
const OID_STREET_ADDRESS: &[u8] = &[0x55, 0x04, 0x09];
const OID_ORGANIZATION_NAME: &[u8] = &[0x55, 0x04, 0x0a];
const OID_ORGANIZATIONAL_UNIT_NAME: &[u8] = &[0x55, 0x04, 0x0b];
const OID_TITLE: &[u8] = &[0x55, 0x04, 0x0c];
const OID_GIVEN_NAME: &[u8] = &[0x55, 0x04, 0x2a];
const OID_EMAIL_ADDRESS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];
const OID_USER_ID: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01];
const OID_DOMAIN_COMPONENT: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19];

const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// TLS server KeyUsage bits accepted by OpenVPN `remote-cert-tls server`:
/// `digitalSignature` (bit 0 = `0x80`), `keyEncipherment` (bit 2 = `0x20`),
/// or `keyAgreement` (bit 4 = `0x08`).
const SERVER_KEY_USAGE_MASK: u8 = 0x80 | 0x20 | 0x08;

fn oid_short_name(oid: &[u8]) -> Option<&'static str> {
    match oid {
        OID_COMMON_NAME => Some("CN"),
        OID_SURNAME => Some("SN"),
        OID_SERIAL_NUMBER => Some("serialNumber"),
        OID_COUNTRY_NAME => Some("C"),
        OID_LOCALITY_NAME => Some("L"),
        OID_STATE_OR_PROVINCE_NAME => Some("ST"),
        OID_STREET_ADDRESS => Some("street"),
        OID_ORGANIZATION_NAME => Some("O"),
        OID_ORGANIZATIONAL_UNIT_NAME => Some("OU"),
        OID_TITLE => Some("title"),
        OID_GIVEN_NAME => Some("GN"),
        OID_EMAIL_ADDRESS => Some("emailAddress"),
        OID_USER_ID => Some("UID"),
        OID_DOMAIN_COMPONENT => Some("DC"),
        _ => None,
    }
}

fn format_oid(oid: &[u8]) -> Option<String> {
    let (&first, rest) = oid.split_first()?;
    let arc0 = first / 40;
    let arc1 = if arc0 < 2 {
        u64::from(first % 40)
    } else {
        u64::from(first - 80)
    };
    let mut out = format!("{}.{arc1}", arc0.min(2));
    let mut current = 0_u64;
    let mut in_arc = false;
    for &byte in rest {
        current = current
            .checked_shl(7)?
            .checked_add(u64::from(byte & 0x7f))?;
        in_arc = byte & 0x80 != 0;
        if !in_arc {
            out.push('.');
            out.push_str(&current.to_string());
            current = 0;
        }
    }
    (!in_arc).then_some(out)
}

/// Decodes an ASN.1 string value (RFC 5280 `DirectoryString`, `IA5String`,
/// `NumericString`, or `VisibleString`) into UTF-8 text.
fn asn1_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        // UTF8String
        0x0c => std::str::from_utf8(bytes).ok().map(str::to_owned),
        // NumericString, PrintableString, IA5String, VisibleString
        0x12 | 0x13 | 0x16 | 0x1a => bytes
            .is_ascii()
            .then(|| std::str::from_utf8(bytes).ok().map(str::to_owned))
            .flatten(),
        // TeletexString / T61String (Latin-1 under OpenSSL UTF-8 conversion)
        0x14 => Some(bytes.iter().map(|&byte| char::from(byte)).collect()),
        // BMPString (UCS-2 / UTF-16BE)
        0x1e => {
            if bytes.len() % 2 != 0 {
                return None;
            }
            let units = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]));
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
        }
        // UniversalString (UCS-4 / UTF-32BE)
        0x1c => {
            if bytes.len() % 4 != 0 {
                return None;
            }
            bytes
                .chunks_exact(4)
                .map(|quad| {
                    char::from_u32(u32::from_be_bytes([quad[0], quad[1], quad[2], quad[3]]))
                })
                .collect()
        }
        _ => None,
    }
}

fn has_server_key_usage(ext_value: &[u8]) -> Option<bool> {
    let (tag, bit_string, rest) = element(ext_value)?;
    if tag != 0x03 || !rest.is_empty() {
        return None;
    }
    let (&unused_bits, bits) = bit_string.split_first()?;
    if unused_bits > 7 {
        return None;
    }
    if bits.is_empty() {
        return (unused_bits == 0).then_some(false);
    }
    let unused_mask = (1_u8 << unused_bits) - 1;
    if bits.last()? & unused_mask != 0 {
        return None;
    }
    Some(bits[0] & SERVER_KEY_USAGE_MASK != 0)
}

/// One DER element: its tag, its contents and what follows it.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count]
            .iter()
            .fold(0_usize, |length, &byte| length << 8 | byte as usize);
        (length, &rest[count..])
    };
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

/// The elements of a constructed value.
fn elements(mut input: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, value, rest) = element(input)?;
        input = rest;
        Some((tag, value))
    })
}

impl Leaf {
    fn parse(der: &[u8]) -> Option<Self> {
        let (0x30, certificate, _) = element(der)? else {
            return None;
        };
        let (0x30, tbs, _) = element(certificate)? else {
            return None;
        };
        let mut fields = elements(tbs).peekable();
        // version [0], serial, signature, issuer, validity, subject.
        if fields.peek()?.0 == 0xa0 {
            fields.next();
        }
        let (0x30, subject) = fields.nth(4)? else {
            return None;
        };
        let mut leaf = Leaf::default();
        let mut subject_rdns = Vec::new();
        for (set_tag, set) in elements(subject) {
            if set_tag != 0x31 {
                return None;
            }
            let mut rdn_parts = Vec::new();
            for (attr_tag, attribute) in elements(set) {
                if attr_tag != 0x30 {
                    return None;
                }
                let mut parts = elements(attribute);
                let (0x06, oid) = parts.next()? else {
                    return None;
                };
                let (value_tag, value) = parts.next()?;
                let text = asn1_string(value_tag, value)?;
                if oid == OID_COMMON_NAME {
                    leaf.common_name = Some(text.clone());
                }
                let name = match oid_short_name(oid) {
                    Some(short) => short.to_owned(),
                    None => format_oid(oid)?,
                };
                rdn_parts.push(format!("{name}={text}"));
            }
            if !rdn_parts.is_empty() {
                subject_rdns.push(rdn_parts.join(" + "));
            }
        }
        leaf.subject = subject_rdns.join(", ");
        // subjectPublicKeyInfo, then the optional unique ids and [3] extensions.
        for (tag, value) in fields.skip(1) {
            if tag != 0xa3 {
                continue;
            }
            let (0x30, extensions, _) = element(value)? else {
                return None;
            };
            for (ext_tag, extension) in elements(extensions) {
                if ext_tag != 0x30 {
                    return None;
                }
                let mut parts = elements(extension);
                let (0x06, oid) = parts.next()? else {
                    return None;
                };
                let mut contents = parts.next()?;
                if contents.0 == 0x01 {
                    contents = parts.next()?;
                }
                if contents.0 != 0x04 {
                    return None;
                }
                if oid == OID_KEY_USAGE {
                    leaf.key_usage = has_server_key_usage(contents.1)?;
                } else if oid == OID_EXTENDED_KEY_USAGE {
                    let (0x30, usages, rest) = element(contents.1)? else {
                        return None;
                    };
                    if !rest.is_empty() {
                        return None;
                    }
                    leaf.server_auth = elements(usages)
                        .any(|(tag, usage)| tag == 0x06 && usage == OID_SERVER_AUTH);
                }
            }
        }
        Some(leaf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate(
        name: &str,
        usages: &[rcgen::ExtendedKeyUsagePurpose],
        key_usages: &[rcgen::KeyUsagePurpose],
    ) -> Vec<u8> {
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Example");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.extended_key_usages = usages.to_vec();
        params.key_usages = key_usages.to_vec();
        params.self_signed(&key_pair).unwrap().der().to_vec()
    }

    #[test]
    fn the_leaf_check_reads_subject_common_name_and_server_key_usage_bits() {
        let server = certificate(
            "server_sWFnLzeFMEgeiTSj",
            &[rcgen::ExtendedKeyUsagePurpose::ServerAuth],
            &[rcgen::KeyUsagePurpose::DigitalSignature],
        );
        assert_eq!(
            Leaf::parse(&server),
            Some(Leaf {
                subject: "CN=server_sWFnLzeFMEgeiTSj, O=Example".into(),
                common_name: Some("server_sWFnLzeFMEgeiTSj".into()),
                key_usage: true,
                server_auth: true,
            })
        );
        let client = certificate("client", &[rcgen::ExtendedKeyUsagePurpose::ClientAuth], &[]);
        assert_eq!(
            Leaf::parse(&client),
            Some(Leaf {
                subject: "CN=client, O=Example".into(),
                common_name: Some("client".into()),
                key_usage: false,
                server_auth: false,
            })
        );

        // Non-server KeyUsage bits (e.g. keyCertSign/cRLSign or dataEncipherment alone)
        // must not satisfy `remote-cert-tls server`.
        let non_server_ku = certificate(
            "wrong_ku",
            &[rcgen::ExtendedKeyUsagePurpose::ServerAuth],
            &[
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
                rcgen::KeyUsagePurpose::DataEncipherment,
            ],
        );
        let parsed = Leaf::parse(&non_server_ku).unwrap();
        assert!(!parsed.key_usage);
        assert!(parsed.server_auth);

        for accepted in [
            rcgen::KeyUsagePurpose::KeyEncipherment,
            rcgen::KeyUsagePurpose::KeyAgreement,
        ] {
            let valid = certificate(
                "ok_ku",
                &[rcgen::ExtendedKeyUsagePurpose::ServerAuth],
                &[accepted],
            );
            assert!(Leaf::parse(&valid).unwrap().key_usage);
        }

        assert_eq!(Leaf::parse(&server[..40]), None);
    }

    #[test]
    fn asn1_directory_strings_and_subject_matching_work_across_encodings() {
        // PrintableString, TeletexString (Latin-1), BMPString (UTF-16BE), UniversalString (UTF-32BE).
        assert_eq!(
            asn1_string(0x13, b"vpn-server-01"),
            Some("vpn-server-01".into())
        );
        assert_eq!(asn1_string(0x13, &[0xff]), None);
        assert_eq!(
            asn1_string(0x14, &[b'c', b'a', b'f', 0xe9]),
            Some("café".into())
        );
        assert_eq!(
            asn1_string(0x1e, &[0x00, b'v', 0x00, b'p', 0x00, b'n']),
            Some("vpn".into())
        );
        assert_eq!(asn1_string(0x1e, &[0x00]), None);
        assert_eq!(
            asn1_string(0x1c, &[0, 0, 0, b'o', 0, 0, 0, b'k']),
            Some("ok".into())
        );

        let key_pair = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CountryName, "US");
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Example");
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            rcgen::DnValue::BmpString(rcgen::BmpString::try_from("srv_bmp").unwrap()),
        );
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.self_signed(&key_pair).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let now = UnixTime::now();

        let parsed_bmp = Leaf::parse(cert.der()).unwrap();
        assert_eq!(parsed_bmp.common_name.as_deref(), Some("srv_bmp"));
        assert!(parsed_bmp.subject.contains("CN=srv_bmp"));
        let subject_ok = ServerVerifier::new(
            std::slice::from_ref(cert.der()),
            Some(X509Name::Subject(parsed_bmp.subject)),
            true,
            provider.clone(),
        )
        .unwrap();
        assert!(subject_ok
            .verify_server_cert(
                cert.der(),
                &[],
                &ServerName::try_from("openvpn").unwrap(),
                &[],
                now,
            )
            .is_ok());

        // Passing only CN when `X509Name::Subject` is active must fail.
        let subject_mismatch = ServerVerifier::new(
            std::slice::from_ref(cert.der()),
            Some(X509Name::Subject("srv_bmp".into())),
            true,
            provider.clone(),
        )
        .unwrap();
        assert!(subject_mismatch
            .verify_server_cert(
                cert.der(),
                &[],
                &ServerName::try_from("openvpn").unwrap(),
                &[],
                now,
            )
            .is_err());

        let cn_ok = ServerVerifier::new(
            std::slice::from_ref(cert.der()),
            Some(X509Name::CommonName("srv_bmp".into())),
            true,
            provider,
        )
        .unwrap();
        assert!(cn_ok
            .verify_server_cert(
                cert.der(),
                &[],
                &ServerName::try_from("openvpn").unwrap(),
                &[],
                now,
            )
            .is_ok());
    }
}
