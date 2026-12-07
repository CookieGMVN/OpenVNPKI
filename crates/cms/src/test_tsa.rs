//! A fake RFC 3161 timestamp authority for tests. Not for production: its
//! key is published in this file and protects nothing.

use der::asn1::{Any, OctetString, Uint};
use der::{Decode, Encode, Sequence};
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::SignatureEncoding;
use rsa::signature::hazmat::PrehashSigner;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::serial_number::SerialNumber;

use crate::asn1::{ContentInfo, EssCertId, ID_AA_SIGNING_CERT, ID_CT_TST_INFO, SigningCertificate};
use crate::signed_data::build_signed_data_with;
use crate::signed_data::{BuildOptions, KeyAlg, attrs_with_ess, attrs_with_type};
use crate::tsp::{
    MessageImprint, PkiStatusInfo, TimeStampResp, TstInfo, decode_request, sha256_alg,
};

const RSA_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDWJtuqKQYrANbw\n\
qQHVZf3feoT0aP9mwZFoIk9me1al5sl41wHp46/hVzXzwQi8Zpelj3OG/k5zt3jE\n\
ty/X0rOs9vdxN/CcFcooit2YAiOXarXk8byf1cBpNQ9biNYl5w7NlunH3o8hhySB\n\
/k633jqYb2IK66QTlFcfVY5Et25Hg4Ob4wQiYOHSZ3PZfIa79W8QErUeBPnH6Jxq\n\
R72FQEx24Iai1nRaTrb3zM0si2eN3c70H1XAzuGXqUU97WMn6GC6H6a5WbveGRBT\n\
HmKRMXOXAl+JYwTwYjyWKeFHxq0MVjyw3uW3cAdDZeJegj+r+C13poAABwWB20pN\n\
/4iAuBplAgMBAAECggEADRXnmcnzHR5qbomxOZLcygf7RvusfDZV63+fNkNRRoa9\n\
PF5M+Qz8jV/YxYnVKL1PGmLTMRuUe83T+hc50UMIJMicKEWotOzq7a0bQG4vB7ym\n\
8TP+mI4FOW3bKqFy+R1u4jaiFzWyWB7hJvVSZjn/fsWIP45pt/g6QPP8zcD0ouIZ\n\
0Rc3VjCHDfLSflLmgDv6iLYTVR8Scwcy/5zYfMjIfaTe2rCC70zw1ERm/S3Cl7Vn\n\
9sGsBtlB3ddga4pyH1QOj2sEO9Yi0a23Mb/sSj5h3OCxKHhJgt2t/EQXIgcMHY/c\n\
/39p923yUa0YqXkoc9jywSigOqvE+JBQonHvPmLiwQKBgQD1UEsBI/bcmWlqRU0R\n\
qF83eFEuh5lBXYBC3phcviRCUFOnRNU7pYsFG6Nv+Tu4velo0Q00Vz/YkypkksLN\n\
xa8kSpiJaK5why9zLtwjSkeiG4cZYD0lmEFYWL/Tv114Zi4IAGBNUyEMWoplrrTU\n\
vp/wdwA+770/PNCVFJD9mEjzwQKBgQDfew1OUk+KBBhyvVsM89k0tZN8KmQDPwS7\n\
9lXj4htKz9OXc3tqNUU+o9qcejd8N19M09y6biuA5S1hhKzO0KPnrPuuOaMeIkLm\n\
p3+LiUpPFPCEzc4xWjyMpHWXwD1M1p1pY9NI1vS/Ys2VKo2jtwzyhr+uz+y4VA6W\n\
5VIzSVa/pQKBgQDH8HxhXpWqsOMJOZiaBrgsdsT7/or7iqCqX9Cg7lyRK/UyhNii\n\
t8c6D4/DCMkTRr5BrvlrKp2gADpyJGff3PplwuLWQ9rBXn1fDNdhb/44cuVG2nib\n\
9p9zyUn35KXjJqzn2p6jB1kNP5JDVASQzRmAnQ03PqDpNMDwcQXHm2ICQQKBgAih\n\
dPMYZK/81oDf5TtL05CgjpCWBoTFk0Y7DjgdzFYITrCjqhmA8yqnI1M1uRzX+ps5\n\
92VPyehRcX45pH7cOehBmvqwiScpxZGo2FkoNTF2qo9Gb3cieAIqe8wfhX6JL00Z\n\
qNhATPVzOGNRYGT5NcvL/m0e5JJ91I5pTtJiO7JtAoGBAJENMu7DaxyHuDoU+wBC\n\
uuF5LlmFsB1MJLL3H32ZyKECmJde/f/J+L1daDTgNliQmXAXs+YZPzeFdGDrm3UX\n\
eKc9mVAtN6SO0KDQLYCqmFLlBUs1bWb0BPFeHXmePoLLEQ8UiMR9VGADA0/rEoPj\n\
OKtsows015YYVFPt3XXNBOzS\n\
-----END PRIVATE KEY-----\n\
";
/// What the fake authority does wrong, or differently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tweak {
    /// A correct response.
    None,
    WrongNonce,
    WrongImprint,
    /// Status `rejection`, no token.
    Rejected,
    /// The signer certificate has no timeStamping extended key usage.
    NoEku,
    /// genTime one hour ago.
    OldTime,
    /// genTime with fractional seconds, as RFC 3161 allows.
    FractionalTime,
    /// The v1 `signingCertificate` attribute with `issuerSerial`, and a
    /// second certificate in the SignedData, as some real authorities send.
    V1EssChain,
    /// Like `V1EssChain`, but the certificate hash is wrong.
    V1EssWrongHash,
    /// The signer is identified by subjectKeyIdentifier.
    SkiSid,
}

pub struct FakeTsa {
    sk: rsa::pkcs1v15::SigningKey<Sha256>,
    cert: Vec<u8>,
    cert_no_eku: Vec<u8>,
    /// Another certificate, for the chain in the SignedData.
    other_cert: Vec<u8>,
}

#[derive(Sequence)]
struct IssuerSerial {
    issuer: Vec<GeneralName>,
    serial_number: SerialNumber,
}

impl Default for FakeTsa {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeTsa {
    pub fn new() -> FakeTsa {
        let key =
            rcgen::KeyPair::from_pem_and_sign_algo(RSA_KEY_PEM, &rcgen::PKCS_RSA_SHA256).unwrap();
        let cert = |cn: &str, eku: bool| {
            let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, cn);
            if eku {
                // SEQUENCE { id-kp-timeStamping }, marked critical.
                let value = [
                    0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08,
                ];
                let mut ext =
                    rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 37], value.to_vec());
                ext.set_criticality(true);
                params.custom_extensions.push(ext);
            }
            params.self_signed(&key).unwrap().der().to_vec()
        };
        let sk = rsa::PrivateKey::from_pkcs8_pem(RSA_KEY_PEM).unwrap();
        FakeTsa {
            sk: rsa::pkcs1v15::SigningKey::<Sha256>::new(sk),
            cert: cert("Fake TSA", true),
            cert_no_eku: cert("Fake TSA", false),
            other_cert: cert("Fake CA", false),
        }
    }

    /// Answers a TimeStampReq as a TimeStampResp, with `tweak` applied.
    pub fn respond(&self, req_der: &[u8], tweak: Tweak) -> Vec<u8> {
        let (nonce, imprint, _) = decode_request(req_der).expect("a request from ts_request");
        if tweak == Tweak::Rejected {
            return resp(2, None);
        }
        let mut imprint = imprint;
        if tweak == Tweak::WrongImprint {
            imprint[0] ^= 1;
        }
        let nonce = if tweak == Tweak::WrongNonce {
            nonce ^ 1
        } else {
            nonce
        };
        let now = OffsetDateTime::now_utc();
        let (when, fraction) = match tweak {
            Tweak::OldTime => (now - time::Duration::hours(1), false),
            Tweak::FractionalTime => (now, true),
            _ => (now, false),
        };
        let info = TstInfo {
            version: 1,
            policy: const_oid::ObjectIdentifier::new_unwrap("1.2.3.4.1"),
            message_imprint: MessageImprint {
                hash_alg: sha256_alg(),
                hashed_message: OctetString::new(imprint.to_vec()).unwrap(),
            },
            serial_number: Uint::new(&[1, 2, 3]).unwrap(),
            gen_time: gen_time(when, fraction),
            accuracy: None,
            ordering: None,
            nonce: Some(Uint::new(&nonce.to_be_bytes()).unwrap()),
            tsa: None,
            extensions: None,
        }
        .to_der()
        .unwrap();

        let cert = if tweak == Tweak::NoEku {
            &self.cert_no_eku
        } else {
            &self.cert
        };
        let digest: [u8; 32] = Sha256::digest(&info).into();
        let mut opts = BuildOptions::default();
        let attrs = match tweak {
            Tweak::V1EssChain | Tweak::V1EssWrongHash => {
                let parsed = Certificate::from_der(cert).unwrap();
                let issuer_serial = IssuerSerial {
                    issuer: vec![GeneralName::DirectoryName(
                        parsed.tbs_certificate().issuer().clone(),
                    )],
                    serial_number: parsed.tbs_certificate().serial_number().clone(),
                };
                let mut hash = Sha1::digest(cert).to_vec();
                if tweak == Tweak::V1EssWrongHash {
                    hash[0] ^= 1;
                }
                let ess = SigningCertificate {
                    certs: vec![EssCertId {
                        cert_hash: OctetString::new(hash).unwrap(),
                        issuer_serial: Some(
                            Any::from_der(&issuer_serial.to_der().unwrap()).unwrap(),
                        ),
                    }],
                    policies: None,
                };
                opts.extra_certs.push(self.other_cert.clone());
                attrs_with_ess(
                    ID_CT_TST_INFO,
                    &digest,
                    ID_AA_SIGNING_CERT,
                    &ess.to_der().unwrap(),
                )
            }
            _ => attrs_with_type(ID_CT_TST_INFO, &digest, cert),
        }
        .unwrap();
        if tweak == Tweak::SkiSid {
            let parsed = Certificate::from_der(cert).unwrap();
            let key = parsed
                .tbs_certificate()
                .subject_public_key_info()
                .subject_public_key
                .raw_bytes();
            opts.ski_sid = Some(Sha1::digest(key).to_vec());
        }
        let sig = self.sk.sign_prehash(&attrs.digest).unwrap().to_vec();
        let token = build_signed_data_with(
            ID_CT_TST_INFO,
            Some(&info),
            &attrs,
            &sig,
            cert,
            KeyAlg::Rsa,
            None,
            &opts,
        )
        .unwrap();
        ContentInfo::from_der(&token).unwrap();
        resp(0, Some(Any::from_der(&token).unwrap()))
    }
}

fn resp(status: u8, token: Option<Any>) -> Vec<u8> {
    TimeStampResp {
        status: PkiStatusInfo {
            status,
            status_string: None,
            fail_info: None,
        },
        token,
    }
    .to_der()
    .unwrap()
}

/// A GeneralizedTime value; `fraction` adds milliseconds.
fn gen_time(t: OffsetDateTime, fraction: bool) -> Any {
    let mut s = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    if fraction {
        s.push_str(&format!(".{:03}", t.millisecond()));
    }
    s.push('Z');
    Any::new(der::Tag::GeneralizedTime, s.into_bytes()).unwrap()
}
