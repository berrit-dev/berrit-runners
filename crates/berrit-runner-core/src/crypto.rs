//! Pure Rust hybrid post-quantum (ML-DSA-65 / FIPS 204) + classical (Ed25519) runner cryptography.
//!
//! Interoperates cleanly with OpenSSL 3.5+ (`openssl genpkey -algorithm ML-DSA-65` and
//! `-algorithm ED25519`) as well as Berrit's server-side verification (`berrit-core::runners::keys`).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::Signer as _;
use ed25519_dalek::pkcs8::{
    DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _,
};
use ml_dsa::pkcs8::der::{Reader as _, SliceReader};
use ml_dsa::pkcs8::spki::AssociatedAlgorithmIdentifier as _;
use ml_dsa::pkcs8::{
    DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _,
    PrivateKeyInfoRef,
};
use ml_dsa::signature::{Keypair as _, Verifier as _};
use ml_dsa::{
    MlDsa65, Signature as MlSignature, SigningKey as MlSigningKey, VerifyingKey as MlVerifyingKey,
};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

pub use crate::protocol::Holder;
use crate::protocol::{RunnerKeysPayload, SessionProve};

const PUBLIC_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PUBLIC_END: &str = "-----END PUBLIC KEY-----";
const PRIVATE_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PRIVATE_END: &str = "-----END PRIVATE KEY-----";

/// One of the two hybrid algorithms used by Berrit runners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    MlDsa65,
    Ed25519,
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::Ed25519 => "Ed25519",
        })
    }
}

/// Errors returned during hybrid key parsing, serialization, or signature verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("{algorithm} field contains a private key; public SPKI PEM is required")]
    PrivateKeyInPublicField { algorithm: Algorithm },
    #[error("{algorithm} field contains a public key; PKCS#8 private key PEM is required")]
    PublicKeyInPrivateField { algorithm: Algorithm },
    #[error("invalid {algorithm} PEM: {detail}")]
    InvalidPem {
        algorithm: Algorithm,
        detail: &'static str,
    },
    #[error("invalid {algorithm} key material")]
    InvalidKey { algorithm: Algorithm },
    #[error("Ed25519 public key has small order (weak key)")]
    WeakEd25519Key,
    #[error("ML-DSA-65 PKCS#8 `both` key has inconsistent seed and expanded key")]
    InconsistentMlDsaExpandedKey,
    #[error("failed to encode {algorithm} key to DER")]
    EncodeFailed { algorithm: Algorithm },
    #[error("invalid {algorithm} signature")]
    InvalidSignature { algorithm: Algorithm },
}

/// Exact session signing message: `"berrit <holder> <id> <nonce>"` (lowercase hyphenated UUID,
/// single ASCII spaces, no trailing newline).
#[must_use]
pub fn session_signing_payload(holder: Holder, id: Uuid, nonce: &str) -> Vec<u8> {
    format!("berrit {holder} {id} {nonce}").into_bytes()
}

/// A runner's hybrid ML-DSA-65 + Ed25519 private keypair.
///
/// Key generation takes explicit 32-byte seeds so `berrit-runner-core` remains strictly zero-IO
/// and deterministic; OS randomness belongs in the binary crate.
#[derive(Clone)]
pub struct RunnerKeypair {
    ml_dsa_65: MlSigningKey<MlDsa65>,
    ed25519: ed25519_dalek::SigningKey,
}

impl fmt::Debug for RunnerKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunnerKeypair")
            .field("ml_dsa_65", &"[REDACTED]")
            .field("ed25519", &"[REDACTED]")
            .finish()
    }
}

impl RunnerKeypair {
    /// Deterministically constructs a hybrid keypair from 32-byte ML-DSA-65 and Ed25519 seeds.
    #[must_use]
    pub fn from_seeds(mut ml_seed: [u8; 32], mut ed_seed: [u8; 32]) -> Self {
        let mut ml_seed_arr = Zeroizing::new(ml_dsa::B32::default());
        ml_seed_arr.as_mut_slice().copy_from_slice(&ml_seed);
        ml_seed.zeroize();

        let mut ed_seed_arr = Zeroizing::new([0u8; 32]);
        ed_seed_arr.copy_from_slice(&ed_seed);
        ed_seed.zeroize();

        let ml_dsa_65 = MlSigningKey::<MlDsa65>::from_seed(&ml_seed_arr);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed_seed_arr);
        Self { ml_dsa_65, ed25519 }
    }

    /// Parses a hybrid keypair from RFC 5958 PKCS#8 `-----BEGIN PRIVATE KEY-----` PEM strings.
    ///
    /// For ML-DSA-65, accepts both RFC 9881 `seed` (`[0] IMPLICIT OCTET STRING`) and OpenSSL 3.5's
    /// default `both` (`SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }`) encodings,
    /// verifying seed/expanded-key consistency in constant time.
    ///
    /// # Errors
    /// Returns [`CryptoError`] if either PEM is malformed, holds a public key, fails PKCS#8
    /// parsing, fails ML-DSA-65 `both` consistency validation, or yields a weak Ed25519 key.
    pub fn from_private_pems(ml_pem: &str, ed_pem: &str) -> Result<Self, CryptoError> {
        let ml_der = decode_private_pem(Algorithm::MlDsa65, ml_pem)?;
        let ed_der = decode_private_pem(Algorithm::Ed25519, ed_pem)?;

        let ml_dsa_65 = parse_ml_dsa_65_private_der(&ml_der)?;
        let ed25519 = ed25519_dalek::SigningKey::from_pkcs8_der(&ed_der).map_err(|_| {
            CryptoError::InvalidKey {
                algorithm: Algorithm::Ed25519,
            }
        })?;
        if ed25519.verifying_key().is_weak() {
            return Err(CryptoError::WeakEd25519Key);
        }

        Ok(Self { ml_dsa_65, ed25519 })
    }

    /// Serializes both private keys to RFC 5958 PKCS#8 PEMs (64-character lines ending with `\n`),
    /// readable directly by OpenSSL 3.5+.
    ///
    /// # Errors
    /// Returns [`CryptoError::EncodeFailed`] if DER encoding fails.
    pub fn to_private_pems(&self) -> Result<(Zeroizing<String>, Zeroizing<String>), CryptoError> {
        let ml_doc = self
            .ml_dsa_65
            .to_pkcs8_der()
            .map_err(|_| CryptoError::EncodeFailed {
                algorithm: Algorithm::MlDsa65,
            })?;
        let ed_doc = self
            .ed25519
            .to_pkcs8_der()
            .map_err(|_| CryptoError::EncodeFailed {
                algorithm: Algorithm::Ed25519,
            })?;
        Ok((
            encode_pem_zeroizing(PRIVATE_BEGIN, PRIVATE_END, ml_doc.as_bytes()),
            encode_pem_zeroizing(PRIVATE_BEGIN, PRIVATE_END, ed_doc.as_bytes()),
        ))
    }

    /// Derives the normalized public keys and SHA-256 fingerprint for this keypair.
    ///
    /// # Errors
    /// Returns [`CryptoError`] if SPKI encoding fails or the Ed25519 key is weak.
    pub fn public_keys(&self) -> Result<RunnerPublicKeys, CryptoError> {
        let ml_der = self
            .ml_dsa_65
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| CryptoError::EncodeFailed {
                algorithm: Algorithm::MlDsa65,
            })?;
        let ed_der = self
            .ed25519
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| CryptoError::EncodeFailed {
                algorithm: Algorithm::Ed25519,
            })?;
        RunnerPublicKeys::from_spki_ders(ml_der.as_bytes(), ed_der.as_bytes())
    }

    /// Computes `SHA256:<base64(sha256(ml_spki_der || ed_spki_der))>`.
    ///
    /// # Errors
    /// Returns [`CryptoError`] if SPKI encoding fails.
    pub fn fingerprint(&self) -> Result<String, CryptoError> {
        self.public_keys().map(|pk| pk.fingerprint().to_owned())
    }

    /// Signs a session challenge (`berrit <holder> <id> <nonce>`) with both ML-DSA-65 and Ed25519.
    #[must_use]
    pub fn sign_session(&self, holder: Holder, id: Uuid, nonce: &str) -> SessionProve {
        let message = session_signing_payload(holder, id, nonce);
        let ml_sig = ml_dsa::signature::Signer::sign(&self.ml_dsa_65, &message).encode();
        let ed_sig = self.ed25519.sign(&message).to_bytes();
        SessionProve {
            nonce: nonce.to_owned(),
            ml_dsa_65: STANDARD.encode(ml_sig),
            ed25519: STANDARD.encode(ed_sig),
        }
    }
}

/// A parsed, validated pair of ML-DSA-65 + Ed25519 public keys with normalized RFC 7468 PEMs
/// and Berrit SHA-256 fingerprint.
#[derive(Debug, Clone)]
pub struct RunnerPublicKeys {
    ml_dsa_65: MlVerifyingKey<MlDsa65>,
    ed25519: ed25519_dalek::VerifyingKey,
    fingerprint: String,
    payload: RunnerKeysPayload,
}

impl RunnerPublicKeys {
    /// Parses and validates both SPKI public keys from PEM strings.
    ///
    /// Rejects private keys (`PRIVATE KEY-----`) and small-order (weak) Ed25519 keys, and
    /// normalizes both PEMs to 64-character RFC 7468 lines ending in `\n`.
    ///
    /// # Errors
    /// Returns [`CryptoError`] naming the failing algorithm and reason.
    pub fn from_pems(ml_pem: &str, ed_pem: &str) -> Result<Self, CryptoError> {
        let ml_der = decode_public_pem(Algorithm::MlDsa65, ml_pem)?;
        let ed_der = decode_public_pem(Algorithm::Ed25519, ed_pem)?;
        Self::from_spki_ders(&ml_der, &ed_der)
    }

    fn from_spki_ders(ml_der: &[u8], ed_der: &[u8]) -> Result<Self, CryptoError> {
        let ml_dsa_65 = MlVerifyingKey::<MlDsa65>::from_public_key_der(ml_der).map_err(|_| {
            CryptoError::InvalidKey {
                algorithm: Algorithm::MlDsa65,
            }
        })?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_public_key_der(ed_der).map_err(|_| {
            CryptoError::InvalidKey {
                algorithm: Algorithm::Ed25519,
            }
        })?;
        if ed25519.is_weak() {
            return Err(CryptoError::WeakEd25519Key);
        }
        let digest = Sha256::new()
            .chain_update(ml_der)
            .chain_update(ed_der)
            .finalize();
        Ok(Self {
            ml_dsa_65,
            ed25519,
            fingerprint: format!("SHA256:{}", STANDARD.encode(digest)),
            payload: RunnerKeysPayload {
                ml_dsa_65: encode_pem(PUBLIC_BEGIN, PUBLIC_END, ml_der),
                ed25519: encode_pem(PUBLIC_BEGIN, PUBLIC_END, ed_der),
            },
        })
    }

    /// Returns the normalized public key payload ready for `POST /orgs/{org}/runners`.
    #[must_use]
    pub fn payload(&self) -> &RunnerKeysPayload {
        &self.payload
    }

    /// Returns the normalized ML-DSA-65 SPKI PEM.
    #[must_use]
    pub fn ml_dsa_65_pem(&self) -> &str {
        &self.payload.ml_dsa_65
    }

    /// Returns the normalized Ed25519 SPKI PEM.
    #[must_use]
    pub fn ed25519_pem(&self) -> &str {
        &self.payload.ed25519
    }

    /// Returns `SHA256:<base64(sha256(ml_spki_der || ed_spki_der))>`.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Verifies both ML-DSA-65 and strict Ed25519 signatures over `berrit <holder> <id> <nonce>`.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidSignature`] naming the first failing algorithm (`MlDsa65`
    /// checked first, then `Ed25519`).
    pub fn verify_session(
        &self,
        holder: Holder,
        id: Uuid,
        prove: &SessionProve,
    ) -> Result<(), CryptoError> {
        let message = session_signing_payload(holder, id, &prove.nonce);
        let ml_ok = STANDARD
            .decode(&prove.ml_dsa_65)
            .ok()
            .and_then(|bytes| MlSignature::<MlDsa65>::try_from(bytes.as_slice()).ok())
            .is_some_and(|sig| self.ml_dsa_65.verify(&message, &sig).is_ok());
        if !ml_ok {
            return Err(CryptoError::InvalidSignature {
                algorithm: Algorithm::MlDsa65,
            });
        }
        let ed_ok = STANDARD
            .decode(&prove.ed25519)
            .ok()
            .and_then(|bytes| ed25519_dalek::Signature::from_slice(&bytes).ok())
            .is_some_and(|sig| self.ed25519.verify_strict(&message, &sig).is_ok());
        if !ed_ok {
            return Err(CryptoError::InvalidSignature {
                algorithm: Algorithm::Ed25519,
            });
        }
        Ok(())
    }
}

/// Parses an ML-DSA-65 PKCS#8 `PrivateKeyInfo` DER supporting both RFC 9881 `seed`
/// (`[0] IMPLICIT OCTET STRING (32)`) and OpenSSL 3.5 default `both`
/// (`SEQUENCE { seed OCTET STRING (32), expandedKey OCTET STRING (4032) }`).
fn parse_ml_dsa_65_private_der(der: &[u8]) -> Result<MlSigningKey<MlDsa65>, CryptoError> {
    if let Ok(sk) = MlSigningKey::<MlDsa65>::from_pkcs8_der(der) {
        return Ok(sk);
    }

    let invalid = || CryptoError::InvalidKey {
        algorithm: Algorithm::MlDsa65,
    };
    let info = PrivateKeyInfoRef::try_from(der).map_err(|_| invalid())?;
    info.algorithm
        .assert_algorithm_oid(MlDsa65::ALGORITHM_IDENTIFIER.oid)
        .map_err(|_| invalid())?;
    if info.algorithm.parameters.is_some() {
        return Err(invalid());
    }

    // Parse RFC 9881 `both`: SEQUENCE { seed OCTET STRING (32), expandedKey OCTET STRING (4032) }
    let mut reader = SliceReader::new(info.private_key.as_bytes()).map_err(|_| invalid())?;
    let (seed_bytes, expanded_bytes) = reader
        .sequence(|seq| {
            let seed = seq.decode::<&ml_dsa::pkcs8::der::asn1::OctetStringRef>()?;
            let expanded = seq.decode::<&ml_dsa::pkcs8::der::asn1::OctetStringRef>()?;
            Ok::<_, ml_dsa::pkcs8::der::Error>((seed.as_bytes(), expanded.as_bytes()))
        })
        .map_err(|_| invalid())?;
    reader.finish().map_err(|_| invalid())?;

    if seed_bytes.len() != 32 {
        return Err(invalid());
    }
    let mut ml_seed_arr = Zeroizing::new(ml_dsa::B32::default());
    ml_seed_arr.as_mut_slice().copy_from_slice(seed_bytes);
    let sk = MlSigningKey::<MlDsa65>::from_seed(&ml_seed_arr);
    drop(ml_seed_arr);

    // Verify seed-derived expanded key matches the encoded expanded key in constant time (RFC 9881 §6).
    #[allow(
        deprecated,
        reason = "RFC 9881 §6 requires verifying expandedKey matches seed in OpenSSL 3.5 `both` PKCS#8 keys"
    )]
    let mut derived_expanded = Zeroizing::new(sk.expanded_key().to_expanded());
    if derived_expanded.len() != expanded_bytes.len() {
        return Err(CryptoError::InconsistentMlDsaExpandedKey);
    }
    let mut diff: u8 = 0;
    for (&a, &b) in derived_expanded.iter().zip(expanded_bytes.iter()) {
        diff |= a ^ b;
    }
    derived_expanded.zeroize();
    if diff != 0 {
        return Err(CryptoError::InconsistentMlDsaExpandedKey);
    }

    Ok(sk)
}

fn decode_public_pem(algorithm: Algorithm, pem: &str) -> Result<Vec<u8>, CryptoError> {
    if pem.contains("PRIVATE KEY-----") {
        return Err(CryptoError::PrivateKeyInPublicField { algorithm });
    }
    let body = pem
        .trim()
        .strip_prefix(PUBLIC_BEGIN)
        .and_then(|s| s.strip_suffix(PUBLIC_END))
        .ok_or(CryptoError::InvalidPem {
            algorithm,
            detail: "missing PUBLIC KEY PEM boundaries",
        })?;
    let compact: String = body.split_ascii_whitespace().collect();
    STANDARD
        .decode(compact)
        .map_err(|_| CryptoError::InvalidPem {
            algorithm,
            detail: "invalid base64 body",
        })
}

fn decode_private_pem(algorithm: Algorithm, pem: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if pem.contains("PUBLIC KEY-----") {
        return Err(CryptoError::PublicKeyInPrivateField { algorithm });
    }
    let body = pem
        .trim()
        .strip_prefix(PRIVATE_BEGIN)
        .and_then(|s| s.strip_suffix(PRIVATE_END))
        .ok_or(CryptoError::InvalidPem {
            algorithm,
            detail: "missing PRIVATE KEY PEM boundaries",
        })?;
    let mut compact = Zeroizing::new(String::with_capacity(body.len()));
    for part in body.split_ascii_whitespace() {
        compact.push_str(part);
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(compact.len() / 4 * 3 + 3));
    STANDARD
        .decode_vec(compact.as_bytes(), &mut decoded)
        .map_err(|_| CryptoError::InvalidPem {
            algorithm,
            detail: "invalid base64 body",
        })?;
    Ok(decoded)
}

fn encode_pem(begin: &str, end: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut pem = String::with_capacity(begin.len() + end.len() + b64.len() + b64.len() / 64 + 4);
    pem.push_str(begin);
    pem.push('\n');
    for (i, ch) in b64.chars().enumerate() {
        if i > 0 && i % 64 == 0 {
            pem.push('\n');
        }
        pem.push(ch);
    }
    pem.push('\n');
    pem.push_str(end);
    pem.push('\n');
    pem
}

fn encode_pem_zeroizing(begin: &str, end: &str, der: &[u8]) -> Zeroizing<String> {
    let mut b64 = Zeroizing::new(String::with_capacity(der.len().div_ceil(3) * 4));
    STANDARD.encode_string(der, &mut b64);
    let mut pem = Zeroizing::new(String::with_capacity(
        begin.len() + end.len() + b64.len() + b64.len() / 64 + 4,
    ));
    pem.push_str(begin);
    pem.push('\n');
    for (i, ch) in b64.chars().enumerate() {
        if i > 0 && i % 64 == 0 {
            pem.push('\n');
        }
        pem.push(ch);
    }
    pem.push('\n');
    pem.push_str(end);
    pem.push('\n');
    pem
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const BERRIT_OPENSSL_UUID: &str = "0193b4c8-7f2e-7a51-9c3d-5e6f70819203";
    const BERRIT_OPENSSL_NONCE: &str = "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80=";
    const BERRIT_OPENSSL_FP: &str = "SHA256:7fmTryWqxLaL88NlQM+E3aKQ5NLzkVoCA8x3skPcKek=";

    fn crypto_proptest_config() -> ProptestConfig {
        let env_cases = std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(64);
        // Each ML-DSA-65 keygen+sign+verify takes ~2-5ms in opt-level=3; cap at 64 cases so
        // 1000-case nextest runs stay snappy while thoroughly exercising randomized seeds.
        ProptestConfig::with_cases(env_cases.min(64))
    }

    fn wrap_pem_with_width(begin: &str, end: &str, der: &[u8], width: usize) -> String {
        let b64 = STANDARD.encode(der);
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(width)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!("{begin}\n{}\n{end}\n", lines.join("\n"))
    }

    #[test]
    fn openssl_3_5_berrit_reference_keys_and_signatures_verify() {
        let ml_pub = include_str!("../testdata/openssl/ml.pub");
        let ed_pub = include_str!("../testdata/openssl/ed.pub");
        let keys = RunnerPublicKeys::from_pems(ml_pub, ed_pub).unwrap();
        assert_eq!(keys.ml_dsa_65_pem(), ml_pub);
        assert_eq!(keys.ed25519_pem(), ed_pub);
        assert_eq!(keys.fingerprint(), BERRIT_OPENSSL_FP);

        let id = Uuid::parse_str(BERRIT_OPENSSL_UUID).unwrap();
        let prove = SessionProve {
            nonce: BERRIT_OPENSSL_NONCE.to_owned(),
            ml_dsa_65: include_str!("../testdata/openssl/ml.sig").trim().to_owned(),
            ed25519: include_str!("../testdata/openssl/ed.sig").trim().to_owned(),
        };
        assert_eq!(keys.verify_session(Holder::Runner, id, &prove), Ok(()));
        assert_eq!(
            keys.verify_session(Holder::Operator, id, &prove),
            Err(CryptoError::InvalidSignature {
                algorithm: Algorithm::MlDsa65
            })
        );
    }

    #[test]
    fn openssl_3_5_genpkey_both_format_private_keys_interoperate() {
        let ml_priv = format!(
            "{PRIVATE_BEGIN}\n{}{PRIVATE_END}\n",
            include_str!("../testdata/openssl/genpkey_ml.b64")
        );
        let ed_priv = format!(
            "{PRIVATE_BEGIN}\n{}{PRIVATE_END}\n",
            include_str!("../testdata/openssl/genpkey_ed.b64")
        );
        let expected_ml_pub = include_str!("../testdata/openssl/genpkey_ml.pub");
        let expected_ed_pub = include_str!("../testdata/openssl/genpkey_ed.pub");
        let expected_fp = include_str!("../testdata/openssl/genpkey_fp.txt").trim();

        let kp = RunnerKeypair::from_private_pems(&ml_priv, &ed_priv).unwrap();
        let pub_keys = kp.public_keys().unwrap();
        assert_eq!(pub_keys.ml_dsa_65_pem(), expected_ml_pub);
        assert_eq!(pub_keys.ed25519_pem(), expected_ed_pub);
        assert_eq!(pub_keys.fingerprint(), expected_fp);
        assert_eq!(kp.fingerprint().unwrap(), expected_fp);

        // Verify OpenSSL 3.5 signatures produced with these exact private keys.
        let id = Uuid::parse_str(BERRIT_OPENSSL_UUID).unwrap();
        let openssl_prove = SessionProve {
            nonce: BERRIT_OPENSSL_NONCE.to_owned(),
            ml_dsa_65: include_str!("../testdata/openssl/genpkey_ml.sig")
                .trim()
                .to_owned(),
            ed25519: include_str!("../testdata/openssl/genpkey_ed.sig")
                .trim()
                .to_owned(),
        };
        assert_eq!(
            pub_keys.verify_session(Holder::Runner, id, &openssl_prove),
            Ok(())
        );

        // Our own signatures from the loaded keypair verify against OpenSSL's public keys.
        let our_prove = kp.sign_session(Holder::Runner, id, BERRIT_OPENSSL_NONCE);
        assert_eq!(
            pub_keys.verify_session(Holder::Runner, id, &our_prove),
            Ok(())
        );

        // Round-trip via our canonical seed-only PKCS#8 PEM export.
        let (re_ml, re_ed) = kp.to_private_pems().unwrap();
        let reloaded = RunnerKeypair::from_private_pems(&re_ml, &re_ed).unwrap();
        assert_eq!(reloaded.fingerprint().unwrap(), expected_fp);

        // Tampering with the expanded key inside OpenSSL's `both` PKCS#8 DER must be rejected.
        let mut ml_der = decode_private_pem(Algorithm::MlDsa65, &ml_priv).unwrap();
        let last_idx = ml_der.len() - 1;
        ml_der[last_idx] ^= 0x01;
        let tampered_pem = encode_pem(PRIVATE_BEGIN, PRIVATE_END, &ml_der);
        assert_eq!(
            RunnerKeypair::from_private_pems(&tampered_pem, &ed_priv).unwrap_err(),
            CryptoError::InconsistentMlDsaExpandedKey
        );
    }

    #[test]
    fn rejects_private_in_public_public_in_private_swapped_and_weak_keys() {
        let kp = RunnerKeypair::from_seeds([1; 32], [2; 32]);
        let (ml_priv, ed_priv) = kp.to_private_pems().unwrap();
        let pub_keys = kp.public_keys().unwrap();

        // Private keys passed to public parser
        assert_eq!(
            RunnerPublicKeys::from_pems(&ml_priv, pub_keys.ed25519_pem()).unwrap_err(),
            CryptoError::PrivateKeyInPublicField {
                algorithm: Algorithm::MlDsa65
            }
        );
        assert_eq!(
            RunnerPublicKeys::from_pems(pub_keys.ml_dsa_65_pem(), &ed_priv).unwrap_err(),
            CryptoError::PrivateKeyInPublicField {
                algorithm: Algorithm::Ed25519
            }
        );

        // Public keys passed to private parser
        assert_eq!(
            RunnerKeypair::from_private_pems(pub_keys.ml_dsa_65_pem(), &ed_priv).unwrap_err(),
            CryptoError::PublicKeyInPrivateField {
                algorithm: Algorithm::MlDsa65
            }
        );
        assert_eq!(
            RunnerKeypair::from_private_pems(&ml_priv, pub_keys.ed25519_pem()).unwrap_err(),
            CryptoError::PublicKeyInPrivateField {
                algorithm: Algorithm::Ed25519
            }
        );

        // Swapped keys
        assert!(matches!(
            RunnerPublicKeys::from_pems(pub_keys.ed25519_pem(), pub_keys.ml_dsa_65_pem()),
            Err(CryptoError::InvalidKey {
                algorithm: Algorithm::MlDsa65
            })
        ));
        assert!(matches!(
            RunnerKeypair::from_private_pems(&ed_priv, &ml_priv),
            Err(CryptoError::InvalidKey {
                algorithm: Algorithm::MlDsa65
            })
        ));

        // Weak Ed25519 identity point
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let weak = ed25519_dalek::VerifyingKey::from_bytes(&identity).unwrap();
        let weak_pem = encode_pem(
            PUBLIC_BEGIN,
            PUBLIC_END,
            weak.to_public_key_der().unwrap().as_bytes(),
        );
        assert_eq!(
            RunnerPublicKeys::from_pems(pub_keys.ml_dsa_65_pem(), &weak_pem).unwrap_err(),
            CryptoError::WeakEd25519Key
        );

        // Debug must redact key material
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn session_signing_payload_format_is_exact() {
        let id = Uuid::parse_str(BERRIT_OPENSSL_UUID).unwrap();
        assert_eq!(
            session_signing_payload(Holder::Runner, id, BERRIT_OPENSSL_NONCE),
            format!("berrit runner {BERRIT_OPENSSL_UUID} {BERRIT_OPENSSL_NONCE}").into_bytes()
        );
        assert_eq!(
            session_signing_payload(Holder::Operator, id, BERRIT_OPENSSL_NONCE),
            format!("berrit operator {BERRIT_OPENSSL_UUID} {BERRIT_OPENSSL_NONCE}").into_bytes()
        );
        assert_eq!(
            session_signing_payload(Holder::Manager, id, BERRIT_OPENSSL_NONCE),
            format!("berrit manager {BERRIT_OPENSSL_UUID} {BERRIT_OPENSSL_NONCE}").into_bytes()
        );
    }

    proptest! {
        #![proptest_config(crypto_proptest_config())]

        #[test]
        fn keypair_roundtrips_pems_normalizes_widths_and_verifies_sessions(
            ml_seed in any::<[u8; 32]>(),
            ed_seed in any::<[u8; 32]>(),
            other_seed in any::<[u8; 32]>(),
            width in 1usize..=76,
            holder in prop::sample::select(&Holder::ALL[..]),
            id_bits in any::<u128>(),
            nonce in "[A-Za-z0-9+/]{43}=",
            flip in any::<prop::sample::Index>(),
        ) {
            let kp = RunnerKeypair::from_seeds(ml_seed, ed_seed);
            let (ml_priv, ed_priv) = kp.to_private_pems().unwrap();
            let reloaded = RunnerKeypair::from_private_pems(&ml_priv, &ed_priv).unwrap();
            let pub_keys = kp.public_keys().unwrap();
            let reloaded_pub = reloaded.public_keys().unwrap();
            prop_assert_eq!(pub_keys.fingerprint(), reloaded_pub.fingerprint());
            prop_assert_eq!(pub_keys.payload(), reloaded_pub.payload());

            // Arbitrary PEM line widths normalize to canonical 64-char lines and identical fingerprint.
            let ml_der = decode_public_pem(Algorithm::MlDsa65, pub_keys.ml_dsa_65_pem()).unwrap();
            let ed_der = decode_public_pem(Algorithm::Ed25519, pub_keys.ed25519_pem()).unwrap();
            let rewrapped = RunnerPublicKeys::from_pems(
                &wrap_pem_with_width(PUBLIC_BEGIN, PUBLIC_END, &ml_der, width),
                &wrap_pem_with_width(PUBLIC_BEGIN, PUBLIC_END, &ed_der, width),
            )
            .unwrap();
            prop_assert_eq!(rewrapped.fingerprint(), pub_keys.fingerprint());
            prop_assert_eq!(rewrapped.payload(), pub_keys.payload());

            let id = Uuid::from_u128(id_bits);
            let prove = kp.sign_session(holder, id, &nonce);
            prop_assert_eq!(pub_keys.verify_session(holder, id, &prove), Ok(()));

            // Wrong holder or wrong UUID fails.
            let other_holder = match holder {
                Holder::Runner => Holder::Operator,
                Holder::Operator => Holder::Manager,
                Holder::Manager => Holder::Runner,
            };
            prop_assert_eq!(
                pub_keys.verify_session(other_holder, id, &prove),
                Err(CryptoError::InvalidSignature { algorithm: Algorithm::MlDsa65 })
            );
            let other_id = Uuid::from_u128(id_bits.wrapping_add(1));
            prop_assert_eq!(
                pub_keys.verify_session(holder, other_id, &prove),
                Err(CryptoError::InvalidSignature { algorithm: Algorithm::MlDsa65 })
            );

            // Bitflip in either signature fails with the exact failing algorithm.
            let flip_sig = |sig: &str| {
                let mut bytes = STANDARD.decode(sig).unwrap();
                let idx = flip.index(bytes.len());
                bytes[idx] ^= 1;
                STANDARD.encode(bytes)
            };
            let bad_ml = SessionProve {
                ml_dsa_65: flip_sig(&prove.ml_dsa_65),
                ..prove.clone()
            };
            prop_assert_eq!(
                pub_keys.verify_session(holder, id, &bad_ml),
                Err(CryptoError::InvalidSignature { algorithm: Algorithm::MlDsa65 })
            );
            let bad_ed = SessionProve {
                ed25519: flip_sig(&prove.ed25519),
                ..prove.clone()
            };
            prop_assert_eq!(
                pub_keys.verify_session(holder, id, &bad_ed),
                Err(CryptoError::InvalidSignature { algorithm: Algorithm::Ed25519 })
            );

            // Different seed produces distinct fingerprint.
            if other_seed != ml_seed {
                let other_kp = RunnerKeypair::from_seeds(other_seed, ed_seed);
                prop_assert_ne!(other_kp.fingerprint().unwrap(), pub_keys.fingerprint());
            }
        }
    }
}
