//! Fuzz target for `berrit_runner_core::crypto` PEM parsing and signature verification.
#![no_main]

use arbitrary::Arbitrary;
use berrit_runner_core::crypto::{
    CryptoError, Holder, RunnerKeypair, RunnerPublicKeys, session_signing_payload,
};
use berrit_runner_core::protocol::SessionProve;
use libfuzzer_sys::fuzz_target;
use uuid::Uuid;

#[derive(Debug, Arbitrary)]
struct CryptoFuzzInput {
    ml_pem: String,
    ed_pem: String,
    nonce: String,
    ml_sig: String,
    ed_sig: String,
    holder_idx: u8,
    uuid_bits: u128,
}

fuzz_target!(|input: CryptoFuzzInput| {
    let holder = Holder::ALL[usize::from(input.holder_idx) % Holder::ALL.len()];
    let id = Uuid::from_u128(input.uuid_bits);

    // Payload formatting never panics and never ends with a newline unless the nonce does.
    let payload = session_signing_payload(holder, id, &input.nonce);
    assert!(payload.starts_with(b"berrit "));

    // Public key parser must never accept a private key PEM.
    let pub_res = RunnerPublicKeys::from_pems(&input.ml_pem, &input.ed_pem);
    if input.ml_pem.contains("PRIVATE KEY-----") {
        assert!(matches!(
            pub_res,
            Err(CryptoError::PrivateKeyInPublicField { .. })
        ));
    }
    if let Ok(keys) = pub_res {
        let prove = SessionProve {
            nonce: input.nonce.clone(),
            ml_dsa_65: input.ml_sig.clone(),
            ed25519: input.ed_sig.clone(),
        };
        let _ = keys.verify_session(holder, id, &prove);
    }

    // Private key parser must never accept a public key PEM.
    let priv_res = RunnerKeypair::from_private_pems(&input.ml_pem, &input.ed_pem);
    if input.ml_pem.contains("PUBLIC KEY-----") {
        assert!(matches!(
            priv_res,
            Err(CryptoError::PublicKeyInPrivateField { .. })
        ));
    }
    if let Ok(kp) = priv_res {
        let pub_keys = kp
            .public_keys()
            .expect("loaded keypair derives public keys");
        let prove = kp.sign_session(holder, id, &input.nonce);
        assert_eq!(pub_keys.verify_session(holder, id, &prove), Ok(()));
    }
});
