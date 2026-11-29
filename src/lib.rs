#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;

use rustls::crypto::{
    CipherSuiteCommon, CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom,
};
use rustls::{CipherSuite, SupportedCipherSuite, Tls13CipherSuite};

#[cfg(feature = "tls12")]
use rustls::SignatureScheme;

mod aead;
#[cfg(all(feature = "alloc", feature = "rsa-pss"))]
pub mod fallback;
mod hash;
mod hmac;
mod kx;
#[cfg(feature = "alloc")]
pub mod policy;
pub mod sign;
mod verify;

#[derive(Debug)]
pub struct Provider;

/// Construct a provider without changing process-global state.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: kx::ALL_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::ALGORITHMS,
        secure_random: &Provider,
        key_provider: &Provider,
    }
}

/// `provider()` with RSA verification for callers that explicitly allow it.
///
/// The server CertificateVerify may be RSA-PSS and certificate signatures may
/// be RSA PKCS#1 v1.5; nothing else about RSA is accepted.
#[cfg(feature = "rsa-pss")]
pub fn provider_with_rsa_pss() -> CryptoProvider {
    CryptoProvider {
        signature_verification_algorithms: verify::ALGORITHMS_WITH_RSA_PSS,
        ..provider()
    }
}

impl SecureRandom for Provider {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        #[cfg(any(target_os = "none", target_os = "uefi"))]
        {
            libc_rs::rand::fill_random(bytes).map_err(|_| GetRandomFailed)
        }
        #[cfg(not(any(target_os = "none", target_os = "uefi")))]
        {
            let mut file = eko::file::File::open("/dev/urandom").map_err(|_| GetRandomFailed)?;
            let mut offset = 0;
            while offset < bytes.len() {
                let n = file.read(&mut bytes[offset..]).map_err(|_| GetRandomFailed)?;
                if n == 0 {
                    return Err(GetRandomFailed);
                }
                offset += n;
            }
            Ok(())
        }
    }
}

impl KeyProvider for Provider {
    fn load_private_key(
        &self,
        key_der: pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        sign::any_supported_type(&key_der)
    }
}

pub const TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: hash::SHA256,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &rustls::crypto::tls13::HkdfUsingHmac(hmac::SHA256),
        aead_alg: &aead::chacha20::Chacha20Poly1305,
        quic: None,
    });

#[cfg(feature = "tls12")]
const TLS12_ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ED25519,
];

#[cfg(feature = "tls12")]
pub const TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls12(&rustls::Tls12CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            hash_provider: hash::SHA256,
            confidentiality_limit: u64::MAX,
        },
        kx: rustls::crypto::KeyExchangeAlgorithm::ECDHE,
        sign: TLS12_ECDSA_SCHEMES,
        aead_alg: &aead::chacha20::Chacha20Poly1305,
        prf_provider: &rustls::crypto::tls12::PrfUsingHmac(hmac::SHA256),
    });

/// ChaCha20-Poly1305 only: no AES suites and no RSA authentication.
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS13_CHACHA20_POLY1305_SHA256,
    #[cfg(feature = "tls12")]
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
];

#[cfg(test)]
mod nostd_default_tests {
    use super::*;

    #[test]
    fn default_nostd_entropy_and_kx_groups_roundtrip() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        Provider.fill(&mut a).expect("Provider::fill a");
        Provider.fill(&mut b).expect("Provider::fill b");
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);

        for group in kx::ALL_KX_GROUPS {
            let alice = group.start().expect("alice kx start");
            let bob = group.start().expect("bob kx start");
            let alice_pub = alice.pub_key().to_vec();
            let bob_pub = bob.pub_key().to_vec();
            let s1 = alice.complete(&bob_pub).expect("alice complete");
            let s2 = bob.complete(&alice_pub).expect("bob complete");
            assert_eq!(s1.secret_bytes(), s2.secret_bytes());
        }
    }
}
