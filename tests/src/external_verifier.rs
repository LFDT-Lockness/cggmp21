use cggmp24::{signing::Signature, Suite};
use generic_ec::Point;

/// Verifies signature produced by cggmp24 implemenation using external library
pub trait ExternalVerifier: Suite {
    fn verify(
        public_key: &Point<Self::Curve>,
        signature: &Signature<Self>,
        message: &[u8],
    ) -> anyhow::Result<()>;
}

/// Verifies ECDSA signature using the same library as used in Bitcoin
impl ExternalVerifier for cggmp24::suite::Secp256k1 {
    fn verify(
        public_key: &Point<Self::Curve>,
        signature: &Signature<Self>,
        message: &[u8],
    ) -> anyhow::Result<()> {
        use anyhow::Context;
        let public_key = secp256k1::PublicKey::from_slice(&public_key.to_bytes(true))
            .context("public key is not valid")?;
        let message =
            secp256k1::Message::from_hashed_data::<secp256k1::hashes::sha256::Hash>(message);

        let mut signature_bytes = [0u8; 64];
        signature.write_to_slice(&mut signature_bytes);
        let signature = secp256k1::ecdsa::Signature::from_compact(&signature_bytes)
            .context("malformed signature")?;

        signature
            .verify(&message, &public_key)
            .context("invalid siganture")
    }
}

/// No-op verifier
impl ExternalVerifier for cggmp24::suite::Secp256r1 {
    fn verify(
        _public_key: &Point<Self::Curve>,
        _signature: &Signature<Self>,
        _message: &[u8],
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

impl ExternalVerifier for cggmp24::suite::Stark {
    fn verify(
        public_key: &Point<Self::Curve>,
        signature: &Signature<Self>,
        message: &[u8],
    ) -> anyhow::Result<()> {
        use generic_ec::coords::HasAffineX;

        use crate::convert_stark_scalar;

        let message_to_sign = cggmp24::DataToSign::<cggmp24::suite::Stark>::digest(message);
        let public_key_x = public_key
            .x()
            .ok_or(anyhow::Error::msg("No affine x for public key"))?
            .to_scalar();

        let public_key = convert_stark_scalar(&public_key_x)?;
        let message = convert_stark_scalar(&message_to_sign.to_scalar())?;
        let r = convert_stark_scalar(&signature.r)?;
        let s = convert_stark_scalar(&signature.s)?;

        let r = starknet_crypto::verify(&public_key, &message, &r, &s)?;
        if !r {
            anyhow::bail!("Signature verification failed");
        }
        Ok(())
    }
}

/// Uses rust-crypto's `p384` lib to verify the signature
impl ExternalVerifier for cggmp24::suite::Secp384r1 {
    fn verify(
        public_key: &Point<Self::Curve>,
        signature: &Signature<Self>,
        message: &[u8],
    ) -> anyhow::Result<()> {
        use anyhow::Context as _;
        use p384::ecdsa::{signature::Verifier as _, VerifyingKey};

        let verifying_key = VerifyingKey::from_sec1_bytes(&public_key.to_bytes(false))?;
        let signature = p384::ecdsa::Signature::from_slice(&{
            let mut bytes = vec![0u8; Signature::<cggmp24::suite::Secp384r1>::serialized_len()];
            signature.write_to_slice(&mut bytes);
            bytes
        })
        .context("malformed signature")?;
        verifying_key
            .verify(message, &signature)
            .context("verification failed")?;
        Ok(())
    }
}

/// Uses rust-crypto's `p521` lib to verify the signature
impl ExternalVerifier for cggmp24::suite::Secp521r1 {
    fn verify(
        public_key: &Point<Self::Curve>,
        signature: &Signature<Self>,
        message: &[u8],
    ) -> anyhow::Result<()> {
        use anyhow::Context as _;
        use p521::ecdsa::{signature::Verifier as _, VerifyingKey};

        let verifying_key = VerifyingKey::from_sec1_bytes(&public_key.to_bytes(false))?;
        let signature = p521::ecdsa::Signature::from_slice(&{
            let mut bytes = vec![0u8; Signature::<cggmp24::suite::Secp521r1>::serialized_len()];
            signature.write_to_slice(&mut bytes);
            bytes
        })
        .context("malformed signature")?;
        verifying_key
            .verify(message, &signature)
            .context("verification failed")?;
        Ok(())
    }
}
