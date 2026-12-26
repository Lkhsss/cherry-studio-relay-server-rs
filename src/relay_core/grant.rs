//! Access-grant admission policy, mirroring `src/core/grant.ts`.
//!
//! Enabled only by deployments that require grants, such as the official endpoint.
//! An accepted connection is not re-evaluated when its grant later expires.

use ed25519_dalek::{Signature, VerifyingKey};

use crate::protocol::{
    ACCESS_GRANT_CLOCK_SKEW_SECONDS, canonical_relay_origin, decode_access_grant,
};

pub const MAX_PUBLIC_KEYS: usize = 8;

#[derive(Debug, Clone)]
pub struct AccessGrantPolicy {
    /// Canonical origin the grant's `aud` claim must equal.
    pub audience: String,
    /// Raw Ed25519 public keys. More than one allows issuer key rotation.
    pub public_keys: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessGrantRejection {
    Missing,
    Malformed,
    Audience,
    Expired,
    NotYetValid,
    Signature,
}

impl AccessGrantRejection {
    pub fn as_str(self) -> &'static str {
        match self {
            AccessGrantRejection::Missing => "missing",
            AccessGrantRejection::Malformed => "malformed",
            AccessGrantRejection::Audience => "audience",
            AccessGrantRejection::Expired => "expired",
            AccessGrantRejection::NotYetValid => "not_yet_valid",
            AccessGrantRejection::Signature => "signature",
        }
    }
}

fn hex_bytes(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(text, &mut bytes).ok()?;
    Some(bytes)
}

pub fn access_grant_policy(
    audience: &str,
    public_keys: &[String],
) -> Result<AccessGrantPolicy, String> {
    let mut keys: Vec<[u8; 32]> = Vec::new();
    for key in public_keys {
        let bytes = hex_bytes(key).ok_or_else(|| {
            format!(
                "Access grant policy needs 1-{MAX_PUBLIC_KEYS} Ed25519 public keys as 64 lowercase hex"
            )
        })?;
        if !keys.contains(&bytes) {
            keys.push(bytes);
        }
    }
    if keys.is_empty() || keys.len() > MAX_PUBLIC_KEYS {
        return Err(format!(
            "Access grant policy needs 1-{MAX_PUBLIC_KEYS} Ed25519 public keys as 64 lowercase hex"
        ));
    }
    Ok(AccessGrantPolicy {
        audience: canonical_relay_origin(audience, true).map_err(|error| error.message.clone())?,
        public_keys: keys,
    })
}

pub struct AccessGrantVerifier {
    audience: String,
    keys: Vec<VerifyingKey>,
}

impl AccessGrantVerifier {
    /// Rejects on an invalid policy, so grants are never skipped.
    pub fn create(policy: &AccessGrantPolicy) -> Result<Self, String> {
        let keys = policy
            .public_keys
            .iter()
            .map(|bytes| {
                VerifyingKey::from_bytes(bytes)
                    .map_err(|error| format!("Invalid Ed25519 public key: {error}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            audience: policy.audience.clone(),
            keys,
        })
    }

    /// `None` means accepted. Admission-only: expiry after acceptance is not re-checked.
    pub fn verify(&self, grant: Option<&str>, now_ms: u64) -> Option<AccessGrantRejection> {
        let grant = match grant {
            None => return Some(AccessGrantRejection::Missing),
            Some(grant) => grant,
        };
        let decoded = match decode_access_grant(grant) {
            Ok(decoded) => decoded,
            Err(_) => return Some(AccessGrantRejection::Malformed),
        };
        let now = (now_ms / 1000) as i64;
        // Compare canonical origins so `https://relay.example.com/` and the configured
        // origin match.
        let audience = match canonical_relay_origin(&decoded.claims.aud, true) {
            Ok(audience) => audience,
            Err(_) => return Some(AccessGrantRejection::Audience),
        };
        if audience != self.audience {
            return Some(AccessGrantRejection::Audience);
        }
        if now >= decoded.claims.exp + ACCESS_GRANT_CLOCK_SKEW_SECONDS {
            return Some(AccessGrantRejection::Expired);
        }
        if let Some(nbf) = decoded.claims.nbf
            && now + ACCESS_GRANT_CLOCK_SKEW_SECONDS < nbf
        {
            return Some(AccessGrantRejection::NotYetValid);
        }
        let signature_bytes: [u8; 64] = match decoded.signature.as_slice().try_into() {
            Ok(bytes) => bytes,
            Err(_) => return Some(AccessGrantRejection::Signature),
        };
        let signature = Signature::from_bytes(&signature_bytes);
        for key in &self.keys {
            if key
                .verify_strict(&decoded.signing_input, &signature)
                .is_ok()
            {
                return None;
            }
        }
        Some(AccessGrantRejection::Signature)
    }
}
