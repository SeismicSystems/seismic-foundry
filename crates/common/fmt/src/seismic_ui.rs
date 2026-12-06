//! Pretty-printing helpers for dual-signature (ECDSA and ML-DSA-65) Seismic transactions.

use crate::UIfmt;
use alloy_consensus::{Signed, TxEnvelope, transaction::TxHashable};
use alloy_primitives::{Signature, U256};
use seismic_alloy_consensus::{SeismicSignature, SeismicSigned, SeismicTxEnvelope};

/// The ECDSA signature of a transaction, or a zero signature for an ML-DSA-65 one (which has no
/// `r`, `s` or `yParity`; its fields are printed by [`pretty_pq_signature`]).
pub(crate) fn ecdsa_or_zero(signature: &SeismicSignature) -> Signature {
    signature.as_ecdsa().copied().unwrap_or_else(|| Signature::new(U256::ZERO, U256::ZERO, false))
}

/// The ML-DSA-65 signature fields of a transaction, empty for an ECDSA one.
pub(crate) fn pretty_pq_signature(signature: &SeismicSignature) -> String {
    signature
        .as_ml_dsa65()
        .map(|pq| {
            format!(
                "
signatureScheme      ml-dsa-65
pqPublicKey          {}
pqSignature          {}",
                pq.public_key().pretty(),
                pq.signature().pretty(),
            )
        })
        .unwrap_or_default()
}

/// Formats a transaction that can carry either signature scheme like the Ethereum one.
fn pretty_seismic_signed<T: Clone + TxHashable<SeismicSignature>>(tx: &SeismicSigned<T>) -> String
where
    TxEnvelope: From<Signed<T>>,
{
    let signed = Signed::new_unchecked(tx.tx().clone(), ecdsa_or_zero(tx.signature()), *tx.hash());
    format!("{}{}", TxEnvelope::from(signed).pretty(), pretty_pq_signature(tx.signature()))
}

impl UIfmt for SeismicTxEnvelope {
    fn pretty(&self) -> String {
        match self {
            Self::Legacy(tx) => TxEnvelope::from(tx.clone()).pretty(),
            Self::Eip2930(tx) => pretty_seismic_signed(tx),
            Self::Eip1559(tx) => pretty_seismic_signed(tx),
            Self::Eip4844(tx) => TxEnvelope::from(tx.clone()).pretty(),
            Self::Eip7702(tx) => TxEnvelope::from(tx.clone()).pretty(),
            Self::Seismic(tx) => tx.pretty(),
        }
    }
}
