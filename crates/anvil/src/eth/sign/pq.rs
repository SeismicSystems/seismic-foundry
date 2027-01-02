//! ML-DSA-65 signing for Anvil dev accounts.

use super::{
    BlockchainError, PqSigner, SeismicSignature, SignableTransaction, Signature, TypedData,
    TypedTransactionRequest,
};

pub(super) fn sign_typed_data(
    signer: &PqSigner,
    payload: &TypedData,
) -> Result<SeismicSignature, BlockchainError> {
    let hash = payload
        .eip712_signing_hash()
        .map_err(|e| BlockchainError::Message(format!("invalid typed data: {e}")))?;
    Ok(SeismicSignature::MlDsa65(signer.sign_hash(&hash)))
}

pub(super) fn sign_transaction(
    signer: &PqSigner,
    request: &TypedTransactionRequest,
) -> Result<SeismicSignature, BlockchainError> {
    use TypedTransactionRequest::{EIP1559, EIP2930, Seismic};

    let hash = match request {
        EIP2930(tx) => SignableTransaction::<Signature>::signature_hash(tx),
        EIP1559(tx) => SignableTransaction::<Signature>::signature_hash(tx),
        Seismic(tx) if tx.authorization_list.is_empty() => tx.signature_hash(),
        _ => {
            return Err(BlockchainError::Message(
                "an ML-DSA-65 account signs only EIP-2930, EIP-1559 and Seismic \
                 transactions without an authorization list"
                    .into(),
            ));
        }
    };
    Ok(SeismicSignature::MlDsa65(signer.sign_hash(&hash)))
}
