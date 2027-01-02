use crate::eth::pool::transactions::PoolTransaction;
use alloy_network::{TransactionResponse, eip2718::Decodable2718};
use alloy_provider::Provider;
use anvil_core::eth::transaction::{PendingTransaction, TypedTransaction};
use foundry_common::provider::RetryProvider;
use seismic_prelude::foundry::{AnyRpcTransaction, AnyTxEnvelope, TxEnvelope};

/// Converts a transaction of the fork block into a [`PoolTransaction`].
///
/// Transaction objects are Ethereum-compatible by default, which redacts an ML-DSA-65 signature
/// to zero `r` and `s`. Such a transaction is rebuilt from its raw signed bytes instead.
pub(super) async fn pool_transaction(
    provider: &RetryProvider,
    transaction: &AnyRpcTransaction,
) -> eyre::Result<PoolTransaction> {
    let AnyTxEnvelope::Seismic(envelope) = transaction.0.inner.inner.inner() else {
        return PoolTransaction::try_from(transaction.clone());
    };
    let redacted = matches!(
        envelope,
        TxEnvelope::Eip2930(_) | TxEnvelope::Eip1559(_) | TxEnvelope::Seismic(_)
    ) && envelope
        .signature()
        .as_ecdsa()
        .is_some_and(|sig| sig.r().is_zero() && sig.s().is_zero());
    if !redacted {
        return PoolTransaction::try_from(transaction.clone());
    }
    let hash = transaction.tx_hash();
    let raw = provider
        .get_raw_transaction_by_hash(hash)
        .await?
        .ok_or_else(|| eyre::eyre!("raw transaction {hash} unavailable"))?;
    let signed = TypedTransaction::decode_2718_exact(&raw)
        .map_err(|e| eyre::eyre!("failed to decode raw transaction {hash}: {e}"))?;
    eyre::ensure!(signed.hash() == hash, "raw transaction does not match {hash}");
    Ok(PoolTransaction::new(PendingTransaction::new(signed)?))
}
