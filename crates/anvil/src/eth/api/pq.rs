//! Post-quantum (ML-DSA-65) RPC helpers for [`EthApi`]: opt-in signature restoration
//! (`includePqSignatures`), node-signing type admission/promotion, and historical signed-call
//! fork forwarding.

use super::EthApi;
use crate::{
    ClientFork,
    eth::{
        backend::mem::BlockRequest,
        error::{BlockchainError, Result},
    },
};
use alloy_consensus::{Signed, transaction::Recovered};
use alloy_network::{TransactionResponse, eip2718::Decodable2718};
use alloy_primitives::Address;
use alloy_rpc_types::{
    BlockId, BlockNumberOrTag as BlockNumber, BlockTransactions, state::EvmOverrides,
};
use alloy_serde::WithOtherFields;
use anvil_core::eth::transaction::TypedTransaction;
use seismic_alloy_consensus::{ML_DSA_65_SIGNATURE_GAS, SeismicSignature, SeismicSignedTx};
use seismic_prelude::foundry::{
    AnyRpcBlock, AnyRpcTransaction, AnyTxEnvelope, SEISMIC_TX_TYPE_ID, TransactionRequest,
    TxEnvelope,
};

impl EthApi {
    /// A historical signed call must reach the fork with its original signature and wire input.
    pub(super) async fn historical_signed_call_fork(
        &self,
        block: Option<BlockId>,
        overrides: &EvmOverrides,
    ) -> Result<Option<(ClientFork, BlockNumber)>> {
        if let Some(fork) = self.get_fork()
            && let BlockRequest::Number(number) = self.block_request(block).await?
            && fork.predates_fork(number)
        {
            if overrides.has_state() || overrides.has_block() {
                return Err(BlockchainError::EvmOverrideError(
                    "not available on past forked blocks".to_string(),
                ));
            }
            return Ok(Some((fork, number.into())));
        }
        Ok(None)
    }

    /// `includePqSignatures`: transaction objects leave the node Ethereum-compatible, an ML-DSA-65
    /// signature redacted (see `transaction_build`). When the flag is `true`, the signature of
    /// `tx` is put back, which adds `signatureScheme`, `pqPublicKey` and `pqSignature`.
    pub(super) async fn include_pq_signature(
        &self,
        tx: Option<AnyRpcTransaction>,
        include: Option<bool>,
    ) -> Result<Option<AnyRpcTransaction>> {
        let Some(mut tx) = tx else { return Ok(None) };
        if include == Some(true) {
            self.restore_pq_signature(&mut tx).await?;
        }
        Ok(Some(tx))
    }

    async fn restore_pq_signature(&self, tx: &mut AnyRpcTransaction) -> Result<()> {
        let AnyTxEnvelope::Seismic(envelope) = tx.0.inner.inner.inner() else { return Ok(()) };
        if envelope
            .signature()
            .as_ecdsa()
            .is_some_and(|sig| !sig.r().is_zero() || !sig.s().is_zero())
        {
            return Ok(());
        }
        let hash = tx.tx_hash();
        let raw =
            self.inner_raw_transaction(hash).await?.ok_or(BlockchainError::DataUnavailable)?;
        let signed = TypedTransaction::decode_2718_exact(&raw)
            .map_err(|_| BlockchainError::FailedToDecodeSignedTransaction)?;
        let signer = tx.0.inner.inner.signer();
        if signed.hash() != hash || signed.recover()? != signer {
            return Err(BlockchainError::FailedToDecodeSignedTransaction);
        }
        let signature = signed.seismic_signature();
        tx.0.inner.inner = Recovered::new_unchecked(
            AnyTxEnvelope::Seismic(with_signature(envelope.clone(), signature)),
            signer,
        );
        Ok(())
    }

    pub(super) async fn include_pq_signatures(
        &self,
        mut block: Option<AnyRpcBlock>,
        include: Option<bool>,
    ) -> Result<Option<AnyRpcBlock>> {
        if include == Some(true)
            && let Some(block) = &mut block
            && let BlockTransactions::Full(txs) = &mut block.0.inner.transactions
        {
            for tx in txs {
                self.restore_pq_signature(tx).await?;
            }
        }
        Ok(block)
    }

    /// Select a supported default before estimating and signing. An explicit type is binding.
    pub(super) fn prepare_node_signature(
        &self,
        request: &mut WithOtherFields<TransactionRequest>,
        from: Address,
        impersonated: bool,
    ) -> Result<u64> {
        if impersonated || !self.signers.iter().any(|s| s.is_pq_signer_for(from)) {
            return Ok(0);
        }
        if request.transaction_type.is_some_and(|ty| !matches!(ty, 1 | 2 | SEISMIC_TX_TYPE_ID))
            || request.authorization_list.as_ref().is_some_and(|list| !list.is_empty())
            || request.blob_versioned_hashes.is_some()
            || request.sidecar.is_some()
        {
            return Err(BlockchainError::Message(
                "transaction type or authorization list cannot carry an ML-DSA-65 signature".into(),
            ));
        }
        if request.transaction_type.is_none()
            && request.gas_price.is_some()
            && request.max_fee_per_gas.is_none()
            && request.max_priority_fee_per_gas.is_none()
        {
            request.inner.inner.transaction_type = Some(1);
            request.inner.inner.access_list.get_or_insert_with(Default::default);
        }
        Ok(ML_DSA_65_SIGNATURE_GAS)
    }
}

/// `envelope` with `signature` in place of its own, keeping its hash. Only the types that can
/// carry an ML-DSA-65 signature are changed.
fn with_signature(envelope: TxEnvelope, signature: SeismicSignature) -> TxEnvelope {
    match envelope {
        TxEnvelope::Eip2930(tx) => {
            let (tx, _, hash) = SeismicSignedTx::into_parts(tx);
            TxEnvelope::Eip2930(Signed::new_unchecked(tx, signature, hash))
        }
        TxEnvelope::Eip1559(tx) => {
            let (tx, _, hash) = SeismicSignedTx::into_parts(tx);
            TxEnvelope::Eip1559(Signed::new_unchecked(tx, signature, hash))
        }
        TxEnvelope::Seismic(tx) => {
            let (tx, _, hash) = SeismicSignedTx::into_parts(tx);
            TxEnvelope::Seismic(Signed::new_unchecked(tx, signature, hash))
        }
        other => other,
    }
}
