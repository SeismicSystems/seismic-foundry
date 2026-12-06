//! Gas estimation on the signed provider's configured transport.

use alloy_network::TransactionBuilder;
use alloy_primitives::{Address, U256};
use alloy_provider::{
    Provider, SendableTx,
    fillers::{FillerControlFlow, TxFiller},
};
use alloy_transport::TransportResult;
use seismic_alloy_network::{
    fetch_tee_pubkey, fillers::CalldataEncryption, seismic_network::SeismicNetwork,
    wallet::SeismicWallet,
};
use seismic_prelude::foundry::{GasFiller, SeismicTransactionRequest};

/// Fetches the TEE key when a gas estimate is needed. Each fill keeps the same KEM context
/// from prepare through signing. Standard Ethereum endpoints use an ordinary unsigned estimate.
#[derive(Clone, Debug)]
pub struct SignedGasFiller<N: SeismicNetwork>(pub(super) SeismicWallet<N>)
where
    N::UnsignedTx: Send + Sync;

impl<N: SeismicNetwork> TxFiller<N> for SignedGasFiller<N>
where
    N::UnsignedTx: Send + Sync,
    GasFiller<N>: TxFiller<N>,
    N::TransactionRequest: AsRef<SeismicTransactionRequest>,
{
    type Fillable = (GasFiller<N>, <GasFiller<N> as TxFiller<N>>::Fillable);

    fn status(&self, tx: &N::TransactionRequest) -> FillerControlFlow {
        GasFiller::from_wallet(self.0.clone()).status(tx)
    }

    fn fill_sync(&self, _tx: &mut SendableTx<N>) {}

    async fn prepare<P: Provider<N>>(
        &self,
        provider: &P,
        tx: &N::TransactionRequest,
    ) -> TransportResult<Self::Fillable> {
        let request = tx.as_ref();
        let pq = tx.from().map_or_else(|| self.0.is_default_pq(), |from| self.0.is_pq_signer(from));
        let signed = GasFiller::from_wallet(self.0.clone());
        let filler = if tx.gas_limit().is_some() {
            signed
        } else if !pq
            && let Some(to) = simple_transfer_recipient(request)
            && provider.get_code_at(to).pending().await?.is_empty()
        {
            // For an ordinary EOA transfer caller and calldata cannot affect execution. Its
            // signed-read twin's AEAD tag need not fit into a 21,000-gas block.
            GasFiller::default()
        } else {
            match fetch_tee_pubkey(provider).await {
                Ok(key) => {
                    let encryption = CalldataEncryption::for_tee_pubkey(&key);
                    encryption.keys()?;
                    signed.with_encryption(encryption)
                }
                Err(err) if err.as_error_resp().is_some_and(|response| response.code == -32601) => {
                    GasFiller::default()
                }
                Err(err) => return Err(err),
            }
        };
        let prepared = filler.prepare(provider, tx).await?;
        Ok((filler, prepared))
    }

    async fn fill(
        &self,
        (filler, prepared): Self::Fillable,
        tx: SendableTx<N>,
    ) -> TransportResult<SendableTx<N>> {
        filler.fill(prepared, tx).await
    }
}

// Addresses in the precompile range can execute code even when eth_getCode returns empty.
fn simple_transfer_recipient(request: &SeismicTransactionRequest) -> Option<Address> {
    let to = request.inner.to?.to().copied()?;
    (U256::from_be_slice(to.as_slice()) > U256::from(0xffff)
        && !request.is_seismic()
        && request.transaction_type.is_none_or(|ty| ty <= 2)
        && request.input.input().is_none_or(|input| input.is_empty())
        && request.access_list.as_ref().is_none_or(|list| list.0.is_empty())
        && request.authorization_list.is_none()
        && request.blob_versioned_hashes.is_none()
        && request.sidecar.is_none())
    .then_some(to)
}
