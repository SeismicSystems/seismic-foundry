//! Gas estimation on the signed provider's configured transport.

use alloy_network::TransactionBuilder;
use alloy_provider::{
    Provider, SendableTx,
    fillers::{FillerControlFlow, TxFiller},
};
use alloy_transport::TransportResult;
use seismic_alloy_network::{
    fetch_tee_pubkey, fillers::CalldataEncryption, seismic_network::SeismicNetwork,
};
use seismic_prelude::foundry::GasFiller;

/// Fetches the TEE key when a gas estimate is needed. Each fill keeps the same KEM context
/// from prepare through signing. Standard Ethereum endpoints use an ordinary unsigned estimate.
#[derive(Clone, Debug)]
pub struct SignedGasFiller<N: SeismicNetwork>(pub(super) GasFiller<N>)
where
    N::UnsignedTx: Send + Sync;

impl<N: SeismicNetwork> TxFiller<N> for SignedGasFiller<N>
where
    N::UnsignedTx: Send + Sync,
    GasFiller<N>: TxFiller<N>,
{
    type Fillable = (GasFiller<N>, <GasFiller<N> as TxFiller<N>>::Fillable);

    fn status(&self, tx: &N::TransactionRequest) -> FillerControlFlow {
        self.0.status(tx)
    }

    fn fill_sync(&self, tx: &mut SendableTx<N>) {
        self.0.fill_sync(tx)
    }

    async fn prepare<P: Provider<N>>(
        &self,
        provider: &P,
        tx: &N::TransactionRequest,
    ) -> TransportResult<Self::Fillable> {
        let filler = if tx.gas_limit().is_some() {
            self.0.clone()
        } else {
            match fetch_tee_pubkey(provider).await {
                Ok(key) => {
                    let encryption = CalldataEncryption::for_tee_pubkey(&key);
                    encryption.keys()?;
                    self.0.clone().with_encryption(encryption)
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
