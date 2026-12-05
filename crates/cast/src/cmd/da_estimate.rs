//! Estimates the data availability size of a block for opstack.

use alloy_consensus::{BlockHeader, Signed};
use alloy_network::eip2718::Encodable2718;
use alloy_provider::Provider;
use alloy_rpc_types::BlockId;
use clap::Parser;
use foundry_cli::{
    opts::RpcOpts,
    utils::{self, LoadConfig},
};
use op_alloy_consensus::OpTxEnvelope;
use seismic_alloy_consensus::SeismicSignature;
use seismic_prelude::foundry::TxEnvelope;

/// CLI arguments for `cast da-estimate`.
#[derive(Debug, Parser)]
pub struct DAEstimateArgs {
    /// The block to estimate the data availability size for.
    pub block: BlockId,
    #[command(flatten)]
    pub rpc: RpcOpts,
}

impl DAEstimateArgs {
    /// Load the RPC URL from the config file.
    pub async fn run(self) -> eyre::Result<()> {
        let Self { block, rpc } = self;
        let config = rpc.load_config()?;
        let provider = utils::get_provider(&config)?;
        let block = provider
            .get_block(block)
            .full()
            .await?
            .ok_or_else(|| eyre::eyre!("Block not found"))?;

        let block_number = block.header.number();
        let tx_count = block.transactions.len();
        let mut da_estimate = 0;
        for tx in block.into_transactions_iter() {
            // try to convert into opstack transaction
            let tx: seismic_prelude::foundry::AnyTxEnvelope = tx.into();
            let seismic_prelude::foundry::AnyTxEnvelope::Seismic(tx) = tx else {
                panic!("unsupported transaction type for DA estimate")
            };
            // Only ECDSA signatures fit the OP-stack envelope.
            let ecdsa = |sig: &SeismicSignature| {
                *sig.as_ecdsa().expect("post-quantum signatures are not supported for DA estimates")
            };
            let tx = match tx {
                TxEnvelope::Legacy(tx) => OpTxEnvelope::Legacy(tx),
                TxEnvelope::Eip2930(tx) => OpTxEnvelope::Eip2930(Signed::new_unchecked(
                    tx.tx().clone(),
                    ecdsa(tx.signature()),
                    *tx.hash(),
                )),
                TxEnvelope::Eip1559(tx) => OpTxEnvelope::Eip1559(Signed::new_unchecked(
                    tx.tx().clone(),
                    ecdsa(tx.signature()),
                    *tx.hash(),
                )),
                TxEnvelope::Eip4844(_) => {
                    panic!("EIP-4844 transactions are not supported for DA estimates")
                }
                TxEnvelope::Eip7702(tx) => OpTxEnvelope::Eip7702(tx),
                TxEnvelope::Seismic(_) => {
                    panic!("unsupported transaction type for DA estimate")
                }
            };
            // let tx = OpTxEnvelope::try_from(tx)?;
            da_estimate += op_alloy_flz::tx_estimated_size_fjord(&tx.encoded_2718());
        }

        sh_println!(
            "Estimated data availability size for block {block_number} with {tx_count} transactions: {da_estimate}"
        )?;

        Ok(())
    }
}
