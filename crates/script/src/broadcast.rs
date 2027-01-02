use crate::{
    ScriptArgs, ScriptConfig, build::LinkedBuildData, progress::ScriptProgress,
    sequence::ScriptSequenceKind, verify::BroadcastedState,
};
use alloy_chains::{Chain, NamedChain};
use alloy_consensus::TxEnvelope;
use alloy_eips::{BlockId, eip2718::Encodable2718};
use alloy_network::TransactionBuilder;
use alloy_primitives::{
    Address, TxHash,
    aliases::U96,
    map::{AddressHashMap, AddressHashSet},
    utils::format_units,
};
use alloy_provider::{Provider, utils::Eip1559Estimation};
use alloy_serde::WithOtherFields;
use eyre::{Context, Result, bail};
use forge_verify::provider::VerificationProviderType;
use foundry_cheatcodes::Wallets;
use foundry_cli::utils::{has_batch_support, has_different_gas_calc};
use foundry_common::{
    TransactionMaybeSigned,
    provider::{RetryProvider, get_http_provider, try_get_http_provider},
    shell,
};
use foundry_config::Config;
use futures::{StreamExt, future::join_all};
use itertools::Itertools;
use seismic_alloy_consensus::WireGas;
use seismic_alloy_network::fillers::gas_limit_from_twin_estimate;
use std::{cmp::Ordering, sync::Arc};

use seismic_prelude::foundry::{
    AnyNetwork, EthereumWallet, SeismicProviderExt, TransactionRequest, TxLegacyFields, TxSeismic,
    TxSeismicElements, TxSeismicMetadata,
};

/// Redacts shielded argument values in the arguments array, replacing them with "<shielded>".
///
/// Parses the function signature (e.g. "mint(address,suint256)") to determine which
/// parameter positions contain shielded types. For struct/tuple parameters like
/// "executeOrder((address,suint256,uint256))", recursively checks inside the tuple.
fn redact_shielded_arguments(function_sig: Option<&str>, args: &[String]) -> Vec<String> {
    let Some(sig) = function_sig else {
        return args.to_vec();
    };

    // Parse top-level types from "name(type1,type2,...)"
    let Some(start) = sig.find('(') else {
        return args.to_vec();
    };
    let Some(end) = sig.rfind(')') else {
        return args.to_vec();
    };
    let types_str = &sig[start + 1..end];
    if types_str.is_empty() {
        return args.to_vec();
    }

    let types = split_top_level_params(types_str);

    args.iter()
        .enumerate()
        .map(|(i, arg)| {
            if i < types.len() && type_contains_shielded(types[i].trim()) {
                "<shielded>".to_string()
            } else {
                arg.clone()
            }
        })
        .collect()
}

/// Splits a parameter type string by commas, respecting nested parentheses.
/// e.g. "(address,suint256),uint256" → ["(address,suint256)", "uint256"]
fn split_top_level_params(s: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut depth = 0;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                result.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < s.len() {
        result.push(&s[start..]);
    }
    result
}

/// Returns true if a type string (from a function signature) contains any shielded type.
/// Handles tuples like "(address,suint256)" by recursively checking inside.
fn type_contains_shielded(ty: &str) -> bool {
    let trimmed = ty.trim();
    if trimmed.starts_with('(') {
        // Tuple: strip outer parens (and optional array suffix) and check components
        let inner_end = trimmed.rfind(')').unwrap_or(trimmed.len());
        let inner = &trimmed[1..inner_end];
        split_top_level_params(inner).iter().any(|t| type_contains_shielded(t))
    } else {
        crate::transaction::param_is_shielded(trimmed)
    }
}

/// Encrypts the calldata of a transaction and converts it to a TxSeismic (type 0x4a).
///
/// This is used when a transaction targets a function with shielded type parameters.
/// The calldata is encrypted with a fresh secret encapsulated (ML-KEM-768) to the network's TEE
/// public key. A simulated gas limit (`reprice_gas_limit`) is raised by what the ciphertext costs
/// beyond the plaintext.
fn encrypt_transaction_for_seismic(
    tx: &mut WithOtherFields<TransactionRequest>,
    network_pubkey: &[u8],
    recent_block_hash: alloy_primitives::B256,
    recent_block_number: u64,
    reprice_gas_limit: bool,
) -> Result<()> {
    let (encapsulated_key, shared_secret) = TxSeismicElements::encapsulate(network_pubkey)
        .map_err(|e| eyre::eyre!("Failed to encapsulate to the network key: {}", e))?;
    let encryption_nonce = U96::random();

    let seismic_elements = TxSeismicElements {
        encapsulated_key,
        encryption_nonce,
        message_version: 0,
        recent_block_hash,
        expires_at_block: recent_block_number + 100,
        signed_read: false,
    };

    // Get the original calldata
    let original_input = tx.inner.inner.input.input().cloned().unwrap_or_default();

    // Build metadata for AEAD
    let from = tx.inner.inner.from.unwrap_or_default();
    let legacy_fields = TxLegacyFields {
        chain_id: tx.inner.inner.chain_id.unwrap_or_default(),
        nonce: tx.inner.inner.nonce.unwrap_or_default(),
        to: tx.inner.inner.to.unwrap_or_default(),
        value: tx.inner.inner.value.unwrap_or_default(),
    };
    let metadata = TxSeismicMetadata {
        sender: from,
        legacy_fields,
        seismic_elements: seismic_elements.clone(),
    };

    // Encrypt the calldata
    let encrypted_input = seismic_elements
        .client_encrypt(&original_input, &shared_secret, &metadata)
        .map_err(|e| eyre::eyre!("Failed to encrypt calldata for seismic tx: {}", e))?;

    // The simulation metered the plaintext. The pool and the EVM meter the signed ciphertext,
    // whose bytes are almost all non-zero. sforge signs with ECDSA.
    if reprice_gas_limit && let Some(gas) = tx.inner.inner.gas {
        let is_create = tx.inner.inner.to.is_none_or(|to| to.is_create());
        tx.inner.inner.gas = Some(gas_limit_from_twin_estimate(
            gas,
            WireGas::new(&original_input, is_create, 0),
            WireGas::new(&encrypted_input, is_create, 0),
        ));
    }

    // Set encrypted input
    tx.inner.inner.input =
        alloy_rpc_types::TransactionInput { input: Some(encrypted_input), data: None };

    // Set transaction type to TxSeismic (0x4a)
    tx.inner.inner.transaction_type = Some(TxSeismic::TX_TYPE);
    tx.inner.seismic_elements = Some(seismic_elements);

    // Convert EIP-1559 gas fields to legacy gas_price. TxSeismic uses legacy gas
    // format (single gas_price), so max_priority_fee_per_gas is intentionally dropped —
    // it has no equivalent in legacy transactions.
    if let Some(max_fee) = tx.inner.inner.max_fee_per_gas {
        tx.inner.inner.gas_price = Some(max_fee);
        tx.inner.inner.max_fee_per_gas = None;
        tx.inner.inner.max_priority_fee_per_gas = None;
    }

    Ok(())
}

pub async fn estimate_gas<P: Provider<AnyNetwork>>(
    tx: &mut WithOtherFields<TransactionRequest>,
    provider: &P,
    estimate_multiplier: u64,
) -> Result<()> {
    // if already set, some RPC endpoints might simply return the gas value that is already
    // set in the request and omit the estimate altogether, so we remove it here
    tx.inner.inner.gas = None;

    tx.set_gas_limit(
        provider.estimate_gas(tx.clone()).await.wrap_err("Failed to estimate gas for tx")?
            * estimate_multiplier
            / 100,
    );
    Ok(())
}

pub async fn next_nonce(
    caller: Address,
    provider_url: &str,
    block_number: Option<u64>,
) -> eyre::Result<u64> {
    let provider = try_get_http_provider(provider_url)
        .wrap_err_with(|| format!("bad fork_url provider: {provider_url}"))?;

    let block_id = block_number.map_or(BlockId::latest(), BlockId::number);
    Ok(provider.get_transaction_count(caller).block_id(block_id).await?)
}

pub async fn send_transaction(
    provider: Arc<RetryProvider>,
    mut kind: SendTransactionKind<'_>,
    sequential_broadcast: bool,
    is_fixed_gas_limit: bool,
    estimate_via_rpc: bool,
    estimate_multiplier: u64,
) -> Result<TxHash> {
    if let SendTransactionKind::Raw(tx, _) | SendTransactionKind::Unlocked(tx) = &mut kind {
        if sequential_broadcast {
            let from = tx.inner.inner.from.expect("no sender");

            let tx_nonce = tx.inner.inner.nonce.expect("no nonce");
            for attempt in 0..5 {
                let nonce = provider.get_transaction_count(from).await?;
                match nonce.cmp(&tx_nonce) {
                    Ordering::Greater => {
                        bail!(
                            "EOA nonce changed unexpectedly while sending transactions. Expected {tx_nonce} got {nonce} from provider."
                        );
                    }
                    Ordering::Less => {
                        if attempt == 4 {
                            {
                                bail!(
                                    "After 5 attempts, provider nonce ({nonce}) is still behind expected nonce ({tx_nonce})."
                                );
                            }
                        }
                        warn!(
                            "Expected nonce ({tx_nonce}) is ahead of provider nonce ({nonce}). Retrying in 1 second..."
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
                    }
                    Ordering::Equal => {
                        // Nonces are equal, we can proceed
                        break;
                    }
                }
            }
        }

        // Chains which use `eth_estimateGas` are being sent sequentially and require their
        // gas to be re-estimated right before broadcasting.
        if !is_fixed_gas_limit && estimate_via_rpc {
            estimate_gas(tx, &provider, estimate_multiplier).await?;
        }
    }

    let pending = match kind {
        SendTransactionKind::Unlocked(tx) => {
            debug!("sending transaction from unlocked account {:?}", tx);

            // Submit the transaction
            provider.send_transaction(tx).await?
        }
        SendTransactionKind::Raw(tx, signer) => {
            debug!("sending transaction: {:?}", tx);
            let signed = tx.build(signer).await?;

            // Submit the raw transaction
            provider.send_raw_transaction(signed.encoded_2718().as_ref()).await?
        }
        SendTransactionKind::Signed(tx) => {
            debug!("sending transaction: {:?}", tx);
            provider.send_raw_transaction(tx.encoded_2718().as_ref()).await?
        }
    };

    Ok(*pending.tx_hash())
}

/// How to send a single transaction
#[derive(Clone)]
pub enum SendTransactionKind<'a> {
    Unlocked(WithOtherFields<TransactionRequest>),
    Raw(WithOtherFields<TransactionRequest>, &'a EthereumWallet),
    Signed(TxEnvelope),
}

/// Represents how to send _all_ transactions
pub enum SendTransactionsKind {
    /// Send via `eth_sendTransaction` and rely on the  `from` address being unlocked.
    Unlocked(AddressHashSet),
    /// Send a signed transaction via `eth_sendRawTransaction`
    Raw(AddressHashMap<EthereumWallet>),
}

impl SendTransactionsKind {
    /// Returns the [`SendTransactionKind`] for the given address
    ///
    /// Returns an error if no matching signer is found or the address is not unlocked
    pub fn for_sender(
        &self,
        addr: &Address,
        tx: WithOtherFields<TransactionRequest>,
    ) -> Result<SendTransactionKind<'_>> {
        match self {
            Self::Unlocked(unlocked) => {
                if !unlocked.contains(addr) {
                    {
                        bail!("Sender address {:?} is not unlocked", addr);
                    }
                }
                Ok(SendTransactionKind::Unlocked(tx))
            }
            Self::Raw(wallets) => {
                if let Some(wallet) = wallets.get(addr) {
                    Ok(SendTransactionKind::Raw(tx, wallet))
                } else {
                    {
                        bail!("No matching signer for {:?} found", addr);
                    }
                }
            }
        }
    }
}

/// State after we have bundled all
/// [`TransactionWithMetadata`](forge_script_sequence::TransactionWithMetadata) objects into a
/// single [`ScriptSequenceKind`] object containing one or more script sequences.
pub struct BundledState {
    pub args: ScriptArgs,
    pub script_config: ScriptConfig,
    pub script_wallets: Wallets,
    pub build_data: LinkedBuildData,
    pub sequence: ScriptSequenceKind,
}

impl BundledState {
    pub async fn wait_for_pending(mut self) -> Result<Self> {
        let progress = ScriptProgress::default();
        let progress_ref = &progress;
        let futs = self
            .sequence
            .sequences_mut()
            .iter_mut()
            .enumerate()
            .map(|(sequence_idx, sequence)| async move {
                let rpc_url = sequence.rpc_url();
                let provider = Arc::new(get_http_provider(rpc_url));
                progress_ref
                    .wait_for_pending(
                        sequence_idx,
                        sequence,
                        &provider,
                        self.script_config.config.transaction_timeout,
                    )
                    .await
            })
            .collect::<Vec<_>>();

        let errors = join_all(futs).await.into_iter().filter_map(Result::err).collect::<Vec<_>>();

        self.sequence.save(true, false)?;

        if !errors.is_empty() {
            return Err(eyre::eyre!("{}", errors.iter().format("\n")));
        }

        Ok(self)
    }

    /// Broadcasts transactions from all sequences.
    pub async fn broadcast(mut self) -> Result<BroadcastedState> {
        let required_addresses = self
            .sequence
            .sequences()
            .iter()
            .flat_map(|sequence| {
                sequence
                    .transactions()
                    .filter(|tx| tx.is_unsigned())
                    .map(|tx| tx.from().expect("missing from"))
            })
            .collect::<AddressHashSet>();

        if required_addresses.contains(&Config::DEFAULT_SENDER) {
            eyre::bail!(
                "You seem to be using Foundry's default sender. Be sure to set your own --sender."
            );
        }

        let send_kind = if self.args.unlocked {
            SendTransactionsKind::Unlocked(required_addresses.clone())
        } else {
            let signers = self.script_wallets.into_multi_wallet().into_signers()?;
            let mut missing_addresses = Vec::new();

            for addr in &required_addresses {
                if !signers.contains_key(addr) {
                    missing_addresses.push(addr);
                }
            }

            if !missing_addresses.is_empty() {
                eyre::bail!(
                    "No associated wallet for addresses: {:?}. Unlocked wallets: {:?}",
                    missing_addresses,
                    signers.keys().collect::<Vec<_>>()
                );
            }

            let signers = signers
                .into_iter()
                .map(|(addr, signer)| (addr, EthereumWallet::from_ecdsa_signer(signer)))
                .collect();

            SendTransactionsKind::Raw(signers)
        };

        let progress = ScriptProgress::default();

        for i in 0..self.sequence.sequences().len() {
            let mut sequence = self.sequence.sequences_mut().get_mut(i).unwrap();

            let provider = Arc::new(try_get_http_provider(sequence.rpc_url())?);
            let already_broadcasted = sequence.receipts.len();

            let seq_progress = progress.get_sequence_progress(i, sequence);

            if already_broadcasted < sequence.transactions.len() {
                // Check if any transactions in this sequence need seismic encryption
                let has_any_shielded = sequence
                    .transactions
                    .iter()
                    .skip(already_broadcasted)
                    .any(|tx| tx.has_shielded_args);

                // Fetch TEE public key and recent block once if any transaction needs encryption
                let seismic_info = if has_any_shielded {
                    let pk = provider
                        .get_tee_pubkey()
                        .await
                        .wrap_err("Failed to fetch TEE public key for seismic transaction encryption. Is the RPC endpoint a Seismic node?")?;
                    let block = provider
                        .get_block_number()
                        .await
                        .wrap_err("Failed to fetch latest block number for seismic transaction")?;
                    let block_info = provider
                        .get_block_by_number(block.into())
                        .await
                        .wrap_err("Failed to fetch latest block for seismic transaction")?
                        .ok_or_else(|| eyre::eyre!("Latest block not found"))?;
                    let block_hash = block_info.header.hash;
                    Some((pk, block_hash, block))
                } else {
                    None
                };

                let is_legacy = Chain::from(sequence.chain).is_legacy() || self.args.legacy;
                // Make a one-time gas price estimation
                let (gas_price, eip1559_fees) = match (
                    is_legacy,
                    self.args.with_gas_price,
                    self.args.priority_gas_price,
                ) {
                    (true, Some(gas_price), _) => (Some(gas_price.to()), None),
                    (true, None, _) => (Some(provider.get_gas_price().await?), None),
                    (false, Some(max_fee_per_gas), Some(max_priority_fee_per_gas)) => (
                        None,
                        Some(Eip1559Estimation {
                            max_fee_per_gas: max_fee_per_gas.to(),
                            max_priority_fee_per_gas: max_priority_fee_per_gas.to(),
                        }),
                    ),
                    (false, _, _) => {
                        let mut fees = provider.estimate_eip1559_fees().await.wrap_err("Failed to estimate EIP1559 fees. This chain might not support EIP1559, try adding --legacy to your command.")?;

                        if let Some(gas_price) = self.args.with_gas_price {
                            fees.max_fee_per_gas = gas_price.to();
                        }

                        if let Some(priority_gas_price) = self.args.priority_gas_price {
                            fees.max_priority_fee_per_gas = priority_gas_price.to();
                        }

                        (None, Some(fees))
                    }
                };

                // Iterate through transactions, matching the `from` field with the associated
                // wallet. Then send the transaction. Panics if we find a unknown `from`
                let transactions = sequence
                    .transactions
                    .iter()
                    .skip(already_broadcasted)
                    .map(|tx_with_metadata| {
                        let is_fixed_gas_limit = tx_with_metadata.is_fixed_gas_limit;
                        let needs_encryption = tx_with_metadata.has_shielded_args;

                        let kind = match tx_with_metadata.tx().clone() {
                            TransactionMaybeSigned::Signed { tx, .. } => {
                                SendTransactionKind::Signed(tx)
                            }
                            TransactionMaybeSigned::Unsigned(mut tx) => {
                                let from = tx
                                    .inner
                                    .inner
                                    .from
                                    .expect("No sender for onchain transaction!");

                                tx.set_chain_id(sequence.chain);

                                // Set TxKind::Create explicitly to satisfy `check_reqd_fields` in
                                // alloy
                                if tx.inner.inner.to.is_none() {
                                    tx.set_create();
                                }

                                if needs_encryption {
                                    // For seismic transactions, use legacy gas pricing
                                    let legacy_gas_price = gas_price.unwrap_or_else(|| {
                                        let fees = eip1559_fees.expect("was set above");
                                        fees.max_fee_per_gas
                                    });
                                    tx.set_gas_price(legacy_gas_price);
                                } else if let Some(gas_price) = gas_price {
                                    tx.set_gas_price(gas_price);
                                } else {
                                    let eip1559_fees = eip1559_fees.expect("was set above");
                                    tx.set_max_priority_fee_per_gas(
                                        eip1559_fees.max_priority_fee_per_gas,
                                    );
                                    tx.set_max_fee_per_gas(eip1559_fees.max_fee_per_gas);
                                }

                                // Encrypt calldata for transactions with shielded parameters
                                if needs_encryption {
                                    let (network_pk, block_hash, block_number) =
                                        seismic_info.as_ref().expect(
                                            "seismic info should be fetched when shielded txs exist",
                                        );
                                    encrypt_transaction_for_seismic(
                                        &mut tx,
                                        network_pk,
                                        *block_hash,
                                        *block_number,
                                        !is_fixed_gas_limit,
                                    )?;
                                }

                                send_kind.for_sender(&from, tx)?
                            }
                        };

                        Ok((kind, is_fixed_gas_limit))
                    })
                    .collect::<Result<Vec<_>>>()?;

                // Save the same encrypted request that will be broadcast so that
                // checkpoint saves (broadcast/) record encrypted calldata, not plaintext.
                // Plaintext is preserved in `plaintext_input` for cache/ (--resume).
                // Arguments are also redacted in broadcast/ with plaintext kept in cache/.
                if has_any_shielded {
                    for (tx_meta, (kind, _)) in sequence
                        .transactions
                        .iter_mut()
                        .skip(already_broadcasted)
                        .zip(&transactions)
                    {
                        if tx_meta.has_shielded_args {
                            // Save and redact arguments
                            if let Some(ref args) = tx_meta.arguments {
                                tx_meta.plaintext_arguments = Some(args.clone());
                                tx_meta.arguments = Some(redact_shielded_arguments(
                                    tx_meta.function.as_deref(),
                                    args,
                                ));
                            }

                            if let Some(unsigned_tx) = tx_meta.transaction.as_unsigned_mut()
                                && let SendTransactionKind::Raw(encrypted, _)
                                | SendTransactionKind::Unlocked(encrypted) = kind
                            {
                                // Preserve the local resume input before replacing the public copy.
                                tx_meta.plaintext_input =
                                    unsigned_tx.inner.inner.input.input().cloned();

                                *unsigned_tx = encrypted.clone();
                            }
                        }
                    }
                }

                let estimate_via_rpc =
                    has_different_gas_calc(sequence.chain) || self.args.skip_simulation;

                // We only wait for a transaction receipt before sending the next transaction, if
                // there is more than one signer. There would be no way of assuring
                // their order otherwise.
                // Or if the chain does not support batched transactions (eg. Arbitrum).
                // Or if we need to invoke eth_estimateGas before sending transactions.
                let sequential_broadcast = estimate_via_rpc
                    || self.args.slow
                    || required_addresses.len() != 1
                    || !has_batch_support(sequence.chain);

                // We send transactions and wait for receipts in batches.
                let batch_size = if sequential_broadcast { 1 } else { self.args.batch_size };
                let mut index = already_broadcasted;

                for (batch_number, batch) in transactions.chunks(batch_size).enumerate() {
                    let mut pending_transactions = vec![];

                    seq_progress.inner.write().set_status(&format!(
                        "Sending transactions [{} - {}]",
                        batch_number * batch_size,
                        batch_number * batch_size + std::cmp::min(batch_size, batch.len()) - 1
                    ));
                    for (kind, is_fixed_gas_limit) in batch {
                        let fut = send_transaction(
                            provider.clone(),
                            kind.clone(),
                            sequential_broadcast,
                            *is_fixed_gas_limit,
                            estimate_via_rpc,
                            self.args.gas_estimate_multiplier,
                        );
                        pending_transactions.push(fut);
                    }

                    if !pending_transactions.is_empty() {
                        let mut buffer = futures::stream::iter(pending_transactions).buffered(7);

                        while let Some(tx_hash) = buffer.next().await {
                            let tx_hash = tx_hash.wrap_err("Failed to send transaction")?;
                            sequence.add_pending(index, tx_hash);

                            // Checkpoint save
                            self.sequence.save(true, false)?;
                            sequence = self.sequence.sequences_mut().get_mut(i).unwrap();

                            seq_progress.inner.write().tx_sent(tx_hash);
                            index += 1;
                        }

                        // Checkpoint save
                        self.sequence.save(true, false)?;
                        sequence = self.sequence.sequences_mut().get_mut(i).unwrap();

                        progress
                            .wait_for_pending(
                                i,
                                sequence,
                                &provider,
                                self.script_config.config.transaction_timeout,
                            )
                            .await?
                    }
                    // Checkpoint save
                    self.sequence.save(true, false)?;
                    sequence = self.sequence.sequences_mut().get_mut(i).unwrap();
                }
            }

            let (total_gas, total_gas_price, total_paid) =
                sequence.receipts.iter().fold((0, 0, 0), |acc, receipt| {
                    let gas_used = receipt.gas_used;
                    let gas_price = receipt.effective_gas_price as u64;
                    (acc.0 + gas_used, acc.1 + gas_price, acc.2 + gas_used * gas_price)
                });
            let paid = format_units(total_paid, 18).unwrap_or_else(|_| "N/A".to_string());
            let avg_gas_price = format_units(total_gas_price / sequence.receipts.len() as u64, 9)
                .unwrap_or_else(|_| "N/A".to_string());

            let token_symbol = NamedChain::try_from(sequence.chain)
                .unwrap_or_default()
                .native_currency_symbol()
                .unwrap_or("ETH");
            seq_progress.inner.write().set_status(&format!(
                "Total Paid: {} {} ({} gas * avg {} gwei)\n",
                paid.trim_end_matches('0'),
                token_symbol,
                total_gas,
                avg_gas_price.trim_end_matches('0').trim_end_matches('.')
            ));
            seq_progress.inner.write().finish();
        }

        if !shell::is_json() {
            sh_println!("\n\n==========================")?;
            sh_println!("\nONCHAIN EXECUTION COMPLETE & SUCCESSFUL.")?;
        }

        Ok(BroadcastedState {
            args: self.args,
            script_config: self.script_config,
            build_data: self.build_data,
            sequence: self.sequence,
        })
    }

    pub fn verify_preflight_check(&self) -> Result<()> {
        for sequence in self.sequence.sequences() {
            if self.args.verifier.verifier == VerificationProviderType::Etherscan
                && self
                    .script_config
                    .config
                    .get_etherscan_api_key(Some(sequence.chain.into()))
                    .is_none()
            {
                eyre::bail!("Missing etherscan key for chain {}", sequence.chain);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(vals: &[&str]) -> Vec<String> {
        vals.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_redact_simple_shielded() {
        // mint(address,suint256) — second arg is shielded
        let result = redact_shielded_arguments(
            Some("mint(address,suint256)"),
            &args(&["0x7ff1bAdb", "2000000000000000000000000000"]),
        );
        assert_eq!(result, args(&["0x7ff1bAdb", "<shielded>"]));
    }

    #[test]
    fn test_redact_no_shielded() {
        // transfer(address,uint256) — no shielded
        let result =
            redact_shielded_arguments(Some("transfer(address,uint256)"), &args(&["0xabc", "1000"]));
        assert_eq!(result, args(&["0xabc", "1000"]));
    }

    #[test]
    fn test_redact_all_shielded() {
        // secretTransfer(saddress,suint256) — both shielded
        let result = redact_shielded_arguments(
            Some("secretTransfer(saddress,suint256)"),
            &args(&["0xabc", "1000"]),
        );
        assert_eq!(result, args(&["<shielded>", "<shielded>"]));
    }

    #[test]
    fn test_redact_struct_with_shielded() {
        // executeOrder((address,suint256,uint256)) — tuple with shielded component
        let result = redact_shielded_arguments(
            Some("executeOrder((address,suint256,uint256))"),
            &args(&["(0xabc, 1000, 42)"]),
        );
        // The whole tuple arg is redacted because it contains a shielded type
        assert_eq!(result, args(&["<shielded>"]));
    }

    #[test]
    fn test_redact_struct_without_shielded() {
        // executeOrder((address,uint256)) — tuple with no shielded
        let result = redact_shielded_arguments(
            Some("executeOrder((address,uint256))"),
            &args(&["(0xabc, 1000)"]),
        );
        assert_eq!(result, args(&["(0xabc, 1000)"]));
    }

    #[test]
    fn test_redact_mixed_struct_and_plain() {
        // process((address,suint256),uint256) — first is shielded tuple, second is plain
        let result = redact_shielded_arguments(
            Some("process((address,suint256),uint256)"),
            &args(&["(0xabc, 1000)", "42"]),
        );
        assert_eq!(result, args(&["<shielded>", "42"]));
    }

    #[test]
    fn test_redact_nested_struct() {
        // deep(((suint256))) — nested tuple with shielded
        let result = redact_shielded_arguments(Some("deep(((suint256)))"), &args(&["((1000))"]));
        assert_eq!(result, args(&["<shielded>"]));
    }

    #[test]
    fn test_redact_array_shielded() {
        // batchMint(address,suint256[]) — array of shielded type
        let result = redact_shielded_arguments(
            Some("batchMint(address,suint256[])"),
            &args(&["0xabc", "[1000, 2000]"]),
        );
        assert_eq!(result, args(&["0xabc", "<shielded>"]));
    }

    #[test]
    fn test_redact_sbytes_shielded() {
        // storeSecret(sbytes32,address) — sbytes32 is shielded
        let result = redact_shielded_arguments(
            Some("storeSecret(sbytes32,address)"),
            &args(&["0xdeadbeef", "0xabc"]),
        );
        assert_eq!(result, args(&["<shielded>", "0xabc"]));
    }

    #[test]
    fn test_redact_no_function_sig() {
        // No function signature — return args unchanged
        let result = redact_shielded_arguments(None, &args(&["0xabc", "1000"]));
        assert_eq!(result, args(&["0xabc", "1000"]));
    }

    #[test]
    fn test_redact_empty_args() {
        let result = redact_shielded_arguments(Some("noArgs()"), &[]);
        assert!(result.is_empty());
    }

    #[test]
    fn test_split_top_level_params_simple() {
        assert_eq!(split_top_level_params("address,uint256"), vec!["address", "uint256"]);
    }

    #[test]
    fn test_split_top_level_params_with_tuple() {
        assert_eq!(
            split_top_level_params("(address,suint256),uint256"),
            vec!["(address,suint256)", "uint256"]
        );
    }

    #[test]
    fn test_split_top_level_params_nested_tuple() {
        assert_eq!(
            split_top_level_params("((suint256,address),uint256),bool"),
            vec!["((suint256,address),uint256)", "bool"]
        );
    }

    #[test]
    fn test_type_contains_shielded_plain() {
        assert!(type_contains_shielded("suint256"));
        assert!(type_contains_shielded("saddress"));
        assert!(type_contains_shielded("suint256[]"));
        assert!(!type_contains_shielded("uint256"));
        assert!(!type_contains_shielded("address"));
    }

    #[test]
    fn test_type_contains_shielded_tuple() {
        assert!(type_contains_shielded("(address,suint256)"));
        assert!(type_contains_shielded("(address,suint256,uint256)"));
        assert!(!type_contains_shielded("(address,uint256)"));
    }

    #[test]
    fn test_type_contains_shielded_nested_tuple() {
        assert!(type_contains_shielded("((suint256))"));
        assert!(type_contains_shielded("((address,(suint256,uint256)),bool)"));
        assert!(!type_contains_shielded("((address,uint256),bool)"));
    }
}
