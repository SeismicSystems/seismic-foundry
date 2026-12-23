//! Shared utilities for seismic transaction encryption in scast commands.

use alloy_consensus::BlockHeader;
use alloy_network::TransactionBuilder;
use alloy_primitives::{Address, Bytes, aliases::U96};
use alloy_provider::Provider;
use alloy_rpc_types::BlockNumberOrTag;
use alloy_serde::WithOtherFields;
use clap::Args;
use eyre::Result;
use seismic_alloy_consensus::{GasPayment, WireGas};
use seismic_alloy_network::fillers::gas_limit_from_twin_estimate;
use seismic_crypto::pq::SharedSecret;
use seismic_prelude::foundry::{
    AnyNetwork, EthereumWallet, InputDecryptionElements, TransactionRequest, TxSeismicElements,
};

/// Public payment selection shared by encrypted sends and calls.
#[derive(Clone, Debug, Default, Args)]
pub struct GasPaymentArgs {
    /// Signed fee preference: auto, native, or token:<nonzero token address>.
    /// Explicit Native/Token requires an encrypted --seismic transaction.
    #[arg(long, value_name = "auto|native|token:ADDRESS", value_parser = parse_gas_payment)]
    pub gas_payment: Option<GasPayment>,
}

impl GasPaymentArgs {
    /// Resolve omission before signing, without changing transparent routing.
    pub fn resolve(&self, seismic: bool) -> Result<GasPayment> {
        let payment = self.gas_payment.unwrap_or_default();
        if !seismic && payment != GasPayment::Auto {
            eyre::bail!("Explicit gas payment requires an encrypted --seismic transaction");
        }
        Ok(payment)
    }
}

fn parse_gas_payment(value: &str) -> Result<GasPayment, String> {
    match value {
        "auto" => Ok(GasPayment::Auto),
        "native" => Ok(GasPayment::Native),
        _ => {
            let token = value
                .strip_prefix("token:")
                .ok_or_else(|| "Expected auto, native, or token:<address>".to_string())?
                .parse::<Address>()
                .map_err(|_| "Invalid gas token address".to_string())?;
            let payment = GasPayment::Token(token);
            payment.validate().map_err(|_| "Gas token address must be nonzero".to_string())?;
            Ok(payment)
        }
    }
}

/// Fetch the latest block and create seismic elements with a real block hash, encapsulating a
/// fresh ML-KEM secret to the network's tx-io key (`seismic_getTeePublicKey`).
/// Returns the elements, the secret that encrypts the calldata and decrypts a signed-read
/// response, and the block gas limit (to avoid a duplicate RPC call if gas estimation is needed
/// later).
pub async fn create_seismic_elements<P: Provider<AnyNetwork>>(
    provider: &P,
    network_pubkey: &[u8],
    signed_read: bool,
) -> Result<(TxSeismicElements, SharedSecret, u64)> {
    let (encapsulated_key, shared_secret) = TxSeismicElements::encapsulate(network_pubkey)
        .map_err(|e| eyre::eyre!("Failed to encapsulate to the network key: {e}"))?;
    let encryption_nonce = U96::random();

    let block = provider
        .get_block_by_number(BlockNumberOrTag::Latest)
        .await?
        .ok_or_else(|| eyre::eyre!("Failed to fetch latest block"))?;
    let header = &block.header;

    let elements = TxSeismicElements {
        encapsulated_key,
        encryption_nonce,
        message_version: 0,
        recent_block_hash: header.hash,
        expires_at_block: header.number() + 100,
        signed_read,
    };

    Ok((elements, shared_secret, header.gas_limit()))
}

/// Set seismic tx fields and convert EIP-1559 fees to legacy gas_price.
pub fn prepare_seismic_fields(
    tx: &mut WithOtherFields<TransactionRequest>,
    seismic_elements: TxSeismicElements,
) {
    tx.inner.transaction_type = Some(seismic_prelude::foundry::TxSeismic::TX_TYPE);
    tx.seismic_elements = Some(seismic_elements);

    if tx.inner.gas_price.is_none() {
        if let Some(max_fee) = tx.inner.max_fee_per_gas {
            tx.inner.gas_price = Some(max_fee);
        }
    }
    tx.inner.max_fee_per_gas = None;
    tx.inner.max_priority_fee_per_gas = None;
}

/// Encrypt the tx input using the same metadata() the server uses for decryption.
/// An empty plaintext still produces an authenticated tag.
pub fn encrypt_tx_input(
    tx: &mut WithOtherFields<TransactionRequest>,
    original_input: &Bytes,
    shared_secret: &SharedSecret,
    sender: alloy_primitives::Address,
) -> Result<()> {
    let metadata = tx
        .metadata(sender)
        .map_err(|e| eyre::eyre!("Failed to create encryption metadata: {e}"))?;

    let encrypted_input = metadata
        .client_encrypt(original_input, shared_secret)
        .map_err(|e| eyre::eyre!("Failed to encrypt input data: {e}"))?;

    tx.inner.input = alloy_rpc_types::TransactionInput { input: Some(encrypted_input), data: None };
    Ok(())
}

/// Price the write even though the signed read uses a different nonce and ciphertext.
pub async fn estimate_write_from_twin<P: Provider<AnyNetwork>>(
    provider: &P,
    twin: &WithOtherFields<TransactionRequest>,
    wallet: &EthereumWallet,
) -> Result<u64> {
    let estimate =
        foundry_common::seismic::request_signed_gas_estimate(provider, twin, wallet).await?;
    let input = twin.inner.input.input().ok_or_else(|| eyre::eyre!("missing encrypted input"))?;
    let is_create = twin.to().is_none();
    // scast signs with ECDSA. The eventual write has the same length as the twin.
    Ok(gas_limit_from_twin_estimate(
        estimate,
        WireGas::new(input, is_create, 0),
        WireGas::upper_bound(input.len(), is_create, 0),
    ))
}

/// Build a separately encrypted, call-only estimate from a plaintext write request.
fn prepare_signed_gas_estimate(
    tx: &WithOtherFields<TransactionRequest>,
    block_gas_limit: u64,
    shared_secret: &SharedSecret,
) -> Result<WithOtherFields<TransactionRequest>> {
    let mut estimate = tx.clone();
    let elements = estimate
        .seismic_elements
        .as_mut()
        .ok_or_else(|| eyre::eyre!("Missing seismic elements for gas estimation"))?;
    elements.signed_read = true;
    // signed_read is authenticated metadata. Encrypt again with a fresh nonce:
    // reusing the write's AES-GCM key/nonce with different AAD is unsafe.
    elements.encryption_nonce = U96::random();
    estimate.set_gas_limit(block_gas_limit);
    let sender = tx.from.ok_or_else(|| eyre::eyre!("Missing sender for gas estimation"))?;
    let input = tx.inner.input.input().unwrap_or_default();
    encrypt_tx_input(&mut estimate, input, shared_secret, sender)?;
    Ok(estimate)
}

/// Estimate a plaintext seismic write using a separate signed-read payload.
/// Only the gas limit is updated; the caller must encrypt the write afterward.
/// Falls back to `block_gas_limit` if estimation fails.
pub async fn estimate_gas_signed<P: Provider<AnyNetwork>>(
    provider: &P,
    tx: &mut WithOtherFields<TransactionRequest>,
    wallet: &EthereumWallet,
    block_gas_limit: u64,
    shared_secret: &SharedSecret,
) -> Result<()> {
    let tx_for_estimate = prepare_signed_gas_estimate(tx, block_gas_limit, shared_secret)?;

    match estimate_write_from_twin(provider, &tx_for_estimate, wallet).await {
        Ok(gas_limit) => tx.set_gas_limit(gas_limit),
        Err(e) => {
            sh_warn!(
                "Signed gas estimation failed ({e}), using block gas limit ({block_gas_limit}). \
                 Use --gas-limit for precise control."
            )?;
            tx.set_gas_limit(block_gas_limit);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, TxKind, U256};
    use alloy_provider::ProviderBuilder;
    use alloy_signer_local::PrivateKeySigner;
    use alloy_transport::mock::Asserter;

    const BLOCK_GAS_LIMIT: u64 = 30_000_000;

    #[test]
    fn gas_payment_cli_parsing_and_routing() {
        use crate::cmd::{call::CallArgs, send::SendTxArgs};
        use clap::Parser;

        for (value, expected) in [
            ("auto", GasPayment::Auto),
            ("native", GasPayment::Native),
            (
                "token:0x2222222222222222222222222222222222222222",
                GasPayment::Token(Address::repeat_byte(0x22)),
            ),
        ] {
            assert_eq!(parse_gas_payment(value).unwrap(), expected);
            assert!(
                SendTxArgs::try_parse_from(["send", "--seismic", "--gas-payment", value]).is_ok()
            );
            assert!(
                CallArgs::try_parse_from(["call", "--seismic", "--gas-payment", value]).is_ok()
            );
            let args = GasPaymentArgs { gas_payment: Some(expected) };
            assert_eq!(args.resolve(true).unwrap(), expected);
            assert_eq!(args.resolve(false).is_ok(), expected == GasPayment::Auto);
        }
        assert_eq!(GasPaymentArgs::default().resolve(true).unwrap(), GasPayment::Auto);
        assert_eq!(GasPaymentArgs::default().resolve(false).unwrap(), GasPayment::Auto);

        for invalid in [
            "",
            "Native",
            "token",
            "token:0x1234",
            "token:not-an-address",
            "token:0x0000000000000000000000000000000000000000",
        ] {
            assert!(parse_gas_payment(invalid).is_err(), "accepted {invalid}");
            assert!(SendTxArgs::try_parse_from(["send", "--gas-payment", invalid]).is_err());
            assert!(CallArgs::try_parse_from(["call", "--gas-payment", invalid]).is_err());
        }
    }

    #[test]
    fn gas_payment_survives_estimation_without_changing_aad() {
        let encryption_sk = SecretKey::from_slice(&[1; 32]).unwrap();
        let network_sk = SecretKey::from_slice(&[2; 32]).unwrap();
        let network_pk = PublicKey::from_secret_key(&Secp256k1::new(), &network_sk);
        let sender = Address::repeat_byte(0x11);
        let input = Bytes::from_static(b"calldata");
        let original = plaintext_write(sender, input.clone());
        let mut ciphertext = None;

        for payment in
            [GasPayment::Auto, GasPayment::Native, GasPayment::Token(Address::repeat_byte(0x22))]
        {
            let mut write = original.clone();
            write.gas_payment = payment;
            assert_eq!(write.metadata(sender).unwrap(), original.metadata(sender).unwrap());
            let estimate =
                prepare_signed_gas_estimate(&write, BLOCK_GAS_LIMIT, &network_pk, &encryption_sk)
                    .unwrap();
            assert_eq!(estimate.gas_payment, payment);
            assert_eq!(write.gas_payment, payment);
            assert!(estimate.seismic_elements.as_ref().unwrap().signed_read);
            assert!(!write.seismic_elements.as_ref().unwrap().signed_read);
            write.set_gas_limit(50_000);
            encrypt_tx_input(&mut write, &input, &network_pk, &encryption_sk, sender).unwrap();
            assert_eq!(write.gas_payment, payment);
            assert_eq!(write.gas_limit(), Some(50_000));
            let encrypted = write.inner.input.input().unwrap().clone();
            if let Some(expected) = &ciphertext {
                assert_eq!(&encrypted, expected, "payment choice must not change AAD");
            } else {
                ciphertext = Some(encrypted);
            }
        }
    }

    fn plaintext_write(sender: Address, input: Bytes) -> WithOtherFields<TransactionRequest> {
        let mut tx = WithOtherFields::<TransactionRequest>::default();
        tx.set_from(sender);
        tx.set_chain_id(5124);
        tx.set_nonce(7);
        tx.set_to(Address::repeat_byte(0x22));
        tx.set_value(U256::from(123));
        tx.set_gas_price(1_000_000_000);
        TransactionBuilder::set_input(&mut tx, input);
        let encryption_sk = SecretKey::from_slice(&[1; 32]).unwrap();
        prepare_seismic_fields(
            &mut tx,
            TxSeismicElements {
                encryption_pubkey: PublicKey::from_secret_key(&Secp256k1::new(), &encryption_sk),
                encryption_nonce: U96::from(42),
                recent_block_hash: B256::repeat_byte(0x33),
                expires_at_block: 100,
                signed_read: false,
                ..Default::default()
            },
        );
        tx
    }

    #[test]
    fn test_seismic_gas_estimate_separates_read_and_write_encryption() {
        let encryption_sk = SecretKey::from_slice(&[1; 32]).unwrap();
        let network_sk = SecretKey::from_slice(&[2; 32]).unwrap();
        let network_pk = PublicKey::from_secret_key(&Secp256k1::new(), &network_sk);
        let sender = Address::repeat_byte(0x11);

        // Cover ordinary calls, contract creation, and empty-calldata transfers.
        for to in [TxKind::Call(Address::repeat_byte(0x22)), TxKind::Create] {
            for input in [Bytes::from_static(b"calldata"), Bytes::new()] {
                let mut write = plaintext_write(sender, input.clone());
                write.set_kind(to);
                let original = write.clone();
                let estimate = prepare_signed_gas_estimate(
                    &write,
                    BLOCK_GAS_LIMIT,
                    &network_pk,
                    &encryption_sk,
                )
                .unwrap();

                assert_eq!(write, original);
                assert_eq!(estimate.gas_limit(), Some(BLOCK_GAS_LIMIT));
                let read_metadata = estimate.metadata(sender).unwrap();
                let write_metadata = write.metadata(sender).unwrap();
                assert!(read_metadata.seismic_elements.signed_read);
                assert!(!write_metadata.seismic_elements.signed_read);
                assert_ne!(
                    read_metadata.seismic_elements.encryption_nonce,
                    write_metadata.seismic_elements.encryption_nonce,
                );
                let mut expected_metadata = write_metadata.clone();
                expected_metadata.seismic_elements.signed_read = true;
                expected_metadata.seismic_elements.encryption_nonce =
                    read_metadata.seismic_elements.encryption_nonce;
                assert_eq!(read_metadata, expected_metadata);

                let read_input = estimate.inner.input.input().unwrap();
                assert_eq!(
                    read_metadata.decrypt_request(&network_sk, read_input).unwrap(),
                    input.as_ref(),
                );

                // This is the send path: only after estimation do we encrypt the write.
                write.set_gas_limit(50_000);
                encrypt_tx_input(&mut write, &input, &network_pk, &encryption_sk, sender).unwrap();
                assert_eq!(write.metadata(sender).unwrap(), write_metadata);
                let write_input = write.inner.input.input().unwrap();
                assert_eq!(
                    write_metadata.decrypt_request(&network_sk, write_input).unwrap(),
                    input.as_ref(),
                );
                if !input.is_empty() {
                    assert_ne!(read_input, write_input);
                    // Merely flipping the flag after encryption must not authenticate.
                    let mut wrong_metadata = read_metadata;
                    wrong_metadata.seismic_elements.signed_read = false;
                    assert!(wrong_metadata.decrypt_request(&network_sk, read_input).is_err());
                }
            }
        }
    }

    #[tokio::test]
    async fn test_seismic_gas_estimate_only_updates_write_gas() {
        let encryption_sk = SecretKey::from_slice(&[1; 32]).unwrap();
        let network_sk = SecretKey::from_slice(&[2; 32]).unwrap();
        let network_pk = PublicKey::from_secret_key(&Secp256k1::new(), &network_sk);
        let signer = PrivateKeySigner::random();
        let sender = signer.address();
        let wallet = EthereumWallet::from(signer);

        for succeeds in [true, false] {
            let asserter = Asserter::new();
            if succeeds {
                asserter.push_success(&U256::from(50_000));
            } else {
                asserter.push_failure_msg("estimation unavailable");
            }
            let provider = ProviderBuilder::<_, _, AnyNetwork>::default()
                .connect_mocked_client(asserter.clone());
            let mut tx = plaintext_write(sender, Bytes::from_static(b"calldata"));
            let mut expected = tx.clone();
            expected.set_gas_limit(if succeeds { 50_000 } else { BLOCK_GAS_LIMIT });

            estimate_gas_signed(
                &provider,
                &mut tx,
                &wallet,
                BLOCK_GAS_LIMIT,
                &network_pk,
                &encryption_sk,
            )
            .await
            .unwrap();

            assert_eq!(tx, expected);
            assert!(asserter.read_q().is_empty(), "estimate must reach the RPC transport");
        }
    }
}
