//! Forking at a transaction of a block that holds ML-DSA-65 transactions.

use alloy_primitives::{Address, TxHash, TxKind, U256};
use alloy_rpc_types::TransactionRequest as AlloyTransactionRequest;
use alloy_serde::WithOtherFields;
use anvil::{NodeConfig, eth::EthApi, spawn};
use anvil_core::eth::transaction::ReceiptResponse;
use seismic_prelude::foundry::TransactionRequest;
use std::time::Duration;

fn transfer(from: Address, to: Address) -> WithOtherFields<TransactionRequest> {
    WithOtherFields::new(TransactionRequest {
        inner: AlloyTransactionRequest {
            from: Some(from),
            to: Some(TxKind::Call(to)),
            value: Some(U256::from(1)),
            ..Default::default()
        },
        ..Default::default()
    })
}

/// Waits for the background miner to include `hash`.
async fn mined_receipt(api: &EthApi, hash: TxHash) -> ReceiptResponse {
    for _ in 0..100 {
        if let Some(receipt) = api.transaction_receipt(hash).await.unwrap() {
            return receipt;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("transaction {hash} was not mined");
}

/// Transaction objects redact ML-DSA-65 signatures to zero `r` and `s`. The fork's forced
/// transactions are rebuilt from their raw bytes, keep their sender and pay the signature gas.
#[tokio::test(flavor = "multi_thread")]
async fn test_seismic_fork_transaction_hash_with_pq_transaction() {
    let config = NodeConfig::test();
    let (_, pq_signer) = config.pq_genesis_accounts().remove(0);
    let ecdsa = config.genesis_accounts[0].address();
    let (api, handle) = spawn(config).await;
    let recipient = Address::repeat_byte(0x66);

    let pq_hash = api.send_transaction(transfer(pq_signer.address(), recipient)).await.unwrap();
    let receipt = mined_receipt(&api, pq_hash).await;
    assert_eq!(receipt.gas_used, 105_176);

    let (fork, _fork_handle) = spawn(
        NodeConfig::test()
            .with_eth_rpc_url(Some(handle.http_endpoint()))
            .with_fork_transaction_hash(Some(pq_hash)),
    )
    .await;
    assert_eq!(fork.block_number().unwrap(), U256::from(receipt.block_number.unwrap() - 1));

    // The next mined block replays the forced ML-DSA-65 transaction first.
    fork.send_transaction(transfer(ecdsa, recipient)).await.unwrap();
    let replayed = mined_receipt(&fork, pq_hash).await;
    assert!(replayed.inner.as_receipt_with_bloom().receipt.status.coerce_status());
    assert_eq!(replayed.from, pq_signer.address());
    assert_eq!(replayed.gas_used, 105_176);
    assert_eq!(fork.balance(recipient, None).await.unwrap(), U256::from(2));
}
