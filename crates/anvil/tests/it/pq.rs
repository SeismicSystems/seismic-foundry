//! Integration tests for optional post-quantum (ML-DSA-65) dev accounts, gas, signing, and
//! `includePqSignatures` RPC lookup behavior in sanvil.

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_network::eip2718::{Decodable2718, Encodable2718};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, hex::FromHex};
use alloy_rpc_types::{TransactionRequest as AlloyTransactionRequest, state::EvmOverrides};
use alloy_serde::WithOtherFields;
use anvil::{NodeConfig, spawn};
use anvil_core::eth::EthRequest;
use anvil_rpc::response::ResponseResult;
use seismic_alloy_consensus::SeismicSignature;
use seismic_prelude::foundry::{SeismicCallRequest, TransactionRequest, TxEnvelope};

/// Runs an `eth_*` request through the RPC dispatcher and returns its JSON result.
async fn rpc(
    api: &anvil::eth::EthApi,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let request = serde_json::json!({ "method": method, "params": params });
    match api.execute(serde_json::from_value::<EthRequest>(request).unwrap()).await {
        ResponseResult::Success(value) => value,
        ResponseResult::Error(err) => panic!("{method} failed: {err:?}"),
    }
}

/// sanvil funds the post-quantum (ML-DSA-65) dev accounts next to the ECDSA ones: the mnemonic's
/// at `m/44'/5124'/0'/0'/i'` (account 0's seed is the one Seismic SDKs test with), then one
/// seeded from each ECDSA dev key.
#[tokio::test(flavor = "multi_thread")]
async fn test_seismic_pq_dev_accounts_are_funded() {
    let config = NodeConfig::test();
    let accounts = config.pq_genesis_accounts();
    let ecdsa = config.genesis_accounts.clone();
    assert_eq!(accounts.len(), 2 * ecdsa.len());
    assert_eq!(
        accounts[0].0,
        B256::from_hex("0x125fecff385e0688a45480079b430e4c327a498447917e86d52887ab335a5fd5")
            .unwrap()
    );
    assert_eq!(accounts[ecdsa.len()].0, ecdsa[0].to_bytes());
    let balance = config.genesis_balance;
    let (api, _handle) = spawn(config).await;
    for (_, signer) in accounts {
        assert_eq!(api.balance(signer.address(), None).await.unwrap(), balance);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_funded_pq_accounts_can_be_locked() {
    let config = NodeConfig::test().with_signer_accounts(Vec::new());
    let funded = config.pq_genesis_accounts()[0].1.address();
    let (api, _handle) = spawn(config).await;
    assert!(!api.balance(funded, None).await.unwrap().is_zero());
    let mut request = TransactionRequest::default();
    request.from = Some(funded);
    request.to = Some(TxKind::Call(Address::repeat_byte(0x66)));
    request.transaction_type = Some(2);
    request.max_fee_per_gas = Some(20_000_000_000);
    request.max_priority_fee_per_gas = Some(1_000_000_000);
    request.gas = Some(150_000);
    assert!(api.sign_transaction(WithOtherFields::new(request)).await.is_err());
}

/// An ML-DSA-65 EIP-1559 transfer pays 84,176 gas for its signature, as on reth: the pool
/// rejects it below 105,176 gas, a signed estimate returns 105,176 and the receipt charges it.
/// Its transaction object is Ethereum-compatible unless `includePqSignatures` is set.
#[tokio::test(flavor = "multi_thread")]
async fn test_seismic_ml_dsa_65_transfer() {
    let config = NodeConfig::test();
    let (_, signer) = config.pq_genesis_accounts().remove(0);
    let (api, _handle) = spawn(config).await;
    let chain_id = api.chain_id();
    let sign = |gas_limit: u64| {
        let tx = TxEip1559 {
            chain_id,
            nonce: 0,
            gas_limit,
            max_fee_per_gas: 20e9 as u128,
            max_priority_fee_per_gas: 1e9 as u128,
            to: TxKind::Call(Address::repeat_byte(0x55)),
            value: U256::from(1),
            ..Default::default()
        };
        let hash = SignableTransaction::<Signature>::signature_hash(&tx);
        let signed = tx.into_signed(SeismicSignature::MlDsa65(signer.sign_hash(&hash)));
        Bytes::from(TxEnvelope::Eip1559(signed).encoded_2718())
    };

    assert!(api.send_raw_transaction(sign(105_175)).await.is_err(), "below the pool minimum");
    let estimate = api
        .estimate_gas(SeismicCallRequest::Bytes(sign(1_000_000)), None, EvmOverrides::default())
        .await
        .unwrap();
    assert_eq!(estimate, U256::from(105_176));

    let hash = api.send_raw_transaction(sign(105_176)).await.unwrap();
    api.mine_one().await;
    let receipt = api.transaction_receipt(hash).await.unwrap().unwrap();
    assert!(receipt.inner.as_receipt_with_bloom().receipt.status.coerce_status());
    assert_eq!(receipt.gas_used, 105_176);
    assert_eq!(receipt.from, signer.address());

    // Ethereum-compatible by default: zero `r/s/v/yParity`, no post-quantum fields.
    let block = format!("{:#x}", receipt.block_number.unwrap());
    for (method, params) in [
        ("eth_getTransactionByHash", vec![serde_json::json!(hash)]),
        ("eth_getTransactionByBlockNumberAndIndex", vec![block.clone().into(), "0x0".into()]),
        (
            "eth_getTransactionByBlockHashAndIndex",
            vec![serde_json::json!(receipt.block_hash), "0x0".into()],
        ),
    ] {
        let with_flag = |flag: bool| [params.clone(), vec![flag.into()]].concat().into();
        let tx = rpc(&api, method, params.clone().into()).await;
        assert_eq!(tx["hash"], serde_json::json!(hash));
        assert_eq!(tx["from"], serde_json::json!(signer.address()));
        assert_eq!(tx["r"], "0x0");
        assert_eq!(tx["yParity"], "0x0");
        assert!(tx.get("signatureScheme").is_none() && tx.get("pqPublicKey").is_none());
        assert_eq!(rpc(&api, method, with_flag(false)).await, tx);

        // `includePqSignatures = true` adds the signature fields, and nothing else changes.
        let with_pq = rpc(&api, method, with_flag(true)).await;
        assert_eq!(with_pq["hash"], tx["hash"]);
        assert_eq!(with_pq["r"], "0x0");
        assert_eq!(with_pq["signatureScheme"], "ml-dsa-65");
        assert_eq!(with_pq["pqPublicKey"].as_str().unwrap().len(), 2 + 2 * 1952);
        assert_eq!(with_pq["pqSignature"].as_str().unwrap().len(), 2 + 2 * 3309);
    }
    for (method, block) in [
        ("eth_getBlockByNumber", serde_json::json!(block)),
        ("eth_getBlockByHash", serde_json::json!(receipt.block_hash)),
    ] {
        let default = rpc(&api, method, serde_json::json!([block, true])).await;
        assert!(default["transactions"][0].get("pqSignature").is_none());
        let with_pq = rpc(&api, method, serde_json::json!([block, true, true])).await;
        assert_eq!(with_pq["transactions"][0]["signatureScheme"], "ml-dsa-65");
    }

    // The raw transaction keeps its signature.
    let raw = api.raw_transaction(hash).await.unwrap().unwrap();
    let decoded: TxEnvelope = Decodable2718::decode_2718(&mut raw.as_ref()).unwrap();
    assert_eq!(decoded.tx_hash(), hash);
    assert!(decoded.signature().is_pq());
}

/// sanvil signs for its post-quantum dev accounts with ML-DSA-65: `eth_sendTransaction` and
/// `eth_signTypedData_v4` (`public_key ‖ signature`).
#[tokio::test(flavor = "multi_thread")]
async fn test_seismic_node_signs_for_pq_dev_accounts() {
    let config = NodeConfig::test();
    let (_, signer) = config.pq_genesis_accounts().remove(0);
    let (api, _handle) = spawn(config).await;
    let from = signer.address();

    let request = TransactionRequest {
        inner: AlloyTransactionRequest {
            from: Some(from),
            to: Some(TxKind::Call(Address::repeat_byte(0x66))),
            value: Some(U256::from(1)),
            max_fee_per_gas: Some(20e9 as u128),
            max_priority_fee_per_gas: Some(1e9 as u128),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut legacy = request.clone();
    legacy.inner.transaction_type = Some(0);
    legacy.inner.gas_price = Some(20_000_000_000);
    legacy.inner.max_fee_per_gas = None;
    legacy.inner.max_priority_fee_per_gas = None;
    assert!(api.sign_transaction(WithOtherFields::new(legacy.clone())).await.is_err());
    assert!(api.send_transaction(WithOtherFields::new(legacy)).await.is_err());

    let hash = api.send_transaction(WithOtherFields::new(request)).await.unwrap();
    api.mine_one().await;
    let receipt = api.transaction_receipt(hash).await.unwrap().unwrap();
    assert!(receipt.inner.as_receipt_with_bloom().receipt.status.coerce_status());
    assert_eq!(receipt.from, from);
    assert_eq!(receipt.gas_used, 105_176);

    let typed_data: alloy_dyn_abi::TypedData = serde_json::from_value(serde_json::json!({
        "types": { "EIP712Domain": [{ "name": "name", "type": "string" }],
                   "Mail": [{ "name": "contents", "type": "string" }] },
        "primaryType": "Mail",
        "domain": { "name": "seismic" },
        "message": { "contents": "hello" }
    }))
    .unwrap();
    let signature = api.sign_typed_data_v4(from, &typed_data).await.unwrap();
    assert_eq!(signature.len(), 2 + 2 * (1952 + 3309));
}
