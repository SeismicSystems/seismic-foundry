//! Transaction related types
use alloy_consensus::{
    Receipt, ReceiptEnvelope, ReceiptWithBloom, Signed, Transaction, TxEip1559, TxEip2930,
    TxLegacy, TxReceipt, Typed2718,
    transaction::{
        Recovered, TxEip7702,
        eip4844::{TxEip4844, TxEip4844Variant, TxEip4844WithSidecar},
    },
};
use alloy_primitives::{Address, B256, Bloom, Bytes, Log, Signature, TxHash, TxKind, U256};
use alloy_rlp::{Decodable, Encodable, Header, length_of_length};
use alloy_rpc_types::{
    AccessList, ConversionError, TransactionRequest as AlloyTransactionRequest,
    trace::otterscan::OtsReceipt,
};
use alloy_serde::{OtherFields, WithOtherFields};
use bytes::BufMut;
use foundry_evm::traces::CallTraceNode;
use op_alloy_consensus::{DEPOSIT_TX_TYPE_ID, TxDeposit};
use op_revm::transaction::deposit::DepositTransactionParts;
use revm::{context::TxEnv, interpreter::InstructionResult};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Debug,
    hash::Hash,
    ops::{Deref, Mul},
};

use alloy_eips::{Decodable2718, Encodable2718, eip2718::Eip2718Error};
use alloy_evm::tx::gas_payment_to_env;
use seismic_alloy_consensus::{GasPayment, SeismicSignature, SeismicSigned, SeismicSignedTx};
use seismic_crypto::pq::TxIoKeypair;
use seismic_prelude::foundry::{
    AnyRpcTransaction, AnyTransactionReceipt, AnyTxEnvelope, Decodable712, Eip712Result,
    OpTransaction, RpcTransaction, SEISMIC_TX_TYPE_ID, TransactionReceipt, TransactionRequest,
    TxEnvelope, TxSeismic, TxSeismicElements, TypedDataRequest,
};

pub trait SeismicCompatible:
    Encodable
    + Decodable
    + Debug
    + Clone
    + PartialEq
    + Eq
    + Send
    + Sync
    + 'static
    + Serialize
    + for<'de> Deserialize<'de>
    + Hash
{
}
/// Converts a [TransactionRequest] into a [TypedTransactionRequest].
/// Should be removed once the call builder abstraction for providers is in place.
pub fn transaction_request_to_typed(
    tx: WithOtherFields<TransactionRequest>,
) -> Option<TypedTransactionRequest> {
    let WithOtherFields::<TransactionRequest> {
        inner:
            TransactionRequest {
                inner:
                    AlloyTransactionRequest {
                        chain_id,
                        from,
                        to,
                        gas_price,
                        max_fee_per_gas,
                        max_priority_fee_per_gas,
                        max_fee_per_blob_gas,
                        blob_versioned_hashes,
                        gas,
                        value,
                        input,
                        nonce,
                        access_list,
                        sidecar,
                        transaction_type,
                        authorization_list,
                        ..
                    },
                seismic_elements,
                gas_payment,
            },
        other,
    } = tx;

    if gas_payment.validate().is_err()
        || (transaction_type != Some(SEISMIC_TX_TYPE_ID) && gas_payment != GasPayment::Auto)
    {
        return None;
    }

    // Special case: OP-stack deposit tx
    if transaction_type == Some(0x7E) || has_optimism_fields(&other) {
        let mint = other.get_deserialized::<U256>("mint")?.map(|m| m.to::<u128>()).ok()?;

        return Some(TypedTransactionRequest::Deposit(TxDeposit {
            from: from.unwrap_or_default(),
            source_hash: other.get_deserialized::<B256>("sourceHash")?.ok()?,
            to: to.unwrap_or_default(),
            mint,
            value: value.unwrap_or_default(),
            gas_limit: gas.unwrap_or_default(),
            is_system_transaction: other.get_deserialized::<bool>("isSystemTx")?.ok()?,
            input: input.into_input().unwrap_or_default(),
        }));
    }

    if transaction_type == Some(SEISMIC_TX_TYPE_ID) {
        match seismic_elements {
            Some(seismic_elements) => {
                let tx = TxSeismic {
                    nonce: nonce.unwrap_or_default(),
                    gas_price: gas_price.unwrap_or_default(),
                    gas_limit: gas.unwrap_or_default() as u64,
                    gas_payment,
                    to: to.unwrap_or_default(),
                    value: value.unwrap_or_default(),
                    chain_id: chain_id.unwrap_or_default(),
                    input: input.input.unwrap_or_default(),
                    seismic_elements,
                    authorization_list: authorization_list.unwrap_or_default(),
                };
                return Some(TypedTransactionRequest::Seismic(tx));
            }
            None => {
                // TODO: return none afterwards
                panic!("Seismic transaction must have seismic elements");
            }
        }
    }

    // EIP7702
    if transaction_type == Some(4) || authorization_list.is_some() {
        return Some(TypedTransactionRequest::EIP7702(TxEip7702 {
            nonce: nonce.unwrap_or_default(),
            max_fee_per_gas: max_fee_per_gas.unwrap_or_default(),
            max_priority_fee_per_gas: max_priority_fee_per_gas.unwrap_or_default(),
            gas_limit: gas.unwrap_or_default(),
            value: value.unwrap_or(U256::ZERO),
            input: input.into_input().unwrap_or_default(),
            // requires to
            to: to?.into_to()?,
            chain_id: 0,
            access_list: access_list.unwrap_or_default(),
            authorization_list: authorization_list.unwrap_or_default(),
        }));
    }

    match (
        transaction_type,
        gas_price,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        access_list.as_ref(),
        max_fee_per_blob_gas,
        blob_versioned_hashes.as_ref(),
        sidecar.as_ref(),
        to,
    ) {
        // legacy transaction
        (Some(0), _, None, None, None, None, None, None, _)
        | (None, Some(_), None, None, None, None, None, None, _) => {
            Some(TypedTransactionRequest::Legacy(TxLegacy {
                nonce: nonce.unwrap_or_default(),
                gas_price: gas_price.unwrap_or_default(),
                gas_limit: gas.unwrap_or_default(),
                value: value.unwrap_or(U256::ZERO),
                input: input.into_input().unwrap_or_default(),
                to: to.unwrap_or_default(),
                chain_id: None,
            }))
        }
        // EIP2930
        (Some(1), _, None, None, _, None, None, None, _)
        | (None, _, None, None, Some(_), None, None, None, _) => {
            Some(TypedTransactionRequest::EIP2930(TxEip2930 {
                nonce: nonce.unwrap_or_default(),
                gas_price: gas_price.unwrap_or_default(),
                gas_limit: gas.unwrap_or_default(),
                value: value.unwrap_or(U256::ZERO),
                input: input.into_input().unwrap_or_default(),
                to: to.unwrap_or_default(),
                chain_id: 0,
                access_list: access_list.unwrap_or_default(),
            }))
        }
        // EIP1559
        (Some(2), None, _, _, _, _, None, None, _)
        | (None, None, Some(_), _, _, _, None, None, _)
        | (None, None, _, Some(_), _, _, None, None, _)
        | (None, None, None, None, None, _, None, None, _) => {
            // Empty fields fall back to the canonical transaction schema.
            Some(TypedTransactionRequest::EIP1559(TxEip1559 {
                nonce: nonce.unwrap_or_default(),
                max_fee_per_gas: max_fee_per_gas.unwrap_or_default(),
                max_priority_fee_per_gas: max_priority_fee_per_gas.unwrap_or_default(),
                gas_limit: gas.unwrap_or_default(),
                value: value.unwrap_or(U256::ZERO),
                input: input.into_input().unwrap_or_default(),
                to: to.unwrap_or_default(),
                chain_id: 0,
                access_list: access_list.unwrap_or_default(),
            }))
        }
        // EIP4844
        (Some(3), None, _, _, _, _, Some(_), _, to) => {
            let tx = TxEip4844 {
                nonce: nonce.unwrap_or_default(),
                max_fee_per_gas: max_fee_per_gas.unwrap_or_default(),
                max_priority_fee_per_gas: max_priority_fee_per_gas.unwrap_or_default(),
                max_fee_per_blob_gas: max_fee_per_blob_gas.unwrap_or_default(),
                gas_limit: gas.unwrap_or_default(),
                value: value.unwrap_or(U256::ZERO),
                input: input.into_input().unwrap_or_default(),
                to: match to.unwrap_or(TxKind::Create) {
                    TxKind::Call(to) => to,
                    TxKind::Create => Address::ZERO,
                },
                chain_id: 0,
                access_list: access_list.unwrap_or_default(),
                blob_versioned_hashes: blob_versioned_hashes.unwrap_or_default(),
            };

            if let Some(sidecar) = sidecar {
                Some(TypedTransactionRequest::EIP4844(TxEip4844Variant::TxEip4844WithSidecar(
                    TxEip4844WithSidecar::from_tx_and_sidecar(tx, sidecar),
                )))
            } else {
                Some(TypedTransactionRequest::EIP4844(TxEip4844Variant::TxEip4844(tx)))
            }
        }
        _ => None,
    }
}

pub fn has_optimism_fields(other: &OtherFields) -> bool {
    other.contains_key("sourceHash")
        && other.contains_key("mint")
        && other.contains_key("isSystemTx")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypedTransactionRequest {
    Legacy(TxLegacy),
    EIP2930(TxEip2930),
    EIP1559(TxEip1559),
    EIP7702(TxEip7702),
    EIP4844(TxEip4844Variant),
    Deposit(TxDeposit),
    Seismic(TxSeismic),
}

/// A wrapper for [TypedTransaction] that allows impersonating accounts.
///
/// This is a helper that carries the `impersonated` sender so that the right hash
/// [TypedTransaction::impersonated_hash] can be created.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MaybeImpersonatedTransaction {
    pub transaction: TypedTransaction,
    pub impersonated_sender: Option<Address>,
}

impl MaybeImpersonatedTransaction {
    /// Creates a new wrapper for the given transaction
    pub fn new(transaction: TypedTransaction) -> Self {
        Self { transaction, impersonated_sender: None }
    }

    /// Creates a new impersonated transaction wrapper using the given sender
    pub fn impersonated(transaction: TypedTransaction, impersonated_sender: Address) -> Self {
        Self { transaction, impersonated_sender: Some(impersonated_sender) }
    }

    /// Recovers the Ethereum address which was used to sign the transaction.
    pub fn recover(&self) -> Result<Address, alloy_primitives::SignatureError> {
        if let Some(sender) = self.impersonated_sender {
            return Ok(sender);
        }
        self.transaction.recover()
    }

    /// Returns whether the transaction is impersonated
    pub fn is_impersonated(&self) -> bool {
        self.impersonated_sender.is_some()
    }

    /// Returns the hash of the transaction
    pub fn hash(&self) -> B256 {
        if let Some(sender) = self.impersonated_sender {
            return self.transaction.impersonated_hash(sender);
        }
        self.transaction.hash()
    }
}

impl Encodable for MaybeImpersonatedTransaction {
    fn encode(&self, out: &mut dyn bytes::BufMut) {
        self.transaction.encode(out)
    }
}

impl From<MaybeImpersonatedTransaction> for TypedTransaction {
    fn from(value: MaybeImpersonatedTransaction) -> Self {
        value.transaction
    }
}

impl From<TypedTransaction> for MaybeImpersonatedTransaction {
    fn from(value: TypedTransaction) -> Self {
        Self::new(value)
    }
}

impl Decodable for MaybeImpersonatedTransaction {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        TypedTransaction::decode(buf).map(Self::new)
    }
}

impl AsRef<TypedTransaction> for MaybeImpersonatedTransaction {
    fn as_ref(&self) -> &TypedTransaction {
        &self.transaction
    }
}

impl Deref for MaybeImpersonatedTransaction {
    type Target = TypedTransaction;

    fn deref(&self) -> &Self::Target {
        &self.transaction
    }
}

impl From<MaybeImpersonatedTransaction> for RpcTransaction {
    fn from(value: MaybeImpersonatedTransaction) -> Self {
        let hash = value.hash();
        let sender = value.recover().unwrap_or_default();
        to_alloy_transaction_with_hash_and_sender(value.transaction, hash, sender)
    }
}

pub fn to_alloy_transaction_with_hash_and_sender(
    transaction: TypedTransaction,
    hash: B256,
    from: Address,
) -> RpcTransaction {
    match transaction {
        TypedTransaction::Legacy(t) => {
            let (tx, sig, _) = t.into_parts();
            RpcTransaction {
                block_hash: None,
                block_number: None,
                transaction_index: None,
                effective_gas_price: None,
                inner: Recovered::new_unchecked(
                    TxEnvelope::Legacy(Signed::new_unchecked(tx, sig, hash)),
                    from,
                ),
            }
        }
        TypedTransaction::EIP2930(t) => {
            let (tx, sig, _) = t.into_parts();
            RpcTransaction {
                block_hash: None,
                block_number: None,
                transaction_index: None,
                effective_gas_price: None,
                inner: Recovered::new_unchecked(
                    TxEnvelope::Eip2930(Signed::new_unchecked(tx, sig, hash)),
                    from,
                ),
            }
        }
        TypedTransaction::EIP1559(t) => {
            let (tx, sig, _) = t.into_parts();
            RpcTransaction {
                block_hash: None,
                block_number: None,
                transaction_index: None,
                effective_gas_price: None,
                inner: Recovered::new_unchecked(
                    TxEnvelope::Eip1559(Signed::new_unchecked(tx, sig, hash)),
                    from,
                ),
            }
        }
        TypedTransaction::EIP4844(t) => {
            let (tx, sig, _) = t.into_parts();
            RpcTransaction {
                block_hash: None,
                block_number: None,
                transaction_index: None,
                effective_gas_price: None,
                inner: Recovered::new_unchecked(
                    TxEnvelope::Eip4844(Signed::new_unchecked(tx.into(), sig, hash)),
                    from,
                ),
            }
        }
        TypedTransaction::EIP7702(t) => {
            let (tx, sig, _) = t.into_parts();
            RpcTransaction {
                block_hash: None,
                block_number: None,
                transaction_index: None,
                effective_gas_price: None,
                inner: Recovered::new_unchecked(
                    TxEnvelope::Eip7702(Signed::new_unchecked(tx, sig, hash)),
                    from,
                ),
            }
        }
        TypedTransaction::Deposit(_t) => {
            unreachable!("cannot reach here, handled in `transaction_build` ")
        }
        TypedTransaction::Seismic(t) => {
            let (tx, sig, _) = t.into_parts();
            RpcTransaction {
                block_hash: None,
                block_number: None,
                transaction_index: None,
                effective_gas_price: None,
                inner: Recovered::new_unchecked(
                    TxEnvelope::Seismic(Signed::new_unchecked(tx, sig, hash)),
                    from,
                ),
            }
        }
    }
}

/// Queued transaction
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTransaction {
    /// The actual transaction
    pub transaction: MaybeImpersonatedTransaction,
    /// the recovered sender of this transaction
    sender: Address,
    /// hash of `transaction`, so it can easily be reused with encoding and hashing again
    hash: TxHash,
}

impl PendingTransaction {
    pub fn new(transaction: TypedTransaction) -> Result<Self, alloy_primitives::SignatureError> {
        let sender = transaction.recover()?;
        let hash = transaction.hash();
        Ok(Self { transaction: MaybeImpersonatedTransaction::new(transaction), sender, hash })
    }

    pub fn with_impersonated(transaction: TypedTransaction, sender: Address) -> Self {
        let hash = transaction.impersonated_hash(sender);
        Self {
            transaction: MaybeImpersonatedTransaction::impersonated(transaction, sender),
            sender,
            hash,
        }
    }

    /// Converts a [`MaybeImpersonatedTransaction`] into a [`PendingTransaction`].
    pub fn from_maybe_impersonated(
        transaction: MaybeImpersonatedTransaction,
    ) -> Result<Self, alloy_primitives::SignatureError> {
        if let Some(impersonated) = transaction.impersonated_sender {
            Ok(Self::with_impersonated(transaction.transaction, impersonated))
        } else {
            Self::new(transaction.transaction)
        }
    }

    pub fn nonce(&self) -> u64 {
        self.transaction.nonce()
    }

    pub fn hash(&self) -> &TxHash {
        &self.hash
    }

    pub fn sender(&self) -> &Address {
        &self.sender
    }

    /// Converts the [PendingTransaction] into the [TxEnv] context that [`revm`](foundry_evm)
    /// expects.
    ///
    /// Base [`TxEnv`] is encapsulated in the [`op_revm::OpTransaction`]
    pub fn to_revm_tx_env(&self) -> OpTransaction<TxEnv> {
        fn transact_to(kind: &TxKind) -> TxKind {
            match kind {
                TxKind::Call(c) => TxKind::Call(*c),
                TxKind::Create => TxKind::Create,
            }
        }

        let caller = *self.sender();
        let tx_env = match &self.transaction.transaction {
            TypedTransaction::Legacy(tx) => {
                let chain_id = tx.tx().chain_id;
                let TxLegacy { nonce, gas_price, gas_limit, value, to, input, .. } = tx.tx();
                OpTransaction::new(TxEnv {
                    caller,
                    kind: transact_to(to),
                    data: input.clone(),
                    chain_id,
                    nonce: *nonce,
                    value: (*value),
                    gas_price: *gas_price,
                    gas_priority_fee: None,
                    gas_limit: *gas_limit,
                    access_list: vec![].into(),
                    tx_type: 0,
                    ..Default::default()
                })
            }
            TypedTransaction::EIP2930(tx) => {
                let TxEip2930 {
                    chain_id,
                    nonce,
                    gas_price,
                    gas_limit,
                    to,
                    value,
                    input,
                    access_list,
                    ..
                } = tx.tx();
                OpTransaction::new(TxEnv {
                    caller,
                    kind: transact_to(to),
                    data: input.clone(),
                    chain_id: Some(*chain_id),
                    nonce: *nonce,
                    value: *value,
                    gas_price: *gas_price,
                    gas_priority_fee: None,
                    gas_limit: *gas_limit,
                    access_list: access_list.clone(),
                    tx_type: 1,
                    ..Default::default()
                })
            }
            TypedTransaction::EIP1559(tx) => {
                let TxEip1559 {
                    chain_id,
                    nonce,
                    max_priority_fee_per_gas,
                    max_fee_per_gas,
                    gas_limit,
                    to,
                    value,
                    input,
                    access_list,
                    ..
                } = tx.tx();
                OpTransaction::new(TxEnv {
                    caller,
                    kind: transact_to(to),
                    data: input.clone(),
                    chain_id: Some(*chain_id),
                    nonce: *nonce,
                    value: *value,
                    gas_price: *max_fee_per_gas,
                    gas_priority_fee: Some(*max_priority_fee_per_gas),
                    gas_limit: *gas_limit,
                    access_list: access_list.clone(),
                    tx_type: 2,
                    ..Default::default()
                })
            }
            TypedTransaction::EIP4844(tx) => {
                let TxEip4844 {
                    chain_id,
                    nonce,
                    max_fee_per_blob_gas,
                    max_fee_per_gas,
                    max_priority_fee_per_gas,
                    gas_limit,
                    to,
                    value,
                    input,
                    access_list,
                    blob_versioned_hashes,
                    ..
                } = tx.tx().tx();
                OpTransaction::new(TxEnv {
                    caller,
                    kind: TxKind::Call(*to),
                    data: input.clone(),
                    chain_id: Some(*chain_id),
                    nonce: *nonce,
                    value: *value,
                    gas_price: *max_fee_per_gas,
                    gas_priority_fee: Some(*max_priority_fee_per_gas),
                    max_fee_per_blob_gas: *max_fee_per_blob_gas,
                    blob_hashes: blob_versioned_hashes.clone(),
                    gas_limit: *gas_limit,
                    access_list: access_list.clone(),
                    tx_type: 3,
                    ..Default::default()
                })
            }
            TypedTransaction::EIP7702(tx) => {
                let TxEip7702 {
                    chain_id,
                    nonce,
                    gas_limit,
                    max_fee_per_gas,
                    max_priority_fee_per_gas,
                    to,
                    value,
                    access_list,
                    authorization_list,
                    input,
                } = tx.tx();

                let mut tx = TxEnv {
                    caller,
                    kind: TxKind::Call(*to),
                    data: input.clone(),
                    chain_id: Some(*chain_id),
                    nonce: *nonce,
                    value: *value,
                    gas_price: *max_fee_per_gas,
                    gas_priority_fee: Some(*max_priority_fee_per_gas),
                    gas_limit: *gas_limit,
                    access_list: access_list.clone(),
                    tx_type: 4,
                    ..Default::default()
                };
                tx.set_signed_authorization(authorization_list.clone());

                OpTransaction::new(tx)
            }
            TypedTransaction::Deposit(tx) => {
                let chain_id = tx.chain_id();
                let TxDeposit {
                    source_hash,
                    to,
                    mint,
                    value,
                    gas_limit,
                    is_system_transaction,
                    input,
                    ..
                } = tx;

                #[allow(unused_variables)]
                let base = TxEnv {
                    caller,
                    kind: transact_to(to),
                    data: input.clone(),
                    chain_id,
                    nonce: 0,
                    value: *value,
                    gas_price: 0,
                    gas_priority_fee: None,
                    gas_limit: { *gas_limit },
                    access_list: vec![].into(),
                    tx_type: DEPOSIT_TX_TYPE_ID,
                    ..Default::default()
                };

                #[allow(unused_variables)]
                let deposit = DepositTransactionParts {
                    source_hash: *source_hash,
                    mint: Some(*mint),
                    is_system_transaction: *is_system_transaction,
                };

                // OpTransaction { base, deposit, enveloped_tx: None }
                unimplemented!("Unsupported; keep the rest of the code so diff is small")
            }
            TypedTransaction::Seismic(tx) => {
                let TxSeismic {
                    nonce,
                    gas_price,
                    gas_limit,
                    to,
                    value,
                    chain_id,
                    input,
                    seismic_elements,
                    authorization_list,
                    gas_payment,
                } = &tx.tx();

                let tx_io = TxIoKeypair::well_known();
                let tx_metadata = tx.tx().tx_metadata(caller);
                OpTransaction::new(TxEnv {
                    caller,
                    kind: transact_to(to),
                    // these two have already been validated in TransactionValidator,
                    // so we simply unwrap here
                    data: seismic_elements
                        .decrypt_request(tx_io.secret_key(), input, &tx_metadata)
                        .expect("failed to decrypt ciphertext")
                        .into(),
                    chain_id: Some(*chain_id),
                    nonce: *nonce,
                    value: *value,
                    gas_price: *gas_price,
                    gas_priority_fee: None,
                    gas_limit: *gas_limit,
                    access_list: vec![].into(),
                    tx_type: TxSeismic::TX_TYPE,
                    authorization_list: authorization_list
                        .iter()
                        .map(|auth| revm::context::either::Either::Left(auth.clone()))
                        .collect(),
                    ..Default::default()
                })
                .with_gas_payment(gas_payment_to_env(*gas_payment))
                .with_signed_read(seismic_elements.signed_read)
                // The EVM executes the plaintext and meters the signed ciphertext.
                .with_wire_input(Some(input.clone()))
            }
        };
        // 0 for ECDSA, `ML_DSA_65_SIGNATURE_GAS` for ML-DSA-65, as in reth.
        tx_env.with_signature_gas(self.transaction.seismic_signature().intrinsic_gas())
    }
}

/// Container type for signed, typed transactions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypedTransaction {
    /// Legacy transaction type
    Legacy(Signed<TxLegacy>),
    /// EIP-2930 transaction
    EIP2930(SeismicSigned<TxEip2930>),
    /// EIP-1559 transaction
    EIP1559(SeismicSigned<TxEip1559>),
    /// EIP-4844 transaction
    EIP4844(Signed<TxEip4844Variant>),
    /// EIP-7702 transaction
    EIP7702(Signed<TxEip7702>),
    /// op-stack deposit transaction
    Deposit(TxDeposit),
    /// Seismic transaction
    Seismic(SeismicSigned<TxSeismic>),
}

impl TryFrom<TypedTransaction> for TransactionRequest {
    type Error = ConversionError;

    fn try_from(value: TypedTransaction) -> Result<Self, Self::Error> {
        let from =
            value.recover().map_err(|_| ConversionError::Custom("InvalidSignature".to_string()))?;
        let essentials = value.essentials();
        let tx_type = value.r#type();
        let gas_payment = match &value {
            TypedTransaction::Seismic(tx) => tx.tx().gas_payment,
            _ => GasPayment::Auto,
        };

        Ok(Self {
            inner: AlloyTransactionRequest {
                from: Some(from),
                to: Some(value.kind()),
                gas_price: essentials.gas_price,
                max_fee_per_gas: essentials.max_fee_per_gas,
                max_priority_fee_per_gas: essentials.max_priority_fee_per_gas,
                max_fee_per_blob_gas: essentials.max_fee_per_blob_gas,
                gas: Some(essentials.gas_limit),
                value: Some(essentials.value),
                input: essentials.input.into(),
                nonce: Some(essentials.nonce),
                chain_id: essentials.chain_id,
                transaction_type: tx_type,
                ..Default::default()
            },
            seismic_elements: value.seismic_elements(),
            gas_payment,
        })
    }
}

impl TryFrom<AnyRpcTransaction> for TypedTransaction {
    type Error = ConversionError;

    fn try_from(value: AnyRpcTransaction) -> Result<Self, Self::Error> {
        let WithOtherFields { inner, .. } = value.0;
        match inner.inner.into_inner() {
            AnyTxEnvelope::Seismic(tx) => Ok(tx.into()),
            AnyTxEnvelope::Unknown(_) => Err(ConversionError::Custom("UnknownTxType".to_string())),
        }
    }
}

impl TypedTransaction {
    /// Returns true if the transaction uses dynamic fees: EIP1559, EIP4844 or EIP7702
    pub fn is_dynamic_fee(&self) -> bool {
        matches!(self, Self::EIP1559(_) | Self::EIP4844(_) | Self::EIP7702(_))
    }

    pub fn gas_price(&self) -> u128 {
        match self {
            Self::Legacy(tx) => tx.tx().gas_price,
            Self::EIP2930(tx) => tx.tx().gas_price,
            Self::EIP1559(tx) => tx.tx().max_fee_per_gas,
            Self::EIP4844(tx) => tx.tx().tx().max_fee_per_gas,
            Self::EIP7702(tx) => tx.tx().max_fee_per_gas,
            Self::Deposit(_) => 0,
            Self::Seismic(tx) => tx.tx().gas_price,
        }
    }

    pub fn gas_limit(&self) -> u64 {
        match self {
            Self::Legacy(tx) => tx.tx().gas_limit,
            Self::EIP2930(tx) => tx.tx().gas_limit,
            Self::EIP1559(tx) => tx.tx().gas_limit,
            Self::EIP4844(tx) => tx.tx().tx().gas_limit,
            Self::EIP7702(tx) => tx.tx().gas_limit,
            Self::Deposit(tx) => tx.gas_limit,
            Self::Seismic(tx) => tx.tx().gas_limit,
        }
    }

    pub fn value(&self) -> U256 {
        U256::from(match self {
            Self::Legacy(tx) => tx.tx().value,
            Self::EIP2930(tx) => tx.tx().value,
            Self::EIP1559(tx) => tx.tx().value,
            Self::EIP4844(tx) => tx.tx().tx().value,
            Self::EIP7702(tx) => tx.tx().value,
            Self::Deposit(tx) => tx.value,
            Self::Seismic(tx) => tx.tx().value,
        })
    }

    pub fn data(&self) -> &Bytes {
        match self {
            Self::Legacy(tx) => &tx.tx().input,
            Self::EIP2930(tx) => &tx.tx().input,
            Self::EIP1559(tx) => &tx.tx().input,
            Self::EIP4844(tx) => &tx.tx().tx().input,
            Self::EIP7702(tx) => &tx.tx().input,
            Self::Deposit(tx) => &tx.input,
            Self::Seismic(tx) => &tx.tx().input,
        }
    }

    /// Returns the transaction type
    pub fn r#type(&self) -> Option<u8> {
        match self {
            Self::Legacy(_) => None,
            Self::EIP2930(_) => Some(1),
            Self::EIP1559(_) => Some(2),
            Self::EIP4844(_) => Some(3),
            Self::EIP7702(_) => Some(4),
            Self::Deposit(_) => Some(0x7E),
            Self::Seismic(_) => Some(TxSeismic::TX_TYPE),
        }
    }

    /// Max cost of the transaction
    /// It is the gas limit multiplied by the gas price,
    /// and if the transaction is EIP-4844, the result of (total blob gas cost * max fee per blob
    /// gas) is also added
    pub fn max_cost(&self) -> u128 {
        let mut max_cost = (self.gas_limit() as u128).saturating_mul(self.gas_price());

        if self.is_eip4844() {
            max_cost = max_cost.saturating_add(
                self.blob_gas()
                    .map(|g| g as u128)
                    .unwrap_or(0)
                    .mul(self.max_fee_per_blob_gas().unwrap_or(0)),
            )
        }

        max_cost
    }

    pub fn blob_gas(&self) -> Option<u64> {
        match self {
            Self::EIP4844(tx) => Some(tx.tx().tx().blob_gas()),
            _ => None,
        }
    }

    pub fn sidecar(&self) -> Option<&TxEip4844WithSidecar> {
        match self {
            Self::EIP4844(signed_variant) => match signed_variant.tx() {
                TxEip4844Variant::TxEip4844WithSidecar(with_sidecar) => Some(with_sidecar),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn max_fee_per_blob_gas(&self) -> Option<u128> {
        match self {
            Self::EIP4844(tx) => Some(tx.tx().tx().max_fee_per_blob_gas),
            _ => None,
        }
    }

    /// Returns a helper type that contains commonly used values as fields
    pub fn essentials(&self) -> TransactionEssentials {
        match self {
            Self::Legacy(t) => TransactionEssentials {
                kind: t.tx().to,
                input: t.tx().input.clone(),
                nonce: t.tx().nonce,
                gas_limit: t.tx().gas_limit,
                gas_price: Some(t.tx().gas_price),
                max_fee_per_gas: None,
                max_priority_fee_per_gas: None,
                max_fee_per_blob_gas: None,
                blob_versioned_hashes: None,
                value: t.tx().value,
                chain_id: t.tx().chain_id,
                access_list: Default::default(),
            },
            Self::EIP2930(t) => TransactionEssentials {
                kind: t.tx().to,
                input: t.tx().input.clone(),
                nonce: t.tx().nonce,
                gas_limit: t.tx().gas_limit,
                gas_price: Some(t.tx().gas_price),
                max_fee_per_gas: None,
                max_priority_fee_per_gas: None,
                max_fee_per_blob_gas: None,
                blob_versioned_hashes: None,
                value: t.tx().value,
                chain_id: Some(t.tx().chain_id),
                access_list: t.tx().access_list.clone(),
            },
            Self::EIP1559(t) => TransactionEssentials {
                kind: t.tx().to,
                input: t.tx().input.clone(),
                nonce: t.tx().nonce,
                gas_limit: t.tx().gas_limit,
                gas_price: None,
                max_fee_per_gas: Some(t.tx().max_fee_per_gas),
                max_priority_fee_per_gas: Some(t.tx().max_priority_fee_per_gas),
                max_fee_per_blob_gas: None,
                blob_versioned_hashes: None,
                value: t.tx().value,
                chain_id: Some(t.tx().chain_id),
                access_list: t.tx().access_list.clone(),
            },
            Self::EIP4844(t) => TransactionEssentials {
                kind: TxKind::Call(t.tx().tx().to),
                input: t.tx().tx().input.clone(),
                nonce: t.tx().tx().nonce,
                gas_limit: t.tx().tx().gas_limit,
                gas_price: None,
                max_fee_per_gas: Some(t.tx().tx().max_fee_per_gas),
                max_priority_fee_per_gas: Some(t.tx().tx().max_priority_fee_per_gas),
                max_fee_per_blob_gas: Some(t.tx().tx().max_fee_per_blob_gas),
                blob_versioned_hashes: Some(t.tx().tx().blob_versioned_hashes.clone()),
                value: t.tx().tx().value,
                chain_id: Some(t.tx().tx().chain_id),
                access_list: t.tx().tx().access_list.clone(),
            },
            Self::EIP7702(t) => TransactionEssentials {
                kind: TxKind::Call(t.tx().to),
                input: t.tx().input.clone(),
                nonce: t.tx().nonce,
                gas_limit: t.tx().gas_limit,
                gas_price: None,
                max_fee_per_gas: Some(t.tx().max_fee_per_gas),
                max_priority_fee_per_gas: Some(t.tx().max_priority_fee_per_gas),
                max_fee_per_blob_gas: None,
                blob_versioned_hashes: None,
                value: t.tx().value,
                chain_id: Some(t.tx().chain_id),
                access_list: t.tx().access_list.clone(),
            },
            Self::Deposit(t) => TransactionEssentials {
                kind: t.to,
                input: t.input.clone(),
                nonce: 0,
                gas_limit: t.gas_limit,
                gas_price: Some(0),
                max_fee_per_gas: None,
                max_priority_fee_per_gas: None,
                max_fee_per_blob_gas: None,
                blob_versioned_hashes: None,
                value: t.value,
                chain_id: t.chain_id(),
                access_list: Default::default(),
            },
            Self::Seismic(t) => TransactionEssentials {
                kind: t.tx().kind(),
                input: t.tx().input.clone(),
                nonce: t.tx().nonce,
                gas_limit: t.tx().gas_limit,
                gas_price: Some(t.tx().gas_price),
                max_fee_per_gas: None,
                max_priority_fee_per_gas: None,
                max_fee_per_blob_gas: None,
                blob_versioned_hashes: None,
                value: t.tx().value,
                chain_id: Some(t.tx().chain_id),
                access_list: Default::default(),
            },
        }
    }

    pub fn nonce(&self) -> u64 {
        match self {
            Self::Legacy(t) => t.tx().nonce,
            Self::EIP2930(t) => t.tx().nonce,
            Self::EIP1559(t) => t.tx().nonce,
            Self::EIP4844(t) => t.tx().tx().nonce,
            Self::EIP7702(t) => t.tx().nonce,
            Self::Deposit(_t) => 0,
            Self::Seismic(t) => t.tx().nonce,
        }
    }

    pub fn chain_id(&self) -> Option<u64> {
        match self {
            Self::Legacy(t) => t.tx().chain_id,
            Self::EIP2930(t) => Some(t.tx().chain_id),
            Self::EIP1559(t) => Some(t.tx().chain_id),
            Self::EIP4844(t) => Some(t.tx().tx().chain_id),
            Self::EIP7702(t) => Some(t.tx().chain_id),
            Self::Deposit(t) => t.chain_id(),
            Self::Seismic(t) => Some(t.tx().chain_id),
        }
    }

    pub fn as_legacy(&self) -> Option<&Signed<TxLegacy>> {
        match self {
            Self::Legacy(tx) => Some(tx),
            _ => None,
        }
    }

    /// Returns true whether this tx is a legacy transaction
    pub fn is_legacy(&self) -> bool {
        matches!(self, Self::Legacy(_))
    }

    /// Returns true whether this tx is a EIP1559 transaction
    pub fn is_eip1559(&self) -> bool {
        matches!(self, Self::EIP1559(_))
    }

    /// Returns true whether this tx is a EIP2930 transaction
    pub fn is_eip2930(&self) -> bool {
        matches!(self, Self::EIP2930(_))
    }

    /// Returns true whether this tx is a EIP4844 transaction
    pub fn is_eip4844(&self) -> bool {
        matches!(self, Self::EIP4844(_))
    }

    /// Returns true whether this tx is a EIP7702 transaction
    pub fn is_eip7702(&self) -> bool {
        matches!(self, Self::EIP7702(_))
    }

    /// Returns the hash of the transaction.
    ///
    /// Note: If this transaction has the Impersonated signature then this returns a modified unique
    /// hash. This allows us to treat impersonated transactions as unique.
    pub fn hash(&self) -> B256 {
        match self {
            Self::Seismic(t) => *t.hash(),
            Self::Legacy(t) => *t.hash(),
            Self::EIP2930(t) => *t.hash(),
            Self::EIP1559(t) => *t.hash(),
            Self::EIP4844(t) => *t.hash(),
            Self::EIP7702(t) => *t.hash(),
            Self::Deposit(t) => t.tx_hash(),
        }
    }

    /// Returns the hash if the transaction is impersonated (using a fake signature)
    ///
    /// This appends the `address` before hashing it
    pub fn impersonated_hash(&self, sender: Address) -> B256 {
        let mut buffer = Vec::new();
        Encodable::encode(self, &mut buffer);
        buffer.extend_from_slice(sender.as_ref());
        B256::from_slice(alloy_primitives::utils::keccak256(&buffer).as_slice())
    }

    /// Recovers the Ethereum address which was used to sign the transaction.
    pub fn recover(&self) -> Result<Address, alloy_primitives::SignatureError> {
        let recovery_error = |_| alloy_primitives::SignatureError::FromBytes("invalid signature");
        match self {
            Self::Seismic(tx) => SeismicSignedTx::recover_signer(tx).map_err(recovery_error),
            Self::Legacy(tx) => tx.recover_signer(),
            Self::EIP2930(tx) => SeismicSignedTx::recover_signer(tx).map_err(recovery_error),
            Self::EIP1559(tx) => SeismicSignedTx::recover_signer(tx).map_err(recovery_error),
            Self::EIP4844(tx) => tx.recover_signer(),
            Self::EIP7702(tx) => tx.recover_signer(),
            Self::Deposit(tx) => Ok(tx.from),
        }
    }

    /// Returns what kind of transaction this is
    pub fn kind(&self) -> TxKind {
        match self {
            Self::Seismic(tx) => tx.tx().to,
            Self::Legacy(tx) => tx.tx().to,
            Self::EIP2930(tx) => tx.tx().to,
            Self::EIP1559(tx) => tx.tx().to,
            Self::EIP4844(tx) => TxKind::Call(tx.tx().tx().to),
            Self::EIP7702(tx) => TxKind::Call(tx.tx().to),
            Self::Deposit(tx) => tx.to,
        }
    }

    /// Returns the callee if this transaction is a call
    pub fn to(&self) -> Option<Address> {
        self.kind().to().copied()
    }

    /// Returns the ECDSA Signature of the transaction, or the zero signature an
    /// Ethereum-compatible RPC response shows for an ML-DSA-65 one.
    pub fn signature(&self) -> Signature {
        match self {
            Self::Legacy(tx) => *tx.signature(),
            Self::EIP4844(tx) => *tx.signature(),
            Self::EIP7702(tx) => *tx.signature(),
            Self::Deposit(_) => Signature::from_scalars_and_parity(
                B256::with_last_byte(1),
                B256::with_last_byte(1),
                false,
            ),
            Self::EIP2930(_) | Self::EIP1559(_) | Self::Seismic(_) => {
                match self.seismic_signature() {
                    SeismicSignature::Ecdsa(sig) => sig,
                    SeismicSignature::MlDsa65(_) => Signature::new(U256::ZERO, U256::ZERO, false),
                }
            }
        }
    }

    /// Returns the signature of the transaction, ECDSA or ML-DSA-65.
    pub fn seismic_signature(&self) -> SeismicSignature {
        match self {
            Self::EIP2930(tx) => tx.signature().clone(),
            Self::EIP1559(tx) => tx.signature().clone(),
            Self::Seismic(tx) => tx.signature().clone(),
            _ => SeismicSignature::Ecdsa(self.signature()),
        }
    }

    /// If this is a seismic transaction, return it
    pub fn seismic(self) -> Option<SeismicSigned<TxSeismic>> {
        match self {
            Self::Seismic(tx) => Some(tx),
            _ => None,
        }
    }

    pub fn seismic_elements(&self) -> Option<TxSeismicElements> {
        match self {
            Self::Seismic(tx) => Some(tx.tx().seismic_elements.clone()),
            _ => None,
        }
    }
}

impl Encodable for TypedTransaction {
    fn encode(&self, out: &mut dyn bytes::BufMut) {
        if !self.is_legacy() {
            Header { list: false, payload_length: self.encode_2718_len() }.encode(out);
        }

        self.encode_2718(out);
    }
}

impl Decodable for TypedTransaction {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut h_decode_copy = *buf;
        let header = alloy_rlp::Header::decode(&mut h_decode_copy)?;

        // Legacy TX
        if header.list {
            return Ok(TxEnvelope::decode(buf)?.into());
        }

        // Check byte after header
        let ty = *h_decode_copy.first().ok_or(alloy_rlp::Error::Custom("empty slice"))?;

        if ty != 0x7E {
            Ok(TxEnvelope::decode(buf)?.into())
        } else {
            Ok(Self::Deposit(TxDeposit::decode_2718(buf)?))
        }
    }
}

impl Typed2718 for TypedTransaction {
    fn ty(&self) -> u8 {
        self.r#type().unwrap_or(0)
    }
}

impl alloy_eips::eip2718::Encodable2718 for TypedTransaction {
    fn encode_2718_len(&self) -> usize {
        match self {
            Self::Legacy(tx) => TxEnvelope::from(tx.clone()).encode_2718_len(),
            Self::EIP2930(tx) => TxEnvelope::from(tx.clone()).encode_2718_len(),
            Self::EIP1559(tx) => TxEnvelope::from(tx.clone()).encode_2718_len(),
            Self::EIP4844(tx) => TxEnvelope::from(tx.clone()).eip2718_encoded_length(),
            Self::EIP7702(tx) => TxEnvelope::from(tx.clone()).encode_2718_len(),
            Self::Deposit(tx) => 1 + tx.length(),
            Self::Seismic(tx) => TxEnvelope::from(tx.clone()).encode_2718_len(),
        }
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        match self {
            Self::Legacy(tx) => TxEnvelope::from(tx.clone()).encode_2718(out),
            Self::EIP2930(tx) => TxEnvelope::from(tx.clone()).encode_2718(out),
            Self::EIP1559(tx) => TxEnvelope::from(tx.clone()).encode_2718(out),
            Self::EIP4844(tx) => tx.encode_2718(out),
            Self::EIP7702(tx) => TxEnvelope::from(tx.clone()).encode_2718(out),
            Self::Deposit(tx) => {
                tx.encode_2718(out);
            }
            Self::Seismic(tx) => TxEnvelope::from(tx.clone()).encode_2718(out),
        }
    }
}

impl TypedTransaction {
    /// Shared EIP-2718 typed-decode body. When `reject_signed_reads` is `true`, a seismic tx
    /// carrying `signed_read = true` is rejected at decode time: signed reads are an RPC
    /// `eth_call`-only construct, and admitting one as a state transition (call or create) would
    /// let an attacker replay an intercepted signed `eth_call` payload as a real write. Mirrors
    /// reth's consensus `SeismicTransactionSigned::typed_decode` for dev/prod parity.
    fn typed_decode_inner(
        ty: u8,
        buf: &mut &[u8],
        reject_signed_reads: bool,
    ) -> Result<Self, Eip2718Error> {
        if ty == SEISMIC_TX_TYPE_ID {
            let tx = <SeismicSigned<TxSeismic> as SeismicSignedTx<_>>::rlp_decode(buf)?;
            if reject_signed_reads && tx.tx().seismic_elements.signed_read {
                return Err(alloy_rlp::Error::Custom(
                    "signed-read seismic transactions cannot appear in blocks or the mempool",
                )
                .into());
            }
            return Ok(Self::Seismic(tx));
        }
        if ty == 0x7E {
            return Ok(Self::Deposit(TxDeposit::decode(buf)?));
        }
        match TxEnvelope::typed_decode(ty, buf)? {
            TxEnvelope::Eip2930(tx) => Ok(Self::EIP2930(tx)),
            TxEnvelope::Eip1559(tx) => Ok(Self::EIP1559(tx)),
            TxEnvelope::Eip4844(tx) => Ok(Self::EIP4844(tx)),
            TxEnvelope::Eip7702(tx) => Ok(Self::EIP7702(tx)),
            _ => Err(Eip2718Error::RlpError(alloy_rlp::Error::Custom("unexpected tx type"))),
        }
    }

    /// Permissive EIP-2718 decode for the RPC `eth_call` / `eth_estimateGas` bytes path, which
    /// legitimately accepts signed-read seismic txs. Block / mempool / `eth_sendRawTransaction`
    /// ingress must use the strict [`Decodable2718::decode_2718`], which rejects them.
    pub fn decode_2718_permit_seismic_calls(buf: &mut &[u8]) -> Result<Self, Eip2718Error> {
        match Self::extract_type_byte(buf) {
            Some(ty) => {
                *buf = &buf[1..];
                Self::typed_decode_inner(ty, buf, false)
            }
            None => Self::fallback_decode(buf),
        }
    }
}

impl alloy_eips::eip2718::Decodable2718 for TypedTransaction {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Result<Self, alloy_eips::eip2718::Eip2718Error> {
        Self::typed_decode_inner(ty, buf, true)
    }

    fn fallback_decode(buf: &mut &[u8]) -> Result<Self, alloy_eips::eip2718::Eip2718Error> {
        match TxEnvelope::<TxEip4844>::fallback_decode(buf)? {
            TxEnvelope::Legacy(tx) => Ok(Self::Legacy(tx)),
            _ => Err(Eip2718Error::RlpError(alloy_rlp::Error::Custom("unexpected tx type"))),
        }
    }
}

impl Decodable712 for TypedTransaction {
    fn decode_712(typed_data: &TypedDataRequest) -> Eip712Result<Self> {
        TxEnvelope::decode_712(typed_data).map(Self::from)
    }
}

impl From<TxEnvelope> for TypedTransaction {
    fn from(value: TxEnvelope) -> Self {
        match value {
            TxEnvelope::Seismic(tx) => Self::Seismic(tx),
            TxEnvelope::Legacy(tx) => Self::Legacy(tx),
            TxEnvelope::Eip2930(tx) => Self::EIP2930(tx),
            TxEnvelope::Eip1559(tx) => Self::EIP1559(tx),
            TxEnvelope::Eip4844(tx) => Self::EIP4844(tx.into()),
            TxEnvelope::Eip7702(tx) => Self::EIP7702(tx),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionEssentials {
    pub kind: TxKind,
    pub input: Bytes,
    pub nonce: u64,
    pub gas_limit: u64,
    pub gas_price: Option<u128>,
    pub max_fee_per_gas: Option<u128>,
    pub max_priority_fee_per_gas: Option<u128>,
    pub max_fee_per_blob_gas: Option<u128>,
    pub blob_versioned_hashes: Option<Vec<B256>>,
    pub value: U256,
    pub chain_id: Option<u64>,
    pub access_list: AccessList,
}

/// Represents all relevant information of an executed transaction
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionInfo {
    pub transaction_hash: B256,
    pub transaction_index: u64,
    pub from: Address,
    pub to: Option<Address>,
    pub contract_address: Option<Address>,
    pub traces: Vec<CallTraceNode>,
    pub exit: InstructionResult,
    pub out: Option<Bytes>,
    pub nonce: u64,
    pub gas_used: u64,
    #[serde(default)]
    pub tx_type: Option<isize>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DepositReceipt<T = Receipt<alloy_primitives::Log>> {
    #[serde(flatten)]
    pub inner: ReceiptWithBloom<T>,
    #[serde(default, with = "alloy_serde::quantity::opt")]
    pub deposit_nonce: Option<u64>,
    #[serde(default, with = "alloy_serde::quantity::opt")]
    pub deposit_receipt_version: Option<u64>,
}

impl DepositReceipt {
    fn payload_len(&self) -> usize {
        self.inner.receipt.status.length()
            + self.inner.receipt.cumulative_gas_used.length()
            + self.inner.logs_bloom.length()
            + self.inner.receipt.logs.length()
            + self.deposit_nonce.map_or(0, |n| n.length())
            + self.deposit_receipt_version.map_or(0, |n| n.length())
    }

    /// Returns the rlp header for the receipt payload.
    fn receipt_rlp_header(&self) -> alloy_rlp::Header {
        alloy_rlp::Header { list: true, payload_length: self.payload_len() }
    }

    /// Encodes the receipt data.
    fn encode_fields(&self, out: &mut dyn BufMut) {
        self.receipt_rlp_header().encode(out);
        self.inner.status().encode(out);
        self.inner.receipt.cumulative_gas_used.encode(out);
        self.inner.logs_bloom.encode(out);
        self.inner.receipt.logs.encode(out);
        if let Some(n) = self.deposit_nonce {
            n.encode(out);
        }
        if let Some(n) = self.deposit_receipt_version {
            n.encode(out);
        }
    }

    /// Decodes the receipt payload
    fn decode_receipt(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let b: &mut &[u8] = &mut &**buf;
        let rlp_head = alloy_rlp::Header::decode(b)?;
        if !rlp_head.list {
            return Err(alloy_rlp::Error::UnexpectedString);
        }
        let started_len = b.len();
        let remaining = |b: &[u8]| rlp_head.payload_length - (started_len - b.len()) > 0;

        let status = Decodable::decode(b)?;
        let cumulative_gas_used = Decodable::decode(b)?;
        let logs_bloom = Decodable::decode(b)?;
        let logs: Vec<Log> = Decodable::decode(b)?;
        let deposit_nonce = remaining(b).then(|| alloy_rlp::Decodable::decode(b)).transpose()?;
        let deposit_nonce_version =
            remaining(b).then(|| alloy_rlp::Decodable::decode(b)).transpose()?;

        let this = Self {
            inner: ReceiptWithBloom {
                receipt: Receipt { status, cumulative_gas_used, logs },
                logs_bloom,
            },
            deposit_nonce,
            deposit_receipt_version: deposit_nonce_version,
        };

        let consumed = started_len - b.len();
        if consumed != rlp_head.payload_length {
            return Err(alloy_rlp::Error::ListLengthMismatch {
                expected: rlp_head.payload_length,
                got: consumed,
            });
        }

        *buf = *b;
        Ok(this)
    }
}

impl alloy_rlp::Encodable for DepositReceipt {
    fn encode(&self, out: &mut dyn BufMut) {
        self.encode_fields(out);
    }

    fn length(&self) -> usize {
        let payload_length = self.payload_len();
        payload_length + length_of_length(payload_length)
    }
}

impl alloy_rlp::Decodable for DepositReceipt {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        Self::decode_receipt(buf)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum TypedReceipt<T = Receipt<alloy_primitives::Log>> {
    #[serde(rename = "0x0", alias = "0x00")]
    Legacy(ReceiptWithBloom<T>),
    #[serde(rename = "0x4A", alias = "0x4a")]
    Seismic(ReceiptWithBloom<T>),
    #[serde(rename = "0x1", alias = "0x01")]
    EIP2930(ReceiptWithBloom<T>),
    #[serde(rename = "0x2", alias = "0x02")]
    EIP1559(ReceiptWithBloom<T>),
    #[serde(rename = "0x3", alias = "0x03")]
    EIP4844(ReceiptWithBloom<T>),
    #[serde(rename = "0x4", alias = "0x04")]
    EIP7702(ReceiptWithBloom<T>),
    #[serde(rename = "0x7E", alias = "0x7e")]
    Deposit(DepositReceipt<T>),
}

impl<T> TypedReceipt<T> {
    pub fn as_receipt_with_bloom(&self) -> &ReceiptWithBloom<T> {
        match self {
            Self::Legacy(r)
            | Self::Seismic(r)
            | Self::EIP1559(r)
            | Self::EIP2930(r)
            | Self::EIP4844(r)
            | Self::EIP7702(r) => r,
            Self::Deposit(r) => &r.inner,
        }
    }
}

impl<T> From<TypedReceipt<T>> for ReceiptWithBloom<T> {
    fn from(value: TypedReceipt<T>) -> Self {
        match value {
            TypedReceipt::Legacy(r)
            | TypedReceipt::Seismic(r)
            | TypedReceipt::EIP1559(r)
            | TypedReceipt::EIP2930(r)
            | TypedReceipt::EIP4844(r)
            | TypedReceipt::EIP7702(r) => r,
            TypedReceipt::Deposit(r) => r.inner,
        }
    }
}

impl From<TypedReceipt<Receipt<alloy_rpc_types::Log>>> for OtsReceipt {
    fn from(value: TypedReceipt<Receipt<alloy_rpc_types::Log>>) -> Self {
        let r#type = match value {
            TypedReceipt::Legacy(_) => 0x00,
            TypedReceipt::Seismic(_) => TxSeismic::TX_TYPE,
            TypedReceipt::EIP2930(_) => 0x01,
            TypedReceipt::EIP1559(_) => 0x02,
            TypedReceipt::EIP4844(_) => 0x03,
            TypedReceipt::EIP7702(_) => 0x04,
            TypedReceipt::Deposit(_) => 0x7E,
        } as u8;
        let receipt = ReceiptWithBloom::<Receipt<alloy_rpc_types::Log>>::from(value);
        let status = receipt.status();
        let cumulative_gas_used = receipt.cumulative_gas_used();
        let logs = receipt.logs().to_vec();
        let logs_bloom = receipt.logs_bloom;

        Self { status, cumulative_gas_used, logs: Some(logs), logs_bloom: Some(logs_bloom), r#type }
    }
}

impl TypedReceipt {
    pub fn cumulative_gas_used(&self) -> u64 {
        self.as_receipt_with_bloom().cumulative_gas_used()
    }

    pub fn logs_bloom(&self) -> &Bloom {
        &self.as_receipt_with_bloom().logs_bloom
    }

    pub fn logs(&self) -> &[Log] {
        self.as_receipt_with_bloom().logs()
    }
}

impl From<ReceiptEnvelope<alloy_rpc_types::Log>> for TypedReceipt<Receipt<alloy_rpc_types::Log>> {
    fn from(value: ReceiptEnvelope<alloy_rpc_types::Log>) -> Self {
        match value {
            ReceiptEnvelope::Legacy(r) => Self::Legacy(r),
            ReceiptEnvelope::Eip2930(r) => Self::EIP2930(r),
            ReceiptEnvelope::Eip1559(r) => Self::EIP1559(r),
            ReceiptEnvelope::Eip4844(r) => Self::EIP4844(r),
            ReceiptEnvelope::Eip7702(r) => Self::EIP7702(r),
        }
    }
}

impl Encodable for TypedReceipt {
    fn encode(&self, out: &mut dyn bytes::BufMut) {
        match self {
            Self::Legacy(r) => r.encode(out),
            receipt => {
                let payload_len = match receipt {
                    Self::EIP2930(r) => r.length() + 1,
                    Self::EIP1559(r) => r.length() + 1,
                    Self::EIP4844(r) => r.length() + 1,
                    Self::EIP7702(r) => r.length() + 1,
                    Self::Deposit(r) => r.length() + 1,
                    Self::Seismic(r) => r.length() + 1,
                    _ => unreachable!("receipt already matched"),
                };

                match receipt {
                    Self::Seismic(r) => {
                        Header { list: true, payload_length: payload_len }.encode(out);
                        SEISMIC_TX_TYPE_ID.encode(out);
                        r.encode(out);
                    }
                    Self::EIP2930(r) => {
                        Header { list: true, payload_length: payload_len }.encode(out);
                        1u8.encode(out);
                        r.encode(out);
                    }
                    Self::EIP1559(r) => {
                        Header { list: true, payload_length: payload_len }.encode(out);
                        2u8.encode(out);
                        r.encode(out);
                    }
                    Self::EIP4844(r) => {
                        Header { list: true, payload_length: payload_len }.encode(out);
                        3u8.encode(out);
                        r.encode(out);
                    }
                    Self::EIP7702(r) => {
                        Header { list: true, payload_length: payload_len }.encode(out);
                        4u8.encode(out);
                        r.encode(out);
                    }
                    Self::Deposit(r) => {
                        Header { list: true, payload_length: payload_len }.encode(out);
                        0x7Eu8.encode(out);
                        r.encode(out);
                    }
                    _ => unreachable!("receipt already matched"),
                }
            }
        }
    }
}

impl Decodable for TypedReceipt {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        use bytes::Buf;
        use std::cmp::Ordering;

        // a receipt is either encoded as a string (non legacy) or a list (legacy).
        // We should not consume the buffer if we are decoding a legacy receipt, so let's
        // check if the first byte is between 0x80 and 0xbf.
        let rlp_type = *buf
            .first()
            .ok_or(alloy_rlp::Error::Custom("cannot decode a receipt from empty bytes"))?;

        match rlp_type.cmp(&alloy_rlp::EMPTY_LIST_CODE) {
            Ordering::Less => {
                // strip out the string header
                let _header = Header::decode(buf)?;
                let receipt_type = *buf.first().ok_or(alloy_rlp::Error::Custom(
                    "typed receipt cannot be decoded from an empty slice",
                ))?;
                if receipt_type == 0x01 {
                    buf.advance(1);
                    <ReceiptWithBloom as Decodable>::decode(buf).map(TypedReceipt::EIP2930)
                } else if receipt_type == SEISMIC_TX_TYPE_ID {
                    buf.advance(1);
                    <ReceiptWithBloom as Decodable>::decode(buf).map(TypedReceipt::Seismic)
                } else if receipt_type == 0x02 {
                    buf.advance(1);
                    <ReceiptWithBloom as Decodable>::decode(buf).map(TypedReceipt::EIP1559)
                } else if receipt_type == 0x03 {
                    buf.advance(1);
                    <ReceiptWithBloom as Decodable>::decode(buf).map(TypedReceipt::EIP4844)
                } else if receipt_type == 0x04 {
                    buf.advance(1);
                    <ReceiptWithBloom as Decodable>::decode(buf).map(TypedReceipt::EIP7702)
                } else if receipt_type == 0x7E {
                    buf.advance(1);
                    <DepositReceipt as Decodable>::decode(buf).map(TypedReceipt::Deposit)
                } else {
                    Err(alloy_rlp::Error::Custom("invalid receipt type"))
                }
            }
            Ordering::Equal => {
                Err(alloy_rlp::Error::Custom("an empty list is not a valid receipt encoding"))
            }
            Ordering::Greater => {
                <ReceiptWithBloom as Decodable>::decode(buf).map(TypedReceipt::Legacy)
            }
        }
    }
}

impl Typed2718 for TypedReceipt {
    fn ty(&self) -> u8 {
        match self {
            Self::Seismic(_) => TxSeismic::TX_TYPE,
            Self::Legacy(_) => alloy_consensus::constants::LEGACY_TX_TYPE_ID,
            Self::EIP2930(_) => alloy_consensus::constants::EIP2930_TX_TYPE_ID,
            Self::EIP1559(_) => alloy_consensus::constants::EIP1559_TX_TYPE_ID,
            Self::EIP4844(_) => alloy_consensus::constants::EIP4844_TX_TYPE_ID,
            Self::EIP7702(_) => alloy_consensus::constants::EIP7702_TX_TYPE_ID,
            Self::Deposit(_) => DEPOSIT_TX_TYPE_ID,
        }
    }
}

impl alloy_eips::Encodable2718 for TypedReceipt {
    fn encode_2718_len(&self) -> usize {
        match self {
            Self::Legacy(r) => ReceiptEnvelope::Legacy(r.clone()).encode_2718_len(),
            Self::EIP2930(r) => ReceiptEnvelope::Eip2930(r.clone()).encode_2718_len(),
            Self::EIP1559(r) => ReceiptEnvelope::Eip1559(r.clone()).encode_2718_len(),
            Self::EIP4844(r) => ReceiptEnvelope::Eip4844(r.clone()).encode_2718_len(),
            Self::EIP7702(r) => 1 + r.length(),
            Self::Deposit(r) => 1 + r.length(),
            Self::Seismic(r) => 1 + r.length(),
        }
    }

    fn encode_2718(&self, out: &mut dyn BufMut) {
        if let Some(ty) = self.type_flag() {
            out.put_u8(ty);
        }
        match self {
            Self::Legacy(r)
            | Self::EIP2930(r)
            | Self::EIP1559(r)
            | Self::EIP4844(r)
            | Self::EIP7702(r) => r.encode(out),
            Self::Deposit(r) => r.encode(out),
            Self::Seismic(r) => r.encode(out),
        }
    }
}

impl alloy_eips::Decodable2718 for TypedReceipt {
    fn typed_decode(ty: u8, buf: &mut &[u8]) -> Result<Self, alloy_eips::eip2718::Eip2718Error> {
        if ty == SEISMIC_TX_TYPE_ID {
            return Ok(Self::Seismic(Decodable::decode(buf)?));
        }
        if ty == 0x7E {
            return Ok(Self::Deposit(DepositReceipt::decode(buf)?));
        }
        match ReceiptEnvelope::typed_decode(ty, buf)? {
            ReceiptEnvelope::Eip2930(tx) => Ok(Self::EIP2930(tx)),
            ReceiptEnvelope::Eip1559(tx) => Ok(Self::EIP1559(tx)),
            ReceiptEnvelope::Eip4844(tx) => Ok(Self::EIP4844(tx)),
            ReceiptEnvelope::Eip7702(tx) => Ok(Self::EIP7702(tx)),
            _ => Err(Eip2718Error::RlpError(alloy_rlp::Error::Custom("unexpected tx type"))),
        }
    }

    fn fallback_decode(buf: &mut &[u8]) -> Result<Self, alloy_eips::eip2718::Eip2718Error> {
        match ReceiptEnvelope::fallback_decode(buf)? {
            ReceiptEnvelope::Legacy(tx) => Ok(Self::Legacy(tx)),
            _ => Err(Eip2718Error::RlpError(alloy_rlp::Error::Custom("unexpected tx type"))),
        }
    }
}

pub type ReceiptResponse = TransactionReceipt<TypedReceipt<Receipt<alloy_rpc_types::Log>>>;

pub fn convert_to_anvil_receipt(receipt: AnyTransactionReceipt) -> Option<ReceiptResponse> {
    let WithOtherFields {
        inner:
            TransactionReceipt {
                transaction_hash,
                transaction_index,
                block_hash,
                block_number,
                gas_used,
                contract_address,
                effective_gas_price,
                from,
                to,
                blob_gas_price,
                blob_gas_used,
                inner,
            },
        other,
    } = receipt;

    let r#type = inner.type_id();
    let receipt_with_bloom = inner.as_receipt_with_bloom().clone();

    Some(TransactionReceipt {
        transaction_hash,
        transaction_index,
        block_hash,
        block_number,
        gas_used,
        contract_address,
        effective_gas_price,
        from,
        to,
        blob_gas_price,
        blob_gas_used,
        inner: match r#type {
            0x00 => TypedReceipt::Legacy(receipt_with_bloom),
            SEISMIC_TX_TYPE_ID => TypedReceipt::Seismic(receipt_with_bloom),
            0x01 => TypedReceipt::EIP2930(receipt_with_bloom),
            0x02 => TypedReceipt::EIP1559(receipt_with_bloom),
            0x03 => TypedReceipt::EIP4844(receipt_with_bloom),
            0x04 => TypedReceipt::EIP7702(receipt_with_bloom),
            0x7E => TypedReceipt::Deposit(DepositReceipt {
                inner: receipt_with_bloom,
                deposit_nonce: other
                    .get_deserialized::<u64>("depositNonce")
                    .transpose()
                    .ok()?
                    .map(|v| v.into()),
                deposit_receipt_version: other
                    .get_deserialized::<u64>("depositReceiptVersion")
                    .transpose()
                    .ok()?
                    .map(|v| v.into()),
            }),
            _ => return None,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::SignableTransaction;
    use alloy_primitives::{
        FixedBytes, LogData,
        aliases::U96,
        b256,
        hex::{self, FromHex},
    };
    use seismic_prelude::client::PqSigner;
    use std::str::FromStr;

    /// A fresh ML-KEM-768 encapsulation to sanvil's well-known tx-io key, and its secret.
    fn encapsulate_to_sanvil() -> (Bytes, seismic_crypto::pq::SharedSecret) {
        TxSeismicElements::encapsulate(TxIoKeypair::well_known().public_key()).unwrap()
    }

    fn sign_ecdsa(hash: B256) -> SeismicSignature {
        SeismicSignature::Ecdsa(
            alloy_consensus::crypto::secp256k1::sign_message(
                b256!("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"),
                hash,
            )
            .unwrap(),
        )
    }

    /// Calldata a client encrypts to sanvil's ML-KEM-768 key is what the EVM executes.
    #[test]
    fn ml_kem_calldata_round_trip() {
        let (encapsulated_key, shared_secret) = encapsulate_to_sanvil();
        assert_eq!(encapsulated_key.len(), TxSeismicElements::ENCAPSULATED_KEY_LEN);
        let sender = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();
        let plaintext = Bytes::from_static(b"shielded calldata");
        let mut tx = TxSeismic {
            chain_id: 31337,
            gas_limit: 100_000,
            gas_price: 1,
            to: TxKind::Call(Address::repeat_byte(0x33)),
            seismic_elements: TxSeismicElements {
                encapsulated_key,
                encryption_nonce: U96::from(7),
                ..Default::default()
            },
            ..Default::default()
        };
        tx.input = tx.tx_metadata(sender).client_encrypt(&plaintext, &shared_secret).unwrap();
        assert_ne!(tx.input, plaintext);

        let signature = sign_ecdsa(tx.signature_hash());
        let pending =
            PendingTransaction::new(TypedTransaction::Seismic(tx.into_signed(signature))).unwrap();
        assert_eq!(*pending.sender(), sender);
        assert_eq!(pending.to_revm_tx_env().base.data, plaintext);
    }

    /// ML-DSA-65 signs EIP-2930, EIP-1559 and Seismic transactions: each decodes from its wire
    /// bytes, its sender is `keccak256(public_key)[12..]` and it is charged the signature gas.
    /// ECDSA transactions are charged none.
    #[test]
    fn ml_dsa_65_accepted_on_eip2930_eip1559_and_seismic() {
        let signer = PqSigner::from_seed(&[9; 32]);
        let sign = |hash: B256| SeismicSignature::MlDsa65(signer.sign_hash(&hash));
        let to = TxKind::Call(Address::repeat_byte(0x33));
        let eip2930 = TxEip2930 { chain_id: 31337, gas_limit: 200_000, to, ..Default::default() };
        let eip1559 = TxEip1559 { chain_id: 31337, gas_limit: 200_000, to, ..Default::default() };
        let seismic = TxSeismic {
            chain_id: 31337,
            gas_limit: 200_000,
            to,
            seismic_elements: TxSeismicElements {
                encapsulated_key: encapsulate_to_sanvil().0,
                ..Default::default()
            },
            ..Default::default()
        };
        let pq = [
            TypedTransaction::EIP2930(eip2930.clone().into_signed(sign(SignableTransaction::<
                Signature,
            >::signature_hash(
                &eip2930
            )))),
            TypedTransaction::EIP1559(eip1559.clone().into_signed(sign(SignableTransaction::<
                Signature,
            >::signature_hash(
                &eip1559
            )))),
            TypedTransaction::Seismic(seismic.clone().into_signed(sign(seismic.signature_hash()))),
        ];
        for tx in pq {
            let decoded = TypedTransaction::decode_2718(&mut tx.encoded_2718().as_slice()).unwrap();
            assert_eq!(decoded, tx);
            let pending = PendingTransaction::new(decoded).unwrap();
            assert_eq!(*pending.sender(), signer.address());
            assert_eq!(
                pending.sender(),
                &Address::from_slice(
                    &alloy_primitives::keccak256(
                        tx.seismic_signature().as_ml_dsa65().unwrap().public_key()
                    )[12..]
                )
            );
            assert_eq!(
                pending.to_revm_tx_env().signature_gas,
                seismic_alloy_consensus::ML_DSA_65_SIGNATURE_GAS
            );
            assert_eq!(pending.to_revm_tx_env().signature_gas, 84_176);
        }

        let ecdsa =
            TypedTransaction::EIP1559(eip1559.clone().into_signed(sign_ecdsa(
                SignableTransaction::<Signature>::signature_hash(&eip1559),
            )));
        assert_eq!(PendingTransaction::new(ecdsa).unwrap().to_revm_tx_env().signature_gas, 0);
    }

    /// ML-DSA-65 cannot sign a Seismic transaction with an authorization list, and a signature
    /// over another transaction recovers no sender.
    #[test]
    fn ml_dsa_65_rejected_on_authorization_lists_and_wrong_digests() {
        let signer = PqSigner::from_seed(&[9; 32]);
        let mut seismic = TxSeismic {
            chain_id: 31337,
            gas_limit: 200_000,
            seismic_elements: TxSeismicElements {
                encapsulated_key: encapsulate_to_sanvil().0,
                ..Default::default()
            },
            ..Default::default()
        };
        let other_digest = SeismicSignature::MlDsa65(signer.sign_hash(&B256::repeat_byte(1)));
        let tampered = TypedTransaction::Seismic(seismic.clone().into_signed(other_digest));
        assert!(PendingTransaction::new(tampered).is_err());

        seismic.authorization_list = vec![alloy_eips::eip7702::SignedAuthorization::new_unchecked(
            alloy_eips::eip7702::Authorization {
                chain_id: U256::from(31337),
                address: Address::repeat_byte(0x44),
                nonce: 0,
            },
            0,
            U256::from(1),
            U256::from(1),
        )];
        let signature = SeismicSignature::MlDsa65(signer.sign_hash(&seismic.signature_hash()));
        let with_auth_list = TypedTransaction::Seismic(seismic.into_signed(signature));
        assert!(PendingTransaction::new(with_auth_list.clone()).is_err());
        assert!(
            TypedTransaction::decode_2718(&mut with_auth_list.encoded_2718().as_slice()).is_err()
        );
    }

    /// A Seismic transaction executes its plaintext and is metered on its signed ciphertext.
    #[test]
    fn seismic_wire_input_is_the_ciphertext() {
        let (encapsulated_key, shared_secret) = encapsulate_to_sanvil();
        let sender = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();
        let plaintext = Bytes::from_static(b"metered as ciphertext");
        let mut tx = TxSeismic {
            chain_id: 31337,
            gas_limit: 100_000,
            to: TxKind::Call(Address::repeat_byte(0x33)),
            seismic_elements: TxSeismicElements { encapsulated_key, ..Default::default() },
            ..Default::default()
        };
        tx.input = tx.tx_metadata(sender).client_encrypt(&plaintext, &shared_secret).unwrap();
        let ciphertext = tx.input.clone();
        let signature = sign_ecdsa(tx.signature_hash());
        let env = PendingTransaction::new(TypedTransaction::Seismic(tx.into_signed(signature)))
            .unwrap()
            .to_revm_tx_env();
        assert_eq!(env.base.data, plaintext);
        assert_eq!(env.wire_input, Some(ciphertext));
        assert_eq!(env.signature_gas, 0);
    }

    // <https://github.com/foundry-rs/foundry/issues/10852>
    #[test]
    fn test_receipt_convert() {
        let s = r#"{"type":"0x4","status":"0x1","cumulativeGasUsed":"0x903fd1","logs":[{"address":"0x0000d9fcd47bf761e7287d8ee09917d7e2100000","topics":["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef","0x0000000000000000000000000000000000000000000000000000000000000000","0x000000000000000000000000234ce51365b9c417171b6dad280f49143e1b0547"],"data":"0x00000000000000000000000000000000000000000000032139b42c3431700000","blockHash":"0xd26b59c1d8b5bfa9362d19eb0da3819dfe0b367987a71f6d30908dd45e0d7a60","blockNumber":"0x159663e","blockTimestamp":"0x68411f7b","transactionHash":"0x17a6af73d1317e69cfc3cac9221bd98261d40f24815850a44dbfbf96652ae52a","transactionIndex":"0x22","logIndex":"0x158","removed":false}],"logsBloom":"0x00000000000000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000000000000000008100000000000000000000000000000000000000000000000020000200000000000000800000000800000000000000010000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000000","transactionHash":"0x17a6af73d1317e69cfc3cac9221bd98261d40f24815850a44dbfbf96652ae52a","transactionIndex":"0x22","blockHash":"0xd26b59c1d8b5bfa9362d19eb0da3819dfe0b367987a71f6d30908dd45e0d7a60","blockNumber":"0x159663e","gasUsed":"0x28ee7","effectiveGasPrice":"0x4bf02090","from":"0x234ce51365b9c417171b6dad280f49143e1b0547","to":"0x234ce51365b9c417171b6dad280f49143e1b0547","contractAddress":null}"#;
        let receipt: AnyTransactionReceipt = serde_json::from_str(s).unwrap();
        let _converted = convert_to_anvil_receipt(receipt).unwrap();
    }

    #[test]
    fn test_decode_call() {
        let bytes_first = &mut &hex::decode("f86b02843b9aca00830186a094d3e8763675e4c425df46cc3b5c0f6cbdac39604687038d7ea4c68000802ba00eb96ca19e8a77102767a41fc85a36afd5c61ccb09911cec5d3e86e193d9c5aea03a456401896b1b6055311536bf00a718568c744d8c1f9df59879e8350220ca18").unwrap()[..];
        let decoded = TypedTransaction::decode(&mut &bytes_first[..]).unwrap();

        let tx = TxLegacy {
            nonce: 2u64,
            gas_price: 1000000000u128,
            gas_limit: 100000,
            to: TxKind::Call(Address::from_slice(
                &hex::decode("d3e8763675e4c425df46cc3b5c0f6cbdac396046").unwrap()[..],
            )),
            value: U256::from(1000000000000000u64),
            input: Bytes::default(),
            chain_id: Some(4),
        };

        let signature = Signature::from_str("0eb96ca19e8a77102767a41fc85a36afd5c61ccb09911cec5d3e86e193d9c5ae3a456401896b1b6055311536bf00a718568c744d8c1f9df59879e8350220ca182b").unwrap();

        let tx = TypedTransaction::Legacy(Signed::new_unchecked(
            tx,
            signature,
            b256!("0xa517b206d2223278f860ea017d3626cacad4f52ff51030dc9a96b432f17f8d34"),
        ));

        assert_eq!(tx, decoded);
    }

    #[test]
    fn test_decode_create_goerli() {
        // test that an example create tx from goerli decodes properly
        let tx_bytes =
              hex::decode("02f901ee05228459682f008459682f11830209bf8080b90195608060405234801561001057600080fd5b50610175806100206000396000f3fe608060405234801561001057600080fd5b506004361061002b5760003560e01c80630c49c36c14610030575b600080fd5b61003861004e565b604051610045919061011d565b60405180910390f35b60606020600052600f6020527f68656c6c6f2073746174656d696e64000000000000000000000000000000000060405260406000f35b600081519050919050565b600082825260208201905092915050565b60005b838110156100be5780820151818401526020810190506100a3565b838111156100cd576000848401525b50505050565b6000601f19601f8301169050919050565b60006100ef82610084565b6100f9818561008f565b93506101098185602086016100a0565b610112816100d3565b840191505092915050565b6000602082019050818103600083015261013781846100e4565b90509291505056fea264697066735822122051449585839a4ea5ac23cae4552ef8a96b64ff59d0668f76bfac3796b2bdbb3664736f6c63430008090033c080a0136ebffaa8fc8b9fda9124de9ccb0b1f64e90fbd44251b4c4ac2501e60b104f9a07eb2999eec6d185ef57e91ed099afb0a926c5b536f0155dd67e537c7476e1471")
                  .unwrap();
        let _decoded = TypedTransaction::decode(&mut &tx_bytes[..]).unwrap();
    }

    #[test]
    fn can_recover_sender() {
        // random mainnet tx: https://etherscan.io/tx/0x86718885c4b4218c6af87d3d0b0d83e3cc465df2a05c048aa4db9f1a6f9de91f
        let bytes = hex::decode("02f872018307910d808507204d2cb1827d0094388c818ca8b9251b393131c08a736a67ccb19297880320d04823e2701c80c001a0cf024f4815304df2867a1a74e9d2707b6abda0337d2d54a4438d453f4160f190a07ac0e6b3bc9395b5b9c8b9e6d77204a236577a5b18467b9175c01de4faa208d9").unwrap();

        let Ok(TypedTransaction::EIP1559(tx)) = TypedTransaction::decode(&mut &bytes[..]) else {
            panic!("decoding TypedTransaction failed");
        };

        assert_eq!(
            tx.hash(),
            &"0x86718885c4b4218c6af87d3d0b0d83e3cc465df2a05c048aa4db9f1a6f9de91f"
                .parse::<B256>()
                .unwrap()
        );
        assert_eq!(
            tx.recover_signer().unwrap(),
            "0x95222290DD7278Aa3Ddd389Cc1E1d165CC4BAfe5".parse::<Address>().unwrap()
        );
    }

    // Test vector from https://sepolia.etherscan.io/tx/0x9a22ccb0029bc8b0ddd073be1a1d923b7ae2b2ea52100bae0db4424f9107e9c0
    // Blobscan: https://sepolia.blobscan.com/tx/0x9a22ccb0029bc8b0ddd073be1a1d923b7ae2b2ea52100bae0db4424f9107e9c0
    #[test]
    fn test_decode_live_4844_tx() {
        use alloy_primitives::{address, b256};

        // https://sepolia.etherscan.io/getRawTx?tx=0x9a22ccb0029bc8b0ddd073be1a1d923b7ae2b2ea52100bae0db4424f9107e9c0
        let raw_tx = alloy_primitives::hex::decode("0x03f9011d83aa36a7820fa28477359400852e90edd0008252089411e9ca82a3a762b4b5bd264d4173a242e7a770648080c08504a817c800f8a5a0012ec3d6f66766bedb002a190126b3549fce0047de0d4c25cffce0dc1c57921aa00152d8e24762ff22b1cfd9f8c0683786a7ca63ba49973818b3d1e9512cd2cec4a0013b98c6c83e066d5b14af2b85199e3d4fc7d1e778dd53130d180f5077e2d1c7a001148b495d6e859114e670ca54fb6e2657f0cbae5b08063605093a4b3dc9f8f1a0011ac212f13c5dff2b2c6b600a79635103d6f580a4221079951181b25c7e654901a0c8de4cced43169f9aa3d36506363b2d2c44f6c49fc1fd91ea114c86f3757077ea01e11fdd0d1934eda0492606ee0bb80a7bf8f35cc5f86ec60fe5031ba48bfd544").unwrap();
        let res = TypedTransaction::decode(&mut raw_tx.as_slice()).unwrap();
        assert_eq!(res.r#type(), Some(3));

        let tx = match res {
            TypedTransaction::EIP4844(tx) => tx,
            _ => unreachable!(),
        };

        assert_eq!(tx.tx().tx().to, address!("0x11E9CA82A3a762b4B5bd264d4173a242e7a77064"));

        assert_eq!(
            tx.tx().tx().blob_versioned_hashes,
            vec![
                b256!("0x012ec3d6f66766bedb002a190126b3549fce0047de0d4c25cffce0dc1c57921a"),
                b256!("0x0152d8e24762ff22b1cfd9f8c0683786a7ca63ba49973818b3d1e9512cd2cec4"),
                b256!("0x013b98c6c83e066d5b14af2b85199e3d4fc7d1e778dd53130d180f5077e2d1c7"),
                b256!("0x01148b495d6e859114e670ca54fb6e2657f0cbae5b08063605093a4b3dc9f8f1"),
                b256!("0x011ac212f13c5dff2b2c6b600a79635103d6f580a4221079951181b25c7e6549")
            ]
        );

        let from = tx.recover_signer().unwrap();
        assert_eq!(from, address!("0xA83C816D4f9b2783761a22BA6FADB0eB0606D7B2"));
    }

    #[test]
    fn test_decode_encode_deposit_tx() {
        // https://sepolia-optimism.etherscan.io/tx/0xbf8b5f08c43e4b860715cd64fc0849bbce0d0ea20a76b269e7bc8886d112fca7
        let tx_hash: TxHash = "0xbf8b5f08c43e4b860715cd64fc0849bbce0d0ea20a76b269e7bc8886d112fca7"
            .parse::<TxHash>()
            .unwrap();

        // https://sepolia-optimism.etherscan.io/getRawTx?tx=0xbf8b5f08c43e4b860715cd64fc0849bbce0d0ea20a76b269e7bc8886d112fca7
        let raw_tx = alloy_primitives::hex::decode(
            "7ef861a0dfd7ae78bf3c414cfaa77f13c0205c82eb9365e217b2daa3448c3156b69b27ac94778f2146f48179643473b82931c4cd7b8f153efd94778f2146f48179643473b82931c4cd7b8f153efd872386f26fc10000872386f26fc10000830186a08080",
        )
        .unwrap();
        let dep_tx = TypedTransaction::decode(&mut raw_tx.as_slice()).unwrap();

        let mut encoded = Vec::new();
        dep_tx.encode_2718(&mut encoded);

        assert_eq!(raw_tx, encoded);

        assert_eq!(tx_hash, dep_tx.hash());
    }

    #[test]
    fn can_recover_sender_not_normalized() {
        let bytes = hex::decode("f85f800182520894095e7baea6a6c7c4c2dfeb977efac326af552d870a801ba048b55bfa915ac795c431978d8a6a992b628d557da5ff759b307d495a36649353a0efffd310ac743f371de3b9f7f9cb56c0b28ad43601b4ab949f53faa07bd2c804").unwrap();

        let Ok(TypedTransaction::Legacy(tx)) = TypedTransaction::decode(&mut &bytes[..]) else {
            panic!("decoding TypedTransaction failed");
        };

        assert_eq!(tx.tx().input, Bytes::from(b""));
        assert_eq!(tx.tx().gas_price, 1);
        assert_eq!(tx.tx().gas_limit, 21000);
        assert_eq!(tx.tx().nonce, 0);
        if let TxKind::Call(to) = tx.tx().to {
            assert_eq!(
                to,
                "0x095e7baea6a6c7c4c2dfeb977efac326af552d87".parse::<Address>().unwrap()
            );
        } else {
            panic!("expected a call transaction");
        }
        assert_eq!(tx.tx().value, U256::from(0x0au64));
        assert_eq!(
            tx.recover_signer().unwrap(),
            "0f65fe9276bc9a24ae7083ae28e2660ef72df99e".parse::<Address>().unwrap()
        );
    }

    #[test]
    fn encode_legacy_receipt() {
        let expected = hex::decode("f901668001b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f85ff85d940000000000000000000000000000000000000011f842a0000000000000000000000000000000000000000000000000000000000000deada0000000000000000000000000000000000000000000000000000000000000beef830100ff").unwrap();

        let mut data = vec![];
        let receipt = TypedReceipt::Legacy(ReceiptWithBloom {
            receipt: Receipt {
                status: false.into(),
                cumulative_gas_used: 0x1,
                logs: vec![Log {
                    address: Address::from_str("0000000000000000000000000000000000000011").unwrap(),
                    data: LogData::new_unchecked(
                        vec![
                            B256::from_str(
                                "000000000000000000000000000000000000000000000000000000000000dead",
                            )
                            .unwrap(),
                            B256::from_str(
                                "000000000000000000000000000000000000000000000000000000000000beef",
                            )
                            .unwrap(),
                        ],
                        Bytes::from_str("0100ff").unwrap(),
                    ),
                }],
            },
            logs_bloom: [0; 256].into(),
        });

        receipt.encode(&mut data);

        // check that the rlp length equals the length of the expected rlp
        assert_eq!(receipt.length(), expected.len());
        assert_eq!(data, expected);
    }

    #[test]
    fn decode_legacy_receipt() {
        let data = hex::decode("f901668001b9010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f85ff85d940000000000000000000000000000000000000011f842a0000000000000000000000000000000000000000000000000000000000000deada0000000000000000000000000000000000000000000000000000000000000beef830100ff").unwrap();

        let expected = TypedReceipt::Legacy(ReceiptWithBloom {
            receipt: Receipt {
                status: false.into(),
                cumulative_gas_used: 0x1,
                logs: vec![Log {
                    address: Address::from_str("0000000000000000000000000000000000000011").unwrap(),
                    data: LogData::new_unchecked(
                        vec![
                            B256::from_str(
                                "000000000000000000000000000000000000000000000000000000000000dead",
                            )
                            .unwrap(),
                            B256::from_str(
                                "000000000000000000000000000000000000000000000000000000000000beef",
                            )
                            .unwrap(),
                        ],
                        Bytes::from_str("0100ff").unwrap(),
                    ),
                }],
            },
            logs_bloom: [0; 256].into(),
        });

        let receipt = TypedReceipt::decode(&mut &data[..]).unwrap();

        assert_eq!(receipt, expected);
    }

    #[test]
    fn deser_to_type_tx() {
        let tx = r#"
        {
            "EIP1559": {
                "chainId": "0x7a69",
                "nonce": "0x0",
                "gas": "0x5209",
                "maxFeePerGas": "0x77359401",
                "maxPriorityFeePerGas": "0x1",
                "to": "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
                "value": "0x0",
                "accessList": [],
                "input": "0x",
                "r": "0x85c2794a580da137e24ccc823b45ae5cea99371ae23ee13860fcc6935f8305b0",
                "s": "0x41de7fa4121dab284af4453d30928241208bafa90cdb701fe9bc7054759fe3cd",
                "yParity": "0x0",
                "hash": "0x8c9b68e8947ace33028dba167354fde369ed7bbe34911b772d09b3c64b861515"
            }
        }"#;

        let _typed_tx: TypedTransaction = serde_json::from_str(tx).unwrap();
    }

    #[test]
    fn gas_payment_request_and_execution_roundtrip() {
        for payment in
            [GasPayment::Auto, GasPayment::Native, GasPayment::Token(Address::repeat_byte(0x22))]
        {
            let request = TransactionRequest {
                inner: AlloyTransactionRequest {
                    transaction_type: Some(SEISMIC_TX_TYPE_ID),
                    gas: Some(50_000),
                    to: Some(TxKind::Call(Address::repeat_byte(0x33))),
                    ..Default::default()
                },
                seismic_elements: Some(TxSeismicElements {
                    encapsulated_key: encapsulate_to_sanvil().0,
                    signed_read: true,
                    ..Default::default()
                }),
                gas_payment: payment,
            };
            let Some(TypedTransactionRequest::Seismic(tx)) =
                transaction_request_to_typed(WithOtherFields::new(request))
            else {
                panic!("expected Seismic request")
            };
            assert_eq!(tx.gas_payment, payment);
            let signature = sign_ecdsa(tx.signature_hash());
            let signed = TypedTransaction::Seismic(tx.into_signed(signature));
            let env = PendingTransaction::new(signed.clone()).unwrap().to_revm_tx_env();
            assert_eq!(env.gas_payment, gas_payment_to_env(payment));
            assert!(env.signed_read);
            let restored = TransactionRequest::try_from(signed).unwrap();
            assert_eq!(restored.gas_payment, payment);
            assert!(restored.seismic_elements.unwrap().signed_read);
        }
    }

    #[test]
    fn gas_payment_rejects_transparent_and_invalid_requests() {
        for payment in [
            GasPayment::Native,
            GasPayment::Token(Address::repeat_byte(0x22)),
            GasPayment::Token(Address::ZERO),
        ] {
            let request = TransactionRequest { gas_payment: payment, ..Default::default() };
            assert!(transaction_request_to_typed(WithOtherFields::new(request)).is_none());
        }
        let request = TransactionRequest::default();
        assert_eq!(request.gas_payment, GasPayment::Auto);
        assert!(transaction_request_to_typed(WithOtherFields::new(request)).is_some());
    }

    #[test]
    fn test_seismic_tx_encoding() {
        // mirrors values in seismic-viem-tests/testSeismicTxEncoding, with an ML-KEM-768
        // encapsulated key in place of the former ECDH public key
        let _decrypted_input = Bytes::from_str("0xfc3c2cf4943c327f19af0efaf3b07201f608dd5c8e3954399a919b72588d3872b6819ac3d13d3656cbb38833a39ffd1e73963196a1ddfa9e4a5d595fdbebb875").unwrap();
        let encrypted_input = Bytes::from_str("0xbf645e68de8096b62950fac2d5bceb71ab1a085aed2e973a8b4f961ca77209f99116130edecd27c39fc62e1b3c05ff42d9e4382f987fc55c2011f8e4f2e66204e17174e9d2756bb20f4cdfe48bd5d237").unwrap();
        let orig_decoded_tx = TxSeismic {
            gas_payment: GasPayment::Auto,
            chain_id: 31337u64,
            nonce: 2,
            gas_price: 1000000000,
            gas_limit: 100000,
            to: Address::from_str("d3e8763675e4c425df46cc3b5c0f6cbdac396046").unwrap().into(),
            value: U256::from(1000000000000000u64),
            seismic_elements: TxSeismicElements {
                encapsulated_key: encapsulate_to_sanvil().0,
                encryption_nonce: U96::from_str("0x46a2b6020bba77fcb1e676a6").unwrap(),
                message_version: 0,
                recent_block_hash: FixedBytes::<32>::from_hex(
                    "0x934207181885f6859ca848f5f01091d1957444a920a2bfb262fa043c6c239f90",
                )
                .unwrap(),
                expires_at_block: 100,
                signed_read: false,
            },
            input: encrypted_input.clone(),
            authorization_list: vec![],
        };

        // The mandatory selector changes the signing hash; sign the current layout.
        let signature = sign_ecdsa(orig_decoded_tx.signature_hash());
        let signed_tx: SeismicSigned<TxSeismic> = orig_decoded_tx.into_signed(signature);

        let signer = SeismicSignedTx::recover_signer(&signed_tx).unwrap();
        let expected_signer =
            Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();
        assert_eq!(signer, expected_signer);

        let signed_tt = TypedTransaction::Seismic(signed_tx);

        let mut encoded_tx = Vec::new();
        signed_tt.encode(&mut encoded_tx);

        let mut buf = encoded_tx.as_ref();
        let decoded_tx = TypedTransaction::decode(&mut buf).unwrap();

        assert_eq!(decoded_tx, signed_tt);
    }

    /// Build the EIP-2718 bytes of a signed seismic tx with the given `signed_read`/`to`.
    /// The signature is arbitrary: the decoder gates on `signed_read` before any recovery,
    /// so a dummy signature exercises the path we care about.
    fn encoded_seismic_tx(signed_read: bool, to: TxKind) -> Vec<u8> {
        let tx = TxSeismic {
            gas_payment: GasPayment::Auto,
            chain_id: 31337u64,
            nonce: 0,
            gas_price: 1,
            gas_limit: 21_000,
            to,
            value: U256::ZERO,
            input: Bytes::new(),
            seismic_elements: TxSeismicElements {
                encapsulated_key: encapsulate_to_sanvil().0,
                encryption_nonce: U96::ZERO,
                message_version: 0,
                recent_block_hash: B256::ZERO,
                expires_at_block: 1,
                signed_read,
            },
            authorization_list: vec![],
        };
        let signature = Signature::new(U256::from(1u64), U256::from(1u64), false);
        let signed_tt =
            TypedTransaction::Seismic(tx.into_signed(SeismicSignature::Ecdsa(signature)));
        let mut buf = Vec::new();
        signed_tt.encode_2718(&mut buf);
        buf
    }

    /// The sanvil decoder must reject a signed-read seismic call tx, matching reth's
    /// consensus-decoder gate, so a replayed signed `eth_call` can't enter a block/mempool.
    #[test]
    fn decode_2718_rejects_signed_read_write() {
        let encoded = encoded_seismic_tx(true, TxKind::Call(Address::with_last_byte(1)));
        assert!(
            TypedTransaction::decode_2718(&mut &encoded[..]).is_err(),
            "sanvil decoder must reject signed-read seismic call tx"
        );
    }

    /// A signed-read create is rejected too: a create is also a state transition, so there's no
    /// legitimate signed-read create on a block/mempool ingress path.
    #[test]
    fn decode_2718_rejects_signed_read_create() {
        let encoded = encoded_seismic_tx(true, TxKind::Create);
        assert!(
            TypedTransaction::decode_2718(&mut &encoded[..]).is_err(),
            "sanvil decoder must reject signed-read seismic create tx"
        );
    }

    /// Ordinary (non-signed-read) seismic writes must still decode unaffected.
    #[test]
    fn decode_2718_accepts_non_signed_read_write() {
        let encoded = encoded_seismic_tx(false, TxKind::Call(Address::with_last_byte(1)));
        TypedTransaction::decode_2718(&mut &encoded[..])
            .expect("non-signed-read seismic write must decode");
    }

    /// The permissive decoder (eth_call / estimateGas bytes path) must accept a signed read —
    /// the strict `decode_2718` rejects it; this is the legitimate counterpart.
    #[test]
    fn permissive_decode_accepts_signed_read() {
        let encoded = encoded_seismic_tx(true, TxKind::Call(Address::with_last_byte(1)));
        TypedTransaction::decode_2718_permit_seismic_calls(&mut &encoded[..])
            .expect("permissive decode must accept signed-read seismic tx");
    }
}
