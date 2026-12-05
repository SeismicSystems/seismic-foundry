use crate::eth::error::BlockchainError;
use alloy_consensus::SignableTransaction;
use alloy_dyn_abi::TypedData;
use alloy_network::TxSignerSync;
use alloy_primitives::{Address, B256, Signature, map::AddressHashMap};
use alloy_signer::Signer as AlloySigner;
use alloy_signer_local::PrivateKeySigner;
use anvil_core::eth::transaction::{TypedTransaction, TypedTransactionRequest};
use seismic_alloy_consensus::SeismicSignature;
use seismic_prelude::client::PqSigner;

/// A transaction signer
#[async_trait::async_trait]
pub trait Signer: Send + Sync {
    /// returns the available accounts for this signer
    fn accounts(&self) -> Vec<Address>;

    /// Returns `true` whether this signer can sign for this address
    fn is_signer_for(&self, addr: Address) -> bool {
        self.accounts().contains(&addr)
    }

    /// Returns `true` if this signer signs for this address with ML-DSA-65
    fn is_pq_signer_for(&self, _addr: Address) -> bool {
        false
    }

    /// Returns the signature
    async fn sign(&self, address: Address, message: &[u8]) -> Result<Signature, BlockchainError>;

    /// Encodes and signs the typed data according EIP-712. Payload must conform to the EIP-712
    /// standard. A post-quantum account signs with ML-DSA-65.
    async fn sign_typed_data(
        &self,
        address: Address,
        payload: &TypedData,
    ) -> Result<SeismicSignature, BlockchainError>;

    /// Signs the given hash.
    async fn sign_hash(&self, address: Address, hash: B256) -> Result<Signature, BlockchainError>;

    /// signs a transaction request using the given account in request. A post-quantum account
    /// signs with ML-DSA-65.
    fn sign_transaction(
        &self,
        request: TypedTransactionRequest,
        address: &Address,
    ) -> Result<SeismicSignature, BlockchainError>;
}

/// Maintains developer keys
pub struct DevSigner {
    addresses: Vec<Address>,
    accounts: AddressHashMap<PrivateKeySigner>,
    /// Post-quantum (ML-DSA-65) accounts. They sign transactions and typed data, and are not
    /// listed by `eth_accounts`, which stays ECDSA.
    pq_accounts: AddressHashMap<PqSigner>,
}

impl DevSigner {
    pub fn new(accounts: Vec<PrivateKeySigner>) -> Self {
        let addresses = accounts.iter().map(|wallet| wallet.address()).collect::<Vec<_>>();
        let accounts = addresses.iter().copied().zip(accounts).collect();
        Self { addresses, accounts, pq_accounts: Default::default() }
    }

    /// Adds post-quantum (ML-DSA-65) accounts.
    pub fn with_pq_accounts(mut self, accounts: impl IntoIterator<Item = PqSigner>) -> Self {
        self.pq_accounts.extend(accounts.into_iter().map(|signer| (signer.address(), signer)));
        self
    }
}

#[async_trait::async_trait]
impl Signer for DevSigner {
    fn accounts(&self) -> Vec<Address> {
        self.addresses.clone()
    }

    fn is_signer_for(&self, addr: Address) -> bool {
        self.accounts.contains_key(&addr) || self.pq_accounts.contains_key(&addr)
    }

    fn is_pq_signer_for(&self, addr: Address) -> bool {
        self.pq_accounts.contains_key(&addr)
    }

    async fn sign(&self, address: Address, message: &[u8]) -> Result<Signature, BlockchainError> {
        let signer = self.accounts.get(&address).ok_or(BlockchainError::NoSignerAvailable)?;

        Ok(signer.sign_message(message).await?)
    }

    async fn sign_typed_data(
        &self,
        address: Address,
        payload: &TypedData,
    ) -> Result<SeismicSignature, BlockchainError> {
        if let Some(signer) = self.pq_accounts.get(&address) {
            let hash = payload
                .eip712_signing_hash()
                .map_err(|e| BlockchainError::Message(format!("invalid typed data: {e}")))?;
            return Ok(SeismicSignature::MlDsa65(signer.sign_hash(&hash)));
        }
        let mut signer =
            self.accounts.get(&address).ok_or(BlockchainError::NoSignerAvailable)?.to_owned();

        // Explicitly set chainID as none, to avoid any EIP-155 application to `v` when signing
        // typed data.
        signer.set_chain_id(None);

        Ok(SeismicSignature::Ecdsa(signer.sign_dynamic_typed_data(payload).await?))
    }

    async fn sign_hash(&self, address: Address, hash: B256) -> Result<Signature, BlockchainError> {
        let signer = self.accounts.get(&address).ok_or(BlockchainError::NoSignerAvailable)?;

        Ok(signer.sign_hash(&hash).await?)
    }

    fn sign_transaction(
        &self,
        request: TypedTransactionRequest,
        address: &Address,
    ) -> Result<SeismicSignature, BlockchainError> {
        if let Some(signer) = self.pq_accounts.get(address) {
            // ML-DSA-65 signs EIP-2930, EIP-1559 and Seismic transactions without an
            // authorization list, over the same digest as ECDSA.
            let hash = match &request {
                TypedTransactionRequest::EIP2930(tx) => {
                    SignableTransaction::<Signature>::signature_hash(tx)
                }
                TypedTransactionRequest::EIP1559(tx) => {
                    SignableTransaction::<Signature>::signature_hash(tx)
                }
                TypedTransactionRequest::Seismic(tx) if tx.authorization_list.is_empty() => {
                    tx.signature_hash()
                }
                _ => {
                    return Err(BlockchainError::Message(
                        "an ML-DSA-65 account signs only EIP-2930, EIP-1559 and Seismic \
                         transactions without an authorization list"
                            .into(),
                    ));
                }
            };
            return Ok(SeismicSignature::MlDsa65(signer.sign_hash(&hash)));
        }
        let signer = self.accounts.get(address).ok_or(BlockchainError::NoSignerAvailable)?;
        let signature = match request {
            TypedTransactionRequest::Legacy(mut tx) => signer.sign_transaction_sync(&mut tx)?,
            TypedTransactionRequest::EIP2930(mut tx) => signer.sign_transaction_sync(&mut tx)?,
            TypedTransactionRequest::EIP1559(mut tx) => signer.sign_transaction_sync(&mut tx)?,
            TypedTransactionRequest::EIP7702(mut tx) => signer.sign_transaction_sync(&mut tx)?,
            TypedTransactionRequest::EIP4844(mut tx) => signer.sign_transaction_sync(&mut tx)?,
            TypedTransactionRequest::Deposit(_) => {
                unreachable!("op deposit txs should not be signed")
            }
            TypedTransactionRequest::Seismic(mut tx) => signer.sign_transaction_sync(&mut tx)?,
        };
        Ok(SeismicSignature::Ecdsa(signature))
    }
}

/// converts the `request` into a [`TypedTransactionRequest`] with the given signature
///
/// # Errors
///
/// This will fail if the `signature` contains an erroneous recovery id.
pub fn build_typed_transaction(
    request: TypedTransactionRequest,
    signature: impl Into<SeismicSignature>,
) -> Result<TypedTransaction, BlockchainError> {
    let signature = signature.into();
    // Legacy, EIP-4844 and EIP-7702 transactions can only carry an ECDSA signature.
    let ecdsa = || {
        signature.as_ecdsa().copied().ok_or_else(|| {
            BlockchainError::Message("ML-DSA-65 cannot sign this transaction type".into())
        })
    };
    let tx = match request {
        TypedTransactionRequest::Seismic(tx) => {
            TypedTransaction::Seismic(tx.into_signed(signature))
        }
        TypedTransactionRequest::Legacy(tx) => TypedTransaction::Legacy(tx.into_signed(ecdsa()?)),
        TypedTransactionRequest::EIP2930(tx) => {
            TypedTransaction::EIP2930(tx.into_signed(signature))
        }
        TypedTransactionRequest::EIP1559(tx) => {
            TypedTransaction::EIP1559(tx.into_signed(signature))
        }
        TypedTransactionRequest::EIP7702(tx) => TypedTransaction::EIP7702(tx.into_signed(ecdsa()?)),
        TypedTransactionRequest::EIP4844(tx) => TypedTransaction::EIP4844(tx.into_signed(ecdsa()?)),
        TypedTransactionRequest::Deposit(tx) => TypedTransaction::Deposit(tx),
    };

    Ok(tx)
}
