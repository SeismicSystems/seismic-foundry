use super::*;
use alloy_consensus::SignableTransaction;
use alloy_primitives::{aliases::U96, b256};
use std::str::FromStr;

/// A fresh ML-KEM-768 encapsulation to sanvil's well-known tx-io key, and its secret.
pub(super) fn encapsulate_to_sanvil() -> (Bytes, seismic_crypto::pq::SharedSecret) {
    TxSeismicElements::encapsulate(TxIoKeypair::well_known().public_key()).unwrap()
}

pub(super) fn sign_ecdsa(hash: B256) -> SeismicSignature {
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
