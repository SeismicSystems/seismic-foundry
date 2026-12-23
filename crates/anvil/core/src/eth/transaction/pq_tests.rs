use super::*;
use alloy_consensus::SignableTransaction;
use alloy_primitives::{aliases::U96, b256};
use seismic_prelude::client::PqSigner;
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
        TypedTransaction::EIP1559(eip1559.clone().into_signed(sign_ecdsa(SignableTransaction::<
            Signature,
        >::signature_hash(
            &eip1559
        ))));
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
    assert!(TypedTransaction::decode_2718(&mut with_auth_list.encoded_2718().as_slice()).is_err());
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
