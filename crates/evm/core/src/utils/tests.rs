use super::*;
use crate::{AsEnvMut, Env};
use alloy_consensus::{Signed, TxEip1559, transaction::Recovered};
use seismic_alloy_consensus::SeismicSignature;

#[test]
fn replay_rpc_view_charges_pq_and_resets_for_an_unsigned_request() {
    let sender = Address::repeat_byte(0x33);
    let body = TxEip1559 { gas_limit: 130_000, nonce: 7, ..Default::default() };
    let signed =
        Signed::new_unchecked(body, SeismicSignature::dummy_ecdsa(), B256::repeat_byte(0x55));
    let tx = Transaction::from_transaction(
        Recovered::new_unchecked(
            AnyTxEnvelope::Seismic(SeismicTxEnvelope::Eip1559(signed)),
            sender,
        ),
        Default::default(),
    );
    let mut env = Env::default_with_spec_id(Default::default());
    configure_tx_env(&mut env.as_env_mut(), &tx).unwrap();
    assert_eq!(env.tx.signature_gas, ML_DSA_65_SIGNATURE_GAS);
    assert_eq!(env.tx.base.caller, sender);
    assert_eq!(env.tx.base.nonce, 7);
    let unsigned = SeismicTransactionRequest::default().gas_limit(21_000);
    configure_tx_req_env(&mut env.as_env_mut(), &unsigned, Some(sender)).unwrap();
    assert_eq!(env.tx.signature_gas, 0);
    assert!(env.tx.wire_input.is_none());
}
