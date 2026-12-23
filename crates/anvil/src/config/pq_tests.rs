use super::NodeConfig;
use alloy_primitives::hex;

#[test]
fn test_banner_displays_pq_and_legacy_accounts_symmetrically() {
    let config = NodeConfig::default();
    let banner = config.as_string(None);

    assert!(banner.contains("Available Accounts (Post-Quantum ML-DSA-65)"));
    assert!(banner.contains("Seeds (Post-Quantum ML-DSA-65)"));
    assert!(banner.contains("Available Accounts (Legacy ECDSA)"));
    assert!(banner.contains("Private Keys (Legacy ECDSA)"));

    // Verify `alloy-node-bindings` parsing compatibility: every `(`-prefixed line after a
    // line starting with "Private Keys" must be one of the legacy ECDSA 32-byte private keys.
    let mut in_private_keys = false;
    let mut parsed_keys = Vec::new();
    for line in banner.lines() {
        if line.starts_with("Private Keys") {
            in_private_keys = true;
            continue;
        }
        if in_private_keys && line.starts_with('(') {
            let key_hex = line.split("0x").last().unwrap().trim();
            let bytes = hex::decode(key_hex).expect("valid 32-byte private key hex");
            assert_eq!(bytes.len(), 32);
            parsed_keys.push(bytes);
        }
    }
    assert_eq!(parsed_keys.len(), config.genesis_accounts.len());
}
