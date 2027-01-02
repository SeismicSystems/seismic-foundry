//! Post-quantum dev accounts for the startup banner, genesis funding and node signing.

use super::{AccountGenerator, NodeConfig, PQ_DERIVATION_PATH, PqSigner};
use alloy_primitives::{Address, B256, map::HashMap};
use alloy_signer_local::{MnemonicBuilder, PrivateKeySigner, coins_bip39::English};
use std::fmt::Write;

impl AccountGenerator {
    /// The seeds of the mnemonic's post-quantum (ML-DSA-65) accounts, at [`PQ_DERIVATION_PATH`].
    pub fn generate_pq_seeds(&self) -> eyre::Result<Vec<B256>> {
        let builder = MnemonicBuilder::<English>::default().phrase(self.phrase.as_str());
        (0..self.amount)
            .map(|idx| {
                let path = format!("{PQ_DERIVATION_PATH}{idx}'");
                Ok(builder.clone().derivation_path(path)?.build()?.to_bytes())
            })
            .collect()
    }

    pub(super) fn pq_seeds_by_address(
        &self,
        accounts: &[PrivateKeySigner],
    ) -> eyre::Result<HashMap<Address, B256>> {
        Ok(accounts.iter().map(|signer| signer.address()).zip(self.generate_pq_seeds()?).collect())
    }
}

impl NodeConfig {
    /// Fund mnemonic-derived PQ accounts first, then one PQ account per ECDSA genesis key.
    pub fn pq_genesis_accounts(&self) -> Vec<(B256, PqSigner)> {
        self.pq_accounts_for(&self.genesis_accounts)
    }

    pub(crate) fn pq_accounts_for(&self, accounts: &[PrivateKeySigner]) -> Vec<(B256, PqSigner)> {
        accounts
            .iter()
            .filter_map(|wallet| self.pq_mnemonic_seeds.get(&wallet.address()).copied())
            .chain(accounts.iter().map(|wallet| wallet.to_bytes()))
            .map(|seed| (seed, PqSigner::from_seed(&seed.0)))
            .collect()
    }

    pub(super) fn write_pq_accounts(&self, s: &mut String, balance: &str) {
        let pq_accounts = self.pq_genesis_accounts();
        s.push_str("\n\nAvailable Accounts (Post-Quantum ML-DSA-65)\n==================\n");
        for (idx, (_, signer)) in pq_accounts.iter().enumerate() {
            let _ = write!(s, "\n({idx}) {} ({balance} ETH)", signer.address());
        }

        s.push_str("\n\nSeeds (Post-Quantum ML-DSA-65)\n==================\n");
        for (idx, (seed, _)) in pq_accounts.iter().enumerate() {
            let _ = write!(s, "\n({idx}) {seed}");
        }
    }
}
