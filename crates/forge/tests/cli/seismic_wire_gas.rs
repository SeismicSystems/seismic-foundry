//! `sforge script --broadcast` gas limits for encrypted (shielded) calls.

use anvil::{NodeConfig, spawn};

// The pool and the EVM meter a Seismic transaction's signed ciphertext, whose bytes are almost all
// non-zero, while the script simulation meters the plaintext. A shielded call with zero-heavy
// calldata must still get a gas limit its ciphertext can pay for.
forgetest_async!(seismic_broadcast_prices_shielded_ciphertext, |prj, cmd| {
    if !std::path::Path::new("/usr/local/bin/ssolc").exists() {
        eprintln!("skipping test: ssolc not found at /usr/local/bin/ssolc");
        return;
    }

    foundry_test_utils::util::initialize(prj.root());
    let (api, handle) = spawn(NodeConfig::test().with_seismic(true)).await;
    api.anvil_set_auto_mine(true).await.unwrap();
    prj.update_config(|config| {
        config.seismic = true;
    });

    prj.add_raw_source(
        "Stash",
        r#"
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

contract Stash {
    suint256 private stashed;

    function stash(suint256 amount, bytes calldata) public {
        stashed = amount;
    }
}
"#,
    );
    let script = prj.add_raw_source(
        "StashScript",
        r#"
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import "forge-std/Script.sol";
import "../src/Stash.sol";

contract StashScript is Script {
    function run() external {
        vm.startBroadcast();
        Stash stash = new Stash();
        stash.stash(suint256(7), new bytes(4000));
        vm.stopBroadcast();
    }
}
"#,
    );

    cmd.set_current_dir(prj.root());
    cmd.args([
        "script",
        &(script.display().to_string() + ":StashScript"),
        "--root",
        prj.root().to_str().unwrap(),
        "--fork-url",
        &handle.http_endpoint(),
        "--broadcast",
        "--private-key",
        "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        "--slow",
    ])
    .assert_success();

    let broadcast: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            prj.root().join("broadcast/StashScript.sol/31337/run-latest.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let receipt = &broadcast["receipts"][1];
    assert_eq!(receipt["type"], "0x4a");
    assert_eq!(receipt["status"], "0x1");
});
