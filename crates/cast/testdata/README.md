# Gas-payment wire vectors

`gas-payment.json` is an exact copy of the shared SDK fixture at
[`seismic/clients/test-vectors/gas-payment.json`](https://github.com/SeismicSystems/seismic/blob/cdai__pqc-opt-03-viem-pqc-opt-docs/clients/test-vectors/gas-payment.json),
the ML-KEM-768 fixture (1088-byte `encapsulatedKey`).
The vectors originate from the Rust `seismic-alloy-consensus` codecs and signing
hashes; this copy keeps standalone Foundry tests independent of sibling checkouts.

SHA-256: `946e552865ce90e21658c67a8134aa6d840667aa1db10a10530df25d3d09df17`.

The focused raw-decoder test covers all 36 vectors: Auto/Native/Token,
raw/EIP-712 signing, and nonce boundary cases. Signed-read vectors must remain
rejected by the strict decoder; write vectors must preserve their bytes, selector,
transaction hash, signing hash, and recovered signer.

When the protocol fixtures change, replace this file from the shared source and
update its checksum. Do not regenerate expected bytes using the decoder under test.
