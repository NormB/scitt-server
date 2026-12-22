# Changelog

Changes that somebody who uses the project would notice. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions will
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

Nothing is released yet.

### Added

- The library crate `scitt`: the Merkle tree of RFC 9162 with inclusion and
  consistency proofs; signed statements and hash envelopes, written, read and
  checked; receipts (RFC 9942), written, and checked offline; checkpoints and
  their cosignatures, trust policies, proof files and tiles in the formats of
  C2SP; a client of the SCITT Reference APIs that leaves HTTP to its caller;
  signatures with ECDSA (P-256, P-384), Ed25519 and ML-DSA.

[Unreleased]: https://github.com/NormB/scitt-server/commits/main
