# scitt

A library for [SCITT](https://www.rfc-editor.org/rfc/rfc9943.html): records of
signed statements in a log that can only grow. It opens no socket and no file
and needs no asynchronous runtime.

It holds the SHA-256 Merkle tree of
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1): leaf and
node hashes, tree roots, and inclusion and consistency proofs, made and
checked.

```rust
use scitt::tree;

let leaves = ["first", "second", "third"].map(|entry| tree::leaf_hash(entry.as_bytes()));
let root = tree::root(3, tree::from_leaves(&leaves))?;

// The log proves that "second" is one of its 3 entries.
let path = tree::inclusion_proof(1, 3, tree::from_leaves(&leaves))?;

// Anyone with the root can check it.
tree::verify_inclusion(&tree::leaf_hash(b"second"), 1, 3, &path, &root)?;
# Ok::<(), tree::TreeError>(())
```

Independent open-source software, not a product of the IETF.

Minimum Rust version: 1.85. License: MIT or Apache-2.0, at your choice.
