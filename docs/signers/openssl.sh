#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# A program for --signer-command that signs with openssl and a key in a file.
# It shows the interface; a key in a file is better given to --key.
#
#   SIGNER_KEY   the private key: ML-DSA-65 or ML-DSA-87 (OpenSSL 3.5 or later),
#                P-256 or Ed25519
#
# For P-384 it needs "-digest sha384" too.
set -eu
message=$(mktemp)
trap 'rm -f "$message"' EXIT
cat > "$message"
openssl pkeyutl -sign -rawin -inkey "$SIGNER_KEY" -in "$message"
