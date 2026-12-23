#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# A program for --signer-command that signs with a key behind PKCS #11: an HSM
# or a smart card. It needs pkcs11-tool of OpenSC, for ML-DSA 0.27 or later.
#
#   PKCS11_MODULE      the library of the device
#   PKCS11_TOKEN       the label of the token
#   PKCS11_KEY_ID      the ID of the private key in hexadecimal. pkcs11-tool 0.27.1
#                      does not sign by label: it took another key
#   PKCS11_MECHANISM   ML-DSA (the default), ECDSA-SHA256 or EDDSA
#   PKCS11_PIN         the PIN of the user
set -eu
exec pkcs11-tool --module "$PKCS11_MODULE" --token-label "$PKCS11_TOKEN" \
  --login --pin env:PKCS11_PIN \
  --sign --mechanism "${PKCS11_MECHANISM:-ML-DSA}" --id "$PKCS11_KEY_ID"
