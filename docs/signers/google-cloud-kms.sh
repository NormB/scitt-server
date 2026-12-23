#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# A program for --signer-command that signs with a key in Google Cloud KMS.
#
#   GOOGLE_KMS_KEY      the version of the key, as projects/.../cryptoKeyVersions/1:
#                       PQ_SIGN_ML_DSA_65 or PQ_SIGN_ML_DSA_87
#   GOOGLE_KMS_DIGEST   empty; sha256 for EC_SIGN_P256_SHA256; external-mu for a
#                       message of more than 65,536 bytes under an ML-DSA key
set -eu
message=$(mktemp)
trap 'rm -f "$message"' EXIT
cat > "$message"
gcloud kms asymmetric-sign --version "$GOOGLE_KMS_KEY" \
  ${GOOGLE_KMS_DIGEST:+--digest-algorithm="$GOOGLE_KMS_DIGEST"} \
  --input-file "$message" --signature-file -
