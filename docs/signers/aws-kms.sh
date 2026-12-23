#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# A program for --signer-command that signs with an ML-DSA key in AWS KMS.
#
#   AWS_KMS_KEY          the ID or the ARN of the key, ML_DSA_65 or ML_DSA_87
#   AWS_KMS_PUBLIC_KEY   the file with its public key, that of --public-key
#
# AWS KMS takes at most 4,096 bytes, and a policy has more. So it gets the
# message representative of FIPS 204, 64 bytes:
#   SHAKE256(SHAKE256(public key) || 00 00 || message)
set -eu
shake256() { openssl dgst -shake256 -xoflen 64 -binary; }
{
  # The raw public key comes after 22 bytes that say what it is.
  grep -v '^-' "$AWS_KMS_PUBLIC_KEY" | base64 -d | tail -c +23 | shake256
  printf '\000\000'
  cat
} | shake256 | aws kms sign --key-id "$AWS_KMS_KEY" \
  --message fileb:///dev/stdin --message-type EXTERNAL_MU \
  --signing-algorithm ML_DSA_SHAKE_256 --query Signature --output text | base64 -d
