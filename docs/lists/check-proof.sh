#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
#
# Checks by hand, with sha256sum, xxd and jq alone, that a file is in the list that a
# statement is about (docs/spec.md, section 24):
#
#   check-proof.sh PROOF FILE
#
# It does NOT check who signed the statement, nor its receipts. For that it needs the
# statement, which it writes to standard output in base64, and any program that
# checks COSE signatures (RFC 9052) and receipts (RFC 9942).
set -euo pipefail

fail() { echo "NOT OK: $1"; exit 1; }
sha256() { sha256sum | cut -d ' ' -f 1; }
member() { jq -j ".$1" "$proof"; }

for program in sha256sum xxd jq; do
    command -v "$program" > /dev/null || { echo "NOT CHECKED: $program is not installed"; exit 2; }
done

proof=$1 file=$2
[ "$(member format)" = scitt-list-proof/1 ] || fail "this is another format"
size=$(member size) place=$(member place)
# Somebody else wrote the proof, and bash computes with these two: numbers only.
[[ $size =~ ^[1-9][0-9]{0,6}$ ]] || fail "the size is no number of lines"
[[ $place =~ ^(0|[1-9][0-9]{0,6})$ ]] || fail "the place is no number of a line"

# 1. The line: a random number, the name of the hash, the digest of the file, its name.
read -r _ algorithm digest _ <<< "$(member line)"
[ "$algorithm" = sha256 ] || fail "the line has another hash"
[ "$digest" = "$(sha256 < "$file")" ] || fail "the line is about another file"

# 2. Its leaf: the hash of a zero byte and the line.
hash=$( { printf '\0'; member line; } | sha256)

# 3. Up to the root: the hash of a one byte and two hashes, the left one first
#    (RFC 9162, section 2.1.3.2).
node() { echo "01$1$2" | xxd -r -p | sha256; }
at=$place last=$((size - 1))
[ "$at" -le "$last" ] || fail "there is no such place"
while read -r other; do
    [ -n "$other" ] || continue
    [[ $other =~ ^[0-9a-f]{64}$ ]] || fail "a part of the path is no hash"
    [ "$last" -gt 0 ] || fail "the path is too long"
    if [ $((at % 2)) = 1 ] || [ "$at" = "$last" ]; then
        hash=$(node "$other" "$hash")
        while [ $((at % 2)) = 0 ] && [ "$at" != 0 ]; do at=$((at / 2)) last=$((last / 2)); done
    else
        hash=$(node "$hash" "$other")
    fi
    at=$((at / 2)) last=$((last / 2))
done <<< "$(jq -r '.path[]' "$proof")"
[ "$last" = 0 ] || fail "the path is too short"

# 4. The head: three lines. Its hash is what the issuer signed.
signed=$(printf 'scitt-list/1\n%s\n%s\n' "$size" "$hash" | sha256)

# 5. The statement: a tag, an array of four, the headers that are signed, the others,
#    32 bytes of payload, and the signature, which goes to the end: 3309 bytes for
#    ML-DSA-65, 4627 for ML-DSA-87, 64 or 96 for the older ones.
base64=$(member statement | tr -- '-_' '+/')
while [ $((${#base64} % 4)) != 0 ]; do base64+='='; done
statement=$(echo "$base64" | base64 -d | xxd -p | tr -d '\n')
# grep and bash cannot look for a repetition this long on every system: macOS stops at 255.
found=no
for form in '590ced 6618' '591213 9254' '5840 128' '5860 192'; do
    read -r head length <<< "$form"
    wanted=5820$signed$head
    start=$((${#statement} - length - ${#wanted}))
    if [ "$start" -ge 0 ] && [ "${statement:start:${#wanted}}" = "$wanted" ]; then found=yes; fi
done
[ "$found" = yes ] || fail "the path does not lead to what was signed"

# 6. The signed headers say that this is a list: 259, a text of 24 bytes.
case $statement in
    d28458*) headers=${statement:8:$((2 * 16#${statement:6:2}))} ;;
    d28459*) headers=${statement:10:$((2 * 16#${statement:6:4}))} ;;
    *) fail "this is no statement" ;;
esac
list=1901037818$(printf 'text/plain; scitt-list=1' | xxd -p)
[[ $headers == *"$list"* ]] || fail "the statement is not about a list"

echo "The file is line $((place + 1)) of $size in a list. The digest that was signed: $signed"
echo "The signature and the receipts are NOT checked. The statement:"
echo "$base64"
