+++
title = "Sign a release"
description = "One statement and one receipt for all files of a release: sign SHA256SUMS, by hand or in a GitHub workflow, and what your users do."
weight = 19

[extra]
group = "how-to"
+++

A release has many files, and most projects publish a list of their checksums with it, `SHA256SUMS`. Sign and
register that list. **One entry then covers every file,** and your users check with a command that many of
them know.

This page goes on from [your first statement](@/docs/first-statement.md): the service runs, and you are in
the same directory.

## Make the list, and register it

```sh
mkdir dist
echo "for x86_64" > dist/app-1.0-x86_64.tar.gz
echo "for arm64" > dist/app-1.0-arm64.tar.gz
(cd dist && sha256sum app-* > SHA256SUMS)
scitt-client sign --key issuer.pem --issuer https://issuer.example \
  --subject urn:example:app:1.0 --out app.statement dist/SHA256SUMS >/dev/null
scitt-client register --url https://localhost:8443 --ca tls/ca.pem \
  --service-key log/receipt-public-key.pem --out app.receipt app.statement >/dev/null
scitt-client attach --statement app.statement --receipt app.receipt \
  --out dist/SHA256SUMS.scitt | jq .result
```

```text
"ok"
```

Publish `SHA256SUMS` and `SHA256SUMS.scitt` with the files. The names of the files are only in the list, which the
log does not get.

## What your users do

They need the two files, what they downloaded, and two public keys: yours, and that of the service.
[Both come another way](@/docs/first-statement.md#keys-for-others) than the release.

```sh
cd dist
scitt-client verify --statement SHA256SUMS.scitt --issuer-key ../issuer.pem.pub \
  --file SHA256SUMS --service-key ../log/receipt-public-key.pem \
  --subject urn:example:app:1.0 | jq .result
sha256sum --check --ignore-missing SHA256SUMS
```

```text
"ok"
app-1.0-arm64.tar.gz: OK
app-1.0-x86_64.tar.gz: OK
```

**Both commands are needed.** The first says that the list is yours and registered, the second that the files are
those in the list. `--subject` names the version that the user wanted: without it, an older release under a new name
passes too. It is there from version 0.7.0 of `scitt-client` on. `--ignore-missing` leaves out what the user did not download. **A file that the output does not name was not
checked.** On macOS `shasum -a 256 --check` does the same.

## In a GitHub workflow

This job registers a release when you publish it, and adds two files to it. Change the values under
`env` to yours:

{% raw %}
```yaml
name: Register the release
on:
  release:
    types: [published]

permissions: {}

jobs:
  register:
    runs-on: ubuntu-24.04
    environment: release
    permissions:
      contents: write
    env:
      SERVICE: https://log.example
      ISSUER: https://you.example
      CLIENT: 0.7.0
      GH_TOKEN: ${{ github.token }}
      GH_REPO: ${{ github.repository }}
      TAG: ${{ github.event.release.tag_name }}
    steps:
      - name: Install scitt-client
        run: |
          set -euo pipefail
          url="https://github.com/NormB/scitt-server/releases/download/scitt-client-v$CLIENT"
          file="scitt-client-$CLIENT-x86_64-unknown-linux-musl"
          curl -fsSLO "$url/$file.tar.gz"
          curl -fsSL "$url/SHA256SUMS" | sha256sum --check --ignore-missing
          gh attestation verify "$file.tar.gz" --repo NormB/scitt-server \
            --signer-workflow NormB/scitt-server/.github/workflows/release.yml
          tar -xzf "$file.tar.gz"
          sudo install "$file/scitt-client" /usr/local/bin/
      - name: Make the list
        run: |
          set -euo pipefail
          mkdir dist
          gh release download "$TAG" --dir dist
          cd dist
          rm -f SHA256SUMS SHA256SUMS.scitt
          sha256sum -- * > ../SHA256SUMS
      - name: Sign, register and check
        env:
          ISSUER_KEY: ${{ secrets.SCITT_ISSUER_KEY }}
          SERVICE_KEY: ${{ vars.SCITT_SERVICE_KEY }}
        run: |
          set -euo pipefail
          umask 077
          trap 'rm -f issuer.pem' EXIT
          printf '%s\n' "$ISSUER_KEY" > issuer.pem
          printf '%s\n' "$SERVICE_KEY" > service.pem
          scitt-client sign --key issuer.pem --issuer "$ISSUER" \
            --subject "https://github.com/$GH_REPO/releases/tag/$TAG" \
            --out release.statement SHA256SUMS
          scitt-client register --url "$SERVICE" --service-key service.pem \
            --out release.receipt release.statement
          scitt-client attach --statement release.statement --receipt release.receipt \
            --out SHA256SUMS.scitt
      - name: Add both files to the release
        run: gh release upload "$TAG" SHA256SUMS SHA256SUMS.scitt
```
{% endraw %}

Before the first release:

1. Make an environment `release` in the settings of the repository, and let only tags of yours use it.
2. Put the private key of the issuer into its secret `SCITT_ISSUER_KEY`, and the public key of the service into its
   variable `SCITT_SERVICE_KEY`. Take that key [from the operator](@/docs/keys.md#give-these-away), not from
   the service itself.
3. Let the operator [admit your key](@/docs/policy.md), and [limit it](@/docs/policy.md#limit-an-issuer) to
   subjects that begin with the address of your repository.
4. Try it with a test release.

**Know what this proves.** The list is made from the files that GitHub has at that moment. Who can change them
before, or who can start the job, gets them signed. If your build runs in the same workflow, make the list
right after the build and not from the download. A key that never leaves a device is safer than a secret at GitHub:
[keys in a device](@/docs/signers.md).

A second run makes a second statement about the same release, because the time in it is another one. That does
no harm, but the upload then stops: the files are there already.

## Next

- [A log for your releases in ten minutes](@/docs/release-log.md), if you have no service: it is a branch of your repository.
- [Recipes](https://github.com/NormB/scitt-server/blob/main/crates/scitt-client/RECIPES.md) for container images,
  SBOMs, VEX documents and in-toto statements.
- [Keep it for years](@/docs/keep.md): what to put away with each release.
