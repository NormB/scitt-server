# Recipes for scitt-client

How to register what other programs make: container images, SBOMs, VEX documents,
in-toto statements and signatures of cosign. Every block is run by
`tests/recipes.rs`, with small programs that stand in for the
others. On 23 December 2026 they were also run with crane 0.22.1, syft 1.58.0,
vexctl 0.4.4 and cosign 3.1.7.

A statement holds a digest, and not the thing. So keep the file: without it the
digest shows nothing. The subject, the issuer and the digest are public for ever.

The blocks are for a shell in which `set -eu` is on, so that it stops at the first
command that fails.

## First, once

```sh
SERVICE=https://log.example
IMAGE=registry.example/app

scitt-client keygen --out issuer.pem
scitt-client fetch-keys --url "$SERVICE" --out service.pem
```

`fetch-keys` proves nothing. Compare the thumbprint with the one that the operator
gave you another way.

## A container image

The digest of an image is that of its manifest, so nothing has to be downloaded.
`crane digest` asks the registry for it. If you have just built and pushed the
image, take the digest that your build printed: it does not depend on the registry.

```sh
DIGEST=$(crane digest "$IMAGE:1.0")

scitt-client sign --key issuer.pem --issuer https://you.example \
  --subject "$IMAGE" --digest "$DIGEST" --out image.statement
scitt-client register --url "$SERVICE" --service-key service.pem \
  --out image.receipt image.statement
scitt-client attach --statement image.statement --receipt image.receipt \
  --out image.scitt
```

`image.scitt` has the statement and the receipt. Whoever runs the image checks the
digest that it is started by, `registry.example/app@sha256:...`, and not a tag,
which can move:

```sh
scitt-client verify --statement image.scitt --issuer-key issuer.pem.pub \
  --digest "$DIGEST" --service-key service.pem
```

That compares two digests. To compare the image itself, let the program read the
manifest:

```sh
crane manifest "$IMAGE@$DIGEST" > manifest.json
scitt-client verify --statement image.scitt --issuer-key issuer.pem.pub \
  --file manifest.json --service-key service.pem
```

An image for several platforms has an index, and the digest above is that of the
index.

## An SBOM

Two runs of a generator can give two different files, for example with another time
in them. So sign the file that you hand out, and do not make it again.

```sh
syft scan "registry:$IMAGE@$DIGEST" -o cyclonedx-json=sbom.cdx.json

scitt-client sign --key issuer.pem --issuer https://you.example \
  --subject "$IMAGE@$DIGEST" --content-type application/vnd.cyclonedx+json \
  --out sbom.statement sbom.cdx.json
scitt-client register --url "$SERVICE" --service-key service.pem \
  --out sbom.receipt sbom.statement

scitt-client verify --statement sbom.statement --issuer-key issuer.pem.pub \
  --file sbom.cdx.json --receipt sbom.receipt --service-key service.pem
```

The statement says that you issued this SBOM. It does not say that the SBOM is
complete.

## A VEX document

```sh
vexctl create --author https://you.example \
  --product "pkg:oci/app@$DIGEST" --vuln CVE-2026-0001 \
  --status not_affected --justification vulnerable_code_not_in_execute_path \
  --file vex.json

scitt-client sign --key issuer.pem --issuer https://you.example \
  --subject "$IMAGE@$DIGEST" --content-type application/json \
  --out vex.statement vex.json
scitt-client register --url "$SERVICE" --service-key service.pem \
  --out vex.receipt vex.statement

scitt-client verify --statement vex.statement --issuer-key issuer.pem.pub \
  --file vex.json --receipt vex.receipt --service-key service.pem
```

A later document replaces an earlier one, and the log keeps both. `verify` cannot
say whether there is a later one: `newest` is in its list of what is not proven.

## An in-toto statement

An in-toto statement names what it is about in its own `subject`. The signature is
then that of the SCITT statement, and no DSSE envelope is needed. If you have one
already, sign the file with the envelope in the same way.

```sh
cat > provenance.json <<END
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{ "name": "$IMAGE", "digest": { "sha256": "${DIGEST#sha256:}" } }],
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": {
    "buildDefinition": {
      "buildType": "https://you.example/build/v1",
      "externalParameters": { "tag": "1.0" }
    },
    "runDetails": { "builder": { "id": "https://you.example/builder" } }
  }
}
END

scitt-client sign --key issuer.pem --issuer https://you.example \
  --subject "$IMAGE@$DIGEST" --content-type application/vnd.in-toto+json \
  --out provenance.statement provenance.json
scitt-client register --url "$SERVICE" --service-key service.pem \
  --out provenance.receipt provenance.statement

scitt-client verify --statement provenance.statement --issuer-key issuer.pem.pub \
  --file provenance.json --receipt provenance.receipt --service-key service.pem
```

`scitt-client` compares the bytes of the file and does not look into it. That the
`subject` in it is the image that you run is for you to compare.

## A signature of cosign

The statement is about the bundle, the file in which cosign puts its signature. So
the log shows that this signature was there, and the statement about it has a
post-quantum signature (ML-DSA, FIPS 204), which that of cosign, ECDSA here, is not.

This example has a key pair in files and no public service of Sigstore: nothing goes
to its log. `COSIGN_PASSWORD` is the password of the private key.

```sh
cosign generate-key-pair
cosign signing-config create > signing-config.json
cosign sign-blob --yes --key cosign.key --signing-config signing-config.json \
  --bundle release.sigstore.json release.tar.gz

scitt-client sign --key issuer.pem --issuer https://you.example \
  --subject urn:example:release:1.0 \
  --content-type application/vnd.dev.sigstore.bundle.v0.3+json \
  --out release.statement release.sigstore.json
scitt-client register --url "$SERVICE" --service-key service.pem \
  --out release.receipt release.statement
```

Two checks belong together. The first says that the bundle is the registered one,
the second that the file is the one that was signed:

```sh
scitt-client verify --statement release.statement --issuer-key issuer.pem.pub \
  --file release.sigstore.json --receipt release.receipt --service-key service.pem
cosign verify-blob --key cosign.pub --insecure-ignore-tlog=true \
  --bundle release.sigstore.json release.tar.gz
```

`--insecure-ignore-tlog` is there because the bundle has no entry of the log of
Sigstore. The receipt takes its place, and cosign does not know of it.

## A digest from elsewhere

`--digest` takes `sha-256:`, `sha-384:` or `sha-512:` with the hexadecimal digits,
also without the hyphen. The program cannot see what the digest is of, and says so.

```sh
DIGEST=sha-256:$(sha256sum release.tar.gz | cut -d ' ' -f 1)
scitt-client sign --key issuer.pem --issuer https://you.example \
  --subject urn:example:release:1.0 --digest "$DIGEST" --out file.statement
```

If a command before a pipe fails, `sha256sum` gets nothing and still prints a
digest, that of no bytes. The program warns if it is given that one.
