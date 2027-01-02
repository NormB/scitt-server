+++
title = "Limits and proxies"
description = "What to set if a proxy is in front, if one client needs more than the others, or if somebody gets the status 429."
weight = 26

[extra]
group = "how-to"
+++

`serve` limits what one client can take from the others. The numbers are high, so most services need
none of this page:

| Your case | Go to |
|---|---|
| A proxy or a load balancer is in front of the service | [Behind a proxy](#behind-a-proxy). Do this first, or all its clients share one limit |
| Somebody gets the status 429 | [What a refused client sees](#what-a-refused-client-sees) |
| A build system registers very much | [Set your own](#set-your-own) |

## What is limited

| Option | Default | What counts |
|---|---|---|
| `--requests-per-minute` | 12000 | Every request from one IPv4 address, or from one IPv6 /64 |
| `--entries-per-minute` | 6000 | New entries of one [issuer](@/docs/glossary.md#issuer). A forged statement does not count, nor does one that is in the log already |
| `--connections-per-address` | A quarter of all | Connections that one address has open. One more is closed without an answer |

- Each start prints the limits, and the [metrics](@/docs/monitoring.md) show them.
- After a minute of silence a client can use the whole number at once.
- `scitt-server witness serve` has the limit of connections only.

One address also has at most a quarter of the memory for answers over 64 KiB, such as those with 256
statements: 128 MiB of 512. One answer more is refused with the status 503 and `Retry-After`. There is no
option for this. A [copy](@/docs/copies.md) of a log asks for 8 such answers at once. Those are 96 MiB if
each statement has the 48 KiB that `init` allows, so a copy does not reach the limit.

## What a refused client sees

This page goes on from [get lost entries back](@/docs/restore.md): the service is stopped. Start it with a
limit of 3 requests, to see one refused. `--trusted-proxy` is here because requests from this machine have
no limit without it:

<!-- docs-test: background listening on -->
```sh
scitt-server serve --data ./log \
  --requests-per-minute 3 --trusted-proxy 127.0.0.1 --witness-ca tls/ca.pem \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

In another terminal, ask four times. The header is what a proxy adds for its client:

```sh
for n in 1 2 3 4; do
  curl -s -o keys.cbor -w '%{http_code}\n' --cacert tls/ca.pem \
    -H 'X-Forwarded-For: 192.0.2.7' https://localhost:8443/.well-known/scitt-keys
done
```

```text
200
200
200
429
```

The answer 429 says how many seconds to wait:

```sh
curl -s -D - -o refused.cbor --cacert tls/ca.pem \
  -H 'X-Forwarded-For: 192.0.2.7' https://localhost:8443/.well-known/scitt-keys |
  grep -i '^retry-after'
```

```text
retry-after: <seconds>
```

Another client is not refused:

```sh
curl -s -o keys.cbor -w '%{http_code}\n' --cacert tls/ca.pem \
  -H 'X-Forwarded-For: 192.0.2.8' https://localhost:8443/.well-known/scitt-keys
```

```text
200
```

`scitt-client` waits and tries again by itself. A program of yours has to wait as long as
`Retry-After` says. A statement that got a 429 is not registered.

## Set your own

Each limit is a number or `none`. One network or one issuer can have another number than the
others. Stop the service and start it with your numbers. The port 9090 has to be free:

<!-- docs-test: stop; background listening on -->
```sh
scitt-server serve --data ./log \
  --requests-per-minute 60000 --requests-per-minute 192.0.2.0/24=none \
  --entries-per-minute https://issuer.example=none \
  --metrics 127.0.0.1:9090 --witness-ca tls/ca.pem \
  --tls-cert tls/ml-dsa-cert.pem --tls-key tls/ml-dsa-key.pem
```

```text
limit:       60000 requests a minute from one address
limit:       6000 new entries a minute of one issuer
limit:       none requests a minute from each address of 192.0.2.0/24
limit:       none new entries a minute of https://issuer.example
```

The metrics show the numbers for everybody else:

```sh
curl -s http://127.0.0.1:9090/metrics | grep '^scitt_rate_limit_per_minute'
```

```text
scitt_rate_limit_per_minute{by="address"} 60000
scitt_rate_limit_per_minute{by="issuer"} 6000
```

- The number for a network is for each address in it. If several networks have an address,
  the smallest counts.
- Two limits for the same network or issuer are a mistake: the service does not start.
- An issuer that makes many entries, such as a build system, needs a number of its own. What
  the service can do in all is on the page about [sizing](@/docs/sizing.md).

## Behind a proxy

The service sees the address of the proxy, not that of the client. So name the proxy, by its
address as the service sees it, or a pool of proxies by its network:

| Where the proxy is | What to add |
|---|---|
| On the same machine | `--trusted-proxy 127.0.0.1` |
| On one other machine | `--trusted-proxy 192.0.2.10` |
| A pool, or a load balancer with many addresses | `--trusted-proxy 198.51.100.0/28` |

A request from it then counts for the last address in `X-Forwarded-For`. The proxy has to
add the address of its client there itself. In nginx:

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
```

**Name only a network in which no client is.** A client there could give any other address
as its own. From anybody who is not named, the header is ignored.

Without the option

- nothing from this machine is limited by address, because one client of the proxy could
  then shut out all others;
- all clients of a proxy on another machine share one limit.

The start warns if no proxy is named, because the service cannot know whether there is one.
[TLS](@/docs/tls.md#behind-a-proxy) has the other options for a proxy.

## Why these numbers

- A registration or a receipt takes about 0.5 ms of a processor core, measured with ML-DSA-65
  on arm64 at 2.6 GHz. An address that uses its whole rate keeps a tenth of one core busy.
- An entry with ML-DSA-65 takes between 4 and 5 KB on the disk, for ever. An issuer that uses its whole rate adds
  about 40 GB a day.

## What this does not stop

- **A flood from many addresses.** That needs help from the network.
- **An IPv6 /48 or /56** counts as many addresses, because it can be many households.
- **IPv4 clients that come through NAT64** count as one. Give `64:ff9b::/64` a number of its
  own.

What addresses asked for is in a table of 2 MiB, however many addresses there are, and a
restart forgets it. If there are too many, the one of a group that used the least starts
again: that weakens the limit, and shuts nobody out.

## If it does not work

- **Everybody gets 429 at the same time:** the service takes all of them for one client. A proxy is in
  front, and it is [not named](#behind-a-proxy).
- **The start prints `CLIENT LIMITS`:** no proxy is named. If there is none, all is well.
- **A connection is closed without an answer:** the address has too many open. Let the program use one
  connection for many requests, or raise `--connections-per-address`.
- **A build system gets 429, and others do not:** it is over the number for its issuer or for its address. The
  answer says which: `entries a minute` or `requests a minute`.

## Next

- [Sizing](@/docs/sizing.md): how much one machine can do.
- [Monitoring](@/docs/monitoring.md): see in the metrics whom a limit stopped.
- [TLS](@/docs/tls.md#behind-a-proxy): the other options for a proxy.
