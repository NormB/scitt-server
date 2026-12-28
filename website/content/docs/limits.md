+++
title = "Limits and proxies"
description = "What one client can take from the others, how a large service sets its own numbers, and how to name a proxy."
weight = 25

[extra]
group = "how-to"
+++

`serve` limits what one client can take from the others. Each start prints the limits, and
the [metrics](@/docs/monitoring.md) show them.

| Option | Default | What counts |
|---|---|---|
| `--requests-per-minute` | 12000 | Every request from one IPv4 address, or from one IPv6 /64 |
| `--entries-per-minute` | 6000 | New entries of one issuer. A forged statement does not count, nor does one that is in the log already |
| `--connections-per-address` | A quarter of all | Connections that one address has open. One more is closed without an answer |

Over a rate the answer is 429, and `Retry-After` says how many seconds to wait.
`scitt-client` waits and tries again by itself. After a minute of silence a client can use
the whole number at once. `scitt-server witness serve` has the limit of connections only.

From 0.2.2 on, one address also has at most a quarter of the memory for answers over 64 KiB,
such as those with 256 statements: 128 MiB of 512. One answer more is 503 with `Retry-After`.
This has no option. A [copy](@/docs/copies.md) of a log asks for 8 such answers at once, which
are 96 MiB if each statement has the 48 KiB that `init` allows, so it does not reach this.

## Set your own

Each limit is a number or `none`. One network or one issuer can have another number than the
others. This page goes on from [copies](@/docs/copies.md), where the service was stopped:

<!-- docs-test: background listening on -->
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

```sh
curl -s http://127.0.0.1:9090/metrics | grep '^scitt_rate_limit_per_minute'
```

```text
scitt_rate_limit_per_minute{by="address"} 60000
scitt_rate_limit_per_minute{by="issuer"} 6000
```

- The number for a network is for each address in it. If several networks have an address,
  the smallest counts.
- Two limits for the same network or issuer stop the start.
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
