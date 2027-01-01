#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The scitt-server contributors
# Tests what scripts/programs.py built, in target/programs, as a user takes it.
#
#   scripts/try-programs.sh archives   unpacks the archives for this machine, then
#                                      init, serve, register and verify
#   scripts/try-programs.sh client     unpacks scitt-client alone, signs a file and
#                                      verifies it. For macOS, which has no server
#   scripts/try-programs.sh image      sends the image through a registry on this
#                                      machine, and does the same with docker run.
#                                      Needs docker, skopeo and jq
#   scripts/try-programs.sh systemd    installs both units and the program on this
#                                      machine and starts them. Needs sudo, and
#                                      leaves everything there: only for a machine
#                                      that is thrown away
set -euo pipefail
cd "$(dirname "$0")/.."

built="$PWD/target/programs"
tmp="$(mktemp -d)"
cleanup=()
finish() {
  # The bash of macOS calls an empty list unset.
  for command in ${cleanup[@]+"${cleanup[@]}"}; do eval "$command" >/dev/null 2>&1 || true; done
  rm -rf "$tmp"
}
trap finish EXIT
fail() { echo "try-programs: $*" >&2; exit 1; }

case "$(uname -sm)" in
  "Linux x86_64") target=x86_64-unknown-linux-musl ;;
  "Linux aarch64") target=aarch64-unknown-linux-musl ;;
  "Darwin arm64") target=aarch64-apple-darwin ;;
  "Darwin x86_64") target=x86_64-apple-darwin ;;
  *) fail "nothing is built for this machine" ;;
esac

unpack() { # crate -> its directory in $tmp
  tar -xzf "$built/release/$1"-[0-9]*-"$target.tar.gz" -C "$tmp"
  mv "$tmp/$1"-[0-9]*-"$target" "$tmp/$1"
  for file in LICENSE-MIT LICENSE-APACHE LICENSES-crates.txt LICENSES-rust-library.html README.md; do
    [ -s "$tmp/$1/$file" ] || fail "the archive of $1 has no $file"
  done
  if [ "$1" = scitt-server ]; then
    [ -s "$tmp/$1/systemd/scitt-server.service" ] || fail "the archive has no systemd unit"
  fi
  jq -e --arg name "$1" '.metadata.component.name == $name and (.components | length > 10)' \
    "$built/release/$1"-[0-9]*-"$target.cdx.json" >/dev/null || fail "the SBOM of $1 is wrong"
  "$tmp/$1/$1" --version
  if [ "$(uname -s)" = Darwin ]; then
    # Nothing of Homebrew, which another machine does not have.
    if otool -L "$tmp/$1/$1" | tail -n +2 | grep -vE '^[[:space:]]+(/usr/lib|/System/Library)/'; then
      fail "$1 needs a library that is not part of macOS"
    fi
    vtool -show-build "$tmp/$1/$1" | grep -qE '(minos|version) 11\.0$' || fail "$1 is not for macOS 11"
    return
  fi
  if readelf --program-headers "$tmp/$1/$1" | grep INTERP; then
    fail "$1 is not static"
  fi
  # Its address in memory changes with each start.
  readelf --file-header "$tmp/$1/$1" | grep -q "Type: *DYN" || fail "$1 is not position-independent"
}

client() { "$tmp/scitt-client/scitt-client" "$@"; }

# An issuer's key and a signed statement in $tmp.
make_statement() {
  echo "a file" > "$tmp/release.txt"
  client keygen --out "$tmp/issuer.pem" >/dev/null
  client sign --key "$tmp/issuer.pem" --issuer https://issuer.example \
    --subject urn:example:release:1 --out "$tmp/release.statement" "$tmp/release.txt" >/dev/null
}

make_certificate() { # names with commas, key, certificate
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=${1%%,*}" -addext "subjectAltName=DNS:${1//,/,DNS:}" \
    -addext basicConstraints=critical,CA:FALSE -keyout "$2" -out "$3" 2>/dev/null
}

register() { # URL, public key of the service, more options
  local url="$1" key="$2"
  shift 2
  client register --url "$url" --service-key "$key" "$@" \
    --out "$tmp/release.receipt" "$tmp/release.statement" >/dev/null
  client verify --statement "$tmp/release.statement" --issuer-key "$tmp/issuer.pem.pub" \
    --file "$tmp/release.txt" --receipt "$tmp/release.receipt" --service-key "$key" > "$tmp/verified"
  jq -e '.proven | tostring | contains("registered")' "$tmp/verified" >/dev/null || fail "the receipt proves nothing"
}

has_entries() { # the output of `scitt-server verify`
  grep -E '^ok: .*, 3 entries$' <<<"$1" || fail "wrong log: $1"
}

wait_for() { # seconds, then a command that has to succeed within them
  local left="$1"
  shift
  until "$@" >/dev/null 2>&1; do
    left=$((left - 1))
    [ "$left" -gt 0 ] || fail "waited in vain for: $*"
    sleep 1
  done
}

archives() {
  unpack scitt-client
  make_statement
  unpack scitt-server
  local server="$tmp/scitt-server/scitt-server" log="$tmp/log"
  make_certificate localhost "$tmp/key.pem" "$tmp/cert.pem"
  "$server" init --data "$log" --url https://localhost:18080 \
    --issuer https://issuer.example "$tmp/issuer.pem.pub" >/dev/null
  "$server" serve --data "$log" --listen 127.0.0.1:18080 --metrics 127.0.0.1:19090 \
    --tls-cert "$tmp/cert.pem" --tls-key "$tmp/key.pem" &
  cleanup+=("kill $!")
  wait_for 20 curl --fail --silent http://127.0.0.1:19090/metrics
  register https://localhost:18080 "$log/receipt-public-key.pem" --ca "$tmp/cert.pem"
  kill "$!"
  wait "$!" || fail "the server did not end well"
  has_entries "$("$server" verify --data "$log")"
}

client_alone() {
  unpack scitt-client
  make_statement
  local verify=(verify --statement "$tmp/release.statement" --issuer-key "$tmp/issuer.pem.pub" --file "$tmp/release.txt")
  client "${verify[@]}" | jq -e '.proven | tostring | contains("issuer-signature") and contains("file")' >/dev/null ||
    fail "the statement does not verify"
  echo "another file" > "$tmp/release.txt"
  if client "${verify[@]}" >/dev/null 2>&1; then fail "another file was accepted"; fi
}

publish() { HOME="$tmp/user" scripts/publish-image.sh "$@"; }

# The image as `docker run` gets it from a registry, with the digest that a
# release publishes.
image() {
  unpack scitt-client
  make_statement
  local repository=localhost:15000/scitt-server name="scitt-try-$$" digest image
  docker run --detach --rm --name "$name-registry" --publish 127.0.0.1:15000:5000 \
    registry@sha256:5632e29d4a6e320ed59c1a137df0eb5180f5902d27f737f7ff0e337b5c4efa04 >/dev/null
  cleanup+=("docker rm --force $name-registry")
  wait_for 20 curl --fail --silent http://localhost:15000/v2/
  # skopeo speaks plain HTTP only to a registry that its configuration names.
  mkdir -p "$tmp/user/.config/containers"
  printf '[[registry]]\nlocation = "localhost:15000"\ninsecure = true\n' > "$tmp/user/.config/containers/registries.conf"
  digest="$(publish push "$built/image.tar" "$repository")"
  # Twice, because a release may be run again.
  publish tag "$repository" "$digest" 1.2.3
  publish tag "$repository" "$digest" 1.2.3
  if publish tag "$repository" "sha256:$(printf '0%.0s' {1..64})" 1.2.3; then
    fail "a published version got another image"
  fi
  image="$repository:1.2.3"
  docker pull --quiet "$image" >/dev/null
  cleanup+=("docker image rm $image")
  docker image inspect "$image" --format '{{json .RepoDigests}}' | grep -F "$digest" || fail "another digest was pulled"

  # What is in it.
  [ "$(docker image inspect "$image" --format '{{.Config.User}}')" = 65532:65532 ] || fail "wrong user"
  docker create --name "$name-files" "$image" >/dev/null
  cleanup+=("docker rm --force --volumes $name-files")
  docker export "$name-files" | tar -tv > "$tmp/files"
  if awk '{print $6}' "$tmp/files" | grep -E '/(sh|bash|busybox|apk|apt|dpkg)$'; then fail "a shell or a package manager is in the image"; fi
  if grep -E '^-.{2}s|^-.{5}s' "$tmp/files"; then fail "a setuid program is in the image"; fi
  awk '/^-/ && $6 ~ /bin\// {print $6}' "$tmp/files" | sort > "$tmp/programs"
  diff - "$tmp/programs" <<<$'usr/local/bin/scitt-health\nusr/local/bin/scitt-server' || fail "other programs are in the image"

  # As the README says: a directory of the user, and nothing else to write to.
  local confined=(--read-only --cap-drop ALL --security-opt no-new-privileges)
  local mine=("${confined[@]}" --user "$(id -u):$(id -g)" --volume "$tmp/data:/var/lib/scitt-server")
  mkdir "$tmp/data" "$tmp/tls"
  make_certificate localhost "$tmp/tls/key.pem" "$tmp/tls/cert.pem"
  docker run --rm "${mine[@]}" --volume "$tmp/issuer.pem.pub:/issuer.pub:ro" "$image" \
    init --data log --url https://localhost:18443 --issuer https://issuer.example /issuer.pub >/dev/null
  mv "$tmp/data/log/operator-key.pem" "$tmp"
  docker run --detach --name "$name-log" "${mine[@]}" --volume "$tmp/tls:/tls:ro" \
    --publish 127.0.0.1:18443:8443 "$image" serve --data log --listen 0.0.0.0:8443 \
    --tls-cert /tls/cert.pem --tls-key /tls/key.pem --metrics 127.0.0.1:9090 >/dev/null
  cleanup+=("docker rm --force $name-log")
  wait_for 30 healthy "$name-log"
  docker kill --signal HUP "$name-log" >/dev/null
  register https://localhost:18443 "$tmp/data/log/receipt-public-key.pem" --ca "$tmp/tls/cert.pem"
  docker stop "$name-log" >/dev/null
  [ "$(docker inspect "$name-log" --format '{{.State.ExitCode}}')" = 0 ] || fail "the container did not end well"
  has_entries "$(docker run --rm "${mine[@]}" "$image" verify --data log)"

  # Named volumes and the user of the image, with plain HTTP. Without --metrics the
  # health check fails.
  cleanup+=("docker rm --force $name-plain; docker volume rm $name-data $name-anchor")
  local named=("${confined[@]}" --volume "$name-data:/var/lib/scitt-server" --volume "$name-anchor:/var/lib/scitt-anchor")
  docker run --rm "${named[@]}" --volume "$tmp/issuer.pem.pub:/issuer.pub:ro" "$image" \
    init --data log --anchor /var/lib/scitt-anchor/log.anchor --url http://127.0.0.1:8080 --allow-http \
    --issuer https://issuer.example /issuer.pub >/dev/null
  docker run --detach --name "$name-plain" "${named[@]}" --publish 127.0.0.1:18081:8443 "$image" \
    serve --data log --listen 0.0.0.0:8443 --insecure-plain-http-on-network --metrics 127.0.0.1:9090 >/dev/null
  wait_for 30 healthy "$name-plain"
  curl --fail --silent http://127.0.0.1:18081/tlog/1/checkpoint >/dev/null || fail "no checkpoint over plain HTTP"
  docker rm --force "$name-plain" >/dev/null
  docker run --rm "${named[@]}" "$image" witness init --data witness --name witness.example/w1 >/dev/null
  if docker run --rm "${confined[@]}" --entrypoint /usr/local/bin/scitt-health "$image"; then
    fail "the health check passes without a service"
  fi
}

healthy() { [ "$(docker inspect "$1" --format '{{.State.Health.Status}}')" = healthy ]; }

signs_for_the_log() {
  curl --fail --silent http://127.0.0.1:9091/metrics | grep -E '^scitt_witness_not_signing\{.*reason="no-answer"\} 0$'
}

# The steps of https://scitt-server.com/docs/systemd/ with the units of the
# archive, and a witness that signs for that log.
systemd() {
  unpack scitt-server
  unpack scitt-client
  make_statement
  sudo install -m 0755 "$tmp/scitt-server/scitt-server" /usr/local/bin/scitt-server
  sudo install -m 0644 "$tmp"/scitt-server/systemd/*.service /etc/systemd/system/
  echo "127.0.0.1 log.example.com witness.example.com" | sudo tee -a /etc/hosts >/dev/null
  local user
  for user in scitt:scitt-server scitt-witness:scitt-witness; do
    sudo useradd --system --user-group --no-create-home --home-dir "/var/lib/${user#*:}" \
      --shell /usr/sbin/nologin "${user%:*}"
    sudo install -d -m 0700 -o "${user%:*}" -g "${user%:*}" "/var/lib/${user#*:}"
    sudo install -d -m 0755 "/etc/${user#*:}"
  done
  sudo install -d -m 0700 -o scitt -g scitt /srv/scitt-anchor
  make_certificate log.example.com,witness.example.com "$tmp/tls-key.pem" "$tmp/cert.pem"
  for user in scitt:scitt-server scitt-witness:scitt-witness; do
    sudo install -m 0644 "$tmp/cert.pem" "/etc/${user#*:}/cert.pem"
    sudo install -m 0400 -o "${user%:*}" -g "${user%:*}" "$tmp/tls-key.pem" "/etc/${user#*:}/tls-key.pem"
  done
  # The witness trusts the authorities of the system.
  sudo install -m 0644 "$tmp/cert.pem" /usr/local/share/ca-certificates/scitt-try.crt
  sudo update-ca-certificates >/dev/null

  sudo install -m 0644 "$tmp/issuer.pem.pub" /etc/scitt-server/issuer.pub
  sudo -u scitt /usr/local/bin/scitt-server init --data /var/lib/scitt-server/log \
    --anchor /srv/scitt-anchor/log.anchor --url https://log.example.com \
    --issuer https://issuer.example /etc/scitt-server/issuer.pub >/dev/null
  sudo install -m 0644 /var/lib/scitt-server/log/receipt-public-key.pem "$tmp/service.pem"
  sudo -u scitt-witness /usr/local/bin/scitt-server witness init \
    --data /var/lib/scitt-witness/state --name witness.example/w1 >/dev/null
  echo "log $(sudo head -n 1 /var/lib/scitt-server/log/checkpoint-public-keys.txt) https://log.example.com/tlog/1" |
    sudo tee /etc/scitt-witness/logs >/dev/null
  # Both are on this one machine, and some runners of GitHub have a proxy of their own
  # at 127.0.0.2:443, so neither can have port 443 of every address.
  local unit address
  for unit in scitt-server scitt-witness; do
    [ "$unit" = scitt-server ] && address=127.0.0.1:443 || address=127.0.0.1:8443
    sudo install -d "/etc/systemd/system/$unit.service.d"
    sed -n '/^ExecStart=/,/[^\\]$/p' "$tmp/scitt-server/systemd/$unit.service" |
      sed "s/0\.0\.0\.0:443/$address/; 1i [Service]\nExecStart=" |
      sudo tee "/etc/systemd/system/$unit.service.d/address.conf" >/dev/null
  done
  sudo systemctl daemon-reload
  for unit in scitt-server scitt-witness; do
    systemd-analyze verify "/etc/systemd/system/$unit.service" 2>&1 | tee "$tmp/verify"
    if grep "$unit" "$tmp/verify"; then fail "systemd-analyze verify complains about $unit"; fi
    if ! sudo systemctl start "$unit"; then
      systemctl status --no-pager --full "$unit" || true
      sudo journalctl -u "$unit" --no-pager | tail -n 40
      sudo ss --all --numeric --processes --tcp
      fail "$unit does not start"
    fi
    # The witness is ready when it has asked the log, which has to run by then.
    wait_for 20 curl --fail --silent "http://127.0.0.1:$([ "$unit" = scitt-server ] && echo 9090 || echo 9091)/metrics"
    systemd-analyze security --no-pager --threshold=15 "$unit" | tail -n 1
    sudo journalctl -u "$unit" --no-pager -o cat | tail -n 30
  done
  register https://log.example.com "$tmp/service.pem" --ca "$tmp/cert.pem"
  sudo systemctl reload scitt-server scitt-witness
  sudo systemctl restart scitt-server
  wait_for 20 curl --fail --silent http://127.0.0.1:9090/metrics
  has_entries "$(sudo -u scitt /usr/local/bin/scitt-server verify --data /var/lib/scitt-server/log)"
  # The witness has read the checkpoint of the log, by name, over TLS with ML-KEM.
  wait_for 90 signs_for_the_log
  systemctl is-active scitt-server scitt-witness
}

case "${1:-}" in
  archives | image | systemd) "$1" ;;
  client) client_alone ;;
  *) echo "usage: scripts/try-programs.sh archives | client | image | systemd" >&2; exit 2 ;;
esac
echo "try-programs: $1: ok"
