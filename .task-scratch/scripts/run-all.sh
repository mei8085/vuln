#!/usr/bin/env bash
# Run the built govulncheck over all repro apps in text/traces/json/sarif.
set -u
SC=/srv/fb2/mei8085/0666-vuln-11-343ae663/.task-scratch
ROOT=/srv/fb2/mei8085/0666-vuln-11-343ae663
export PATH=/srv/fb2/toolchains/go1.26.11/bin:$PATH
export GOPROXY=file://$SC/proxy,https://proxy.golang.org
export GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off
GCV=$SC/govulncheck
DB=file://$SC/repro/db
mkdir -p $SC/out
for app in app-direct-init app-transitive app-varinit app-normal-call; do
  name=${app#app-}
  APP=$SC/repro/$app
  for fmt in text traces json sarif pkg; do
    out=$SC/out/${name}.${fmt}.out
    case $fmt in
      text)   $GCV -db "$DB" -C "$APP" ./... > "$out" 2>&1 ;;
      traces) $GCV -db "$DB" -show traces -C "$APP" ./... > "$out" 2>&1 ;;
      json)   $GCV -db "$DB" -format json -C "$APP" ./... > "$out" 2>&1 ;;
      sarif)  $GCV -db "$DB" -format sarif -C "$APP" ./... > "$out" 2>&1 ;;
      pkg)    $GCV -db "$DB" -scan package -C "$APP" ./... > "$out" 2>&1 ;;
    esac
    rc=$?
    echo "$app $fmt rc=$rc bytes=$(wc -c < "$out")"
  done
done
