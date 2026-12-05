#!/bin/sh
# Rolls this checkout out to relay.girafana.app: copies the source to the server, rebuilds and
# restarts the container, then checks that it answers. The server's own deploy/.env.relay,
# secrets/ and data volume are left alone.
set -eu
cd "$(dirname "$0")/.."
# RELAY_HOST (user@server) and optionally RELAY_SSH come from the environment or from
# deploy/deploy.local, which git ignores.
[ -f deploy/deploy.local ] && . deploy/deploy.local
HOST="${RELAY_HOST:?set RELAY_HOST to user@server, or put it in deploy/deploy.local}"
SSH="${RELAY_SSH:-ssh}"
DIR=/opt/girafana-relay

rsync -az --no-owner --no-group --delete -e "$SSH" \
  --exclude /.git --exclude /data --exclude /secrets --exclude /deploy/.env.relay --exclude /deploy/deploy.local \
  --exclude '*.p8' --exclude /girafana-relay \
  ./ "$HOST:$DIR/"
$SSH "$HOST" "cd $DIR && docker compose -f deploy/compose.yml up -d --build --wait"
curl -fsS --max-time 10 https://relay.girafana.app/healthz && echo
