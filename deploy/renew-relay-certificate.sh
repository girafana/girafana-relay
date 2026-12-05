#!/bin/sh
# Install in /etc/letsencrypt/renewal-hooks/deploy/ so a renewed certificate goes live.
set -eu
case "${RENEWED_LINEAGE:-}" in
  /etc/letsencrypt/live/relay.girafana.app)
    /usr/sbin/nginx -t
    /usr/bin/systemctl reload nginx
    ;;
esac
