#!/usr/bin/env bash
# Runs ON idp-fr-par-1, read from stdin by `bash -s` (deploy-idp.yaml). The
# workflow sends three assignments first, each quoted with printf %q:
#   VERSION     latest or vX.Y.Z, already checked by idp-deploy-version.sh
#   GHCR_USER   the GitHub actor
#   GHCR_TOKEN  the job's GITHUB_TOKEN
# So no value is ever part of a command line, here or on the runner.
set -euo pipefail

# bash -s reads this script from stdin while it runs: the whole body is one
# function, parsed before any of it runs, and called with stdin from
# /dev/null, so no command in it can read (and cut short) the rest.
main() {
  if ! [[ "${VERSION:-}" =~ ^(latest|v[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    echo "::error::refusing version" >&2
    exit 1
  fi
  IMAGE="ghcr.io/privasys/idp:${VERSION}"
  echo "Pulling $IMAGE..."
  # printf is a shell builtin: the token reaches docker on stdin only.
  printf '%s' "$GHCR_TOKEN" | sudo docker login ghcr.io -u "$GHCR_USER" --password-stdin
  unset GHCR_TOKEN
  sudo docker pull "$IMAGE"

  # Build the env set from two layers so a value can never be silently dropped
  # and stay dropped:
  #   1. BASE = the currently-running container's env, which keeps a key set
  #      only on the container.
  #   2. OVERLAY = /etc/privasys/idp.env, the on-disk secrets (OAuth client
  #      IDs/secrets, mail config), so a value rotated in the file takes effect
  #      on this deploy, and a key lost from the container comes back.
  # Each key is written once, with its last value: docker keeps every line it is
  # given, so carrying the container's env forward would otherwise add copies on
  # every deploy.
  # A key is removed by deleting it from the file AND the running container's
  # env; the warning below names the keys only the container holds, which would
  # not survive losing the container.
  ENV_KEYS='^(IDP_|VAULT_TOKEN=|GOOGLE_|GITHUB_|MICROSOFT_|LINKEDIN_|AZURE_)'
  ENV_FILE=$(mktemp)
  ENV_LAYERS=$(mktemp)
  ENV_ONFILE=$(mktemp)
  if sudo docker inspect idp >/dev/null 2>&1; then
    sudo docker inspect idp --format \
      '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
      | grep -E "$ENV_KEYS" >> "$ENV_LAYERS" || true
  fi
  if sudo test -r /etc/privasys/idp.env; then
    # idp.env may have shell-style quoting; strip surrounding double quotes
    # from values so docker --env-file accepts them.
    sudo sed -E 's/^([A-Z_]+)="(.*)"$/\1=\2/' /etc/privasys/idp.env \
      | grep -E "$ENV_KEYS" > "$ENV_ONFILE" || true
    cat "$ENV_ONFILE" >> "$ENV_LAYERS"
  fi
  awk -F= '{ if (!($1 in seen)) { seen[$1] = 1; order[++n] = $1 } value[$1] = $0 } END { for (i = 1; i <= n; i++) print value[order[i]] }' \
    "$ENV_LAYERS" > "$ENV_FILE"
  ENV_FILEKEYS=$(mktemp)
  cut -d= -f1 "$ENV_ONFILE" > "$ENV_FILEKEYS"
  ONLY_CONTAINER=$(cut -d= -f1 "$ENV_FILE" | grep -vxE 'IDP_PORT' \
    | grep -vxFf "$ENV_FILEKEYS" | paste -sd' ' - || true)
  if [ -n "$ONLY_CONTAINER" ]; then
    echo "::warning::Only in the running container, not in /etc/privasys/idp.env: $ONLY_CONTAINER"
  fi
  echo "Prepared $(wc -l < "$ENV_FILE") env vars (running container + idp.env, one line per key)."
  rm -f "$ENV_LAYERS" "$ENV_ONFILE" "$ENV_FILEKEYS"

  # A new admin token would break the control planes and every other admin
  # client, so refuse to deploy without one, before anything stops.
  if ! grep -q '^IDP_ADMIN_TOKEN=.' "$ENV_FILE"; then
    rm -f "$ENV_FILE"
    echo '::error::IDP_ADMIN_TOKEN is in neither /etc/privasys/idp.env nor the running container.'
    exit 1
  fi

  echo 'Stopping previous container (if any)...'
  sudo docker stop idp 2>/dev/null || true
  sudo docker rm   idp 2>/dev/null || true

  echo 'Starting new container...'
  sudo docker run -d \
    --name idp \
    --restart unless-stopped \
    --log-opt max-size=20m --log-opt max-file=5 \
    -p 127.0.0.1:8091:8091 \
    --env-file "$ENV_FILE" \
    -e IDP_PORT=8091 \
    -v idp-data:/data \
    "$IMAGE"

  rm -f "$ENV_FILE"

  # Drop the local docker login credentials.
  sudo docker logout ghcr.io >/dev/null 2>&1 || true
}

main "$@" < /dev/null
