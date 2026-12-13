#!/usr/bin/env bash
# The IdP image version to deploy, from the workflow's event, printed on
# stdout. Every value arrives through the environment, never interpolated into
# a script, and only "latest" or vMAJOR.MINOR.PATCH is let through.
#   EVENT_NAME     workflow_dispatch or workflow_run
#   INPUT_VERSION  the dispatch input
#   HEAD_BRANCH    the upstream build's tag (idp-vX.Y.Z)
set -euo pipefail
if [ "${EVENT_NAME:-}" = "workflow_dispatch" ]; then
  VERSION="${INPUT_VERSION:-}"
else
  # Build & Push IdP runs on idp-v* tags and publishes ghcr.io/privasys/idp:vX.Y.Z.
  case "${HEAD_BRANCH:-}" in
    idp-v*) VERSION="${HEAD_BRANCH#idp-}" ;;
    *) echo "::error::the upstream run is not an idp-v* tag" >&2; exit 1 ;;
  esac
fi
# A whole-string match: a newline in the value cannot pass.
if ! [[ "$VERSION" =~ ^(latest|v[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  echo "::error::version must be latest or vMAJOR.MINOR.PATCH" >&2
  exit 1
fi
printf '%s\n' "$VERSION"
