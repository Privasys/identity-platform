#!/usr/bin/env bash
# Tests idp-deploy-version.sh: good versions pass, anything else is refused.
set -uo pipefail
here=$(dirname "$0")
fail=0
expect() { # want event input branch
  local got
  got=$(EVENT_NAME="$2" INPUT_VERSION="$3" HEAD_BRANCH="$4" bash "$here/idp-deploy-version.sh" 2>/dev/null) || got=REFUSED
  if [ "$got" != "$1" ]; then echo "FAIL: [$2|$3|$4] gave [$got], want [$1]"; fail=1; fi
}
expect v0.3.156  workflow_dispatch v0.3.156 ''
expect latest    workflow_dispatch latest ''
expect v0.3.156  workflow_run '' idp-v0.3.156
expect REFUSED   workflow_dispatch "v1'; curl evil|sh; '" ''
expect REFUSED   workflow_dispatch 'v1.2.3$(id)' ''
expect REFUSED   workflow_dispatch 'v1.2.3
whoami' ''
expect REFUSED   workflow_dispatch '' ''
expect REFUSED   workflow_run '' "idp-v1.2.3';id;'"
expect REFUSED   workflow_run '' 'main'
expect REFUSED   workflow_run '' 'idp-'
[ $fail = 0 ] && echo "idp-deploy-version: all checks passed"
exit $fail
