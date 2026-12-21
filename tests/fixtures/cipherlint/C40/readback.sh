# SPDX-License-Identifier: Apache-2.0
# Offline transport used only by the workflow regression. No GitHub credentials.
set -euo pipefail
git() {
  test "$1" = ls-remote || exit 90
  printf '%s\trefs/heads/main\n' "$GITHUB_SHA"
  if test -f "$RUNNER_TEMP/public"; then
    printf '%s\trefs/tags/%s\n' "$CANDIDATE" "$TAG"
  fi
}
gh() {
  local root="$RUNNER_TEMP"
  if test "$1 $2" = 'release create'; then
    test ! -f "$root/created" || exit 91
    touch "$root/created"
    echo create >> "$root/writes"
    return
  fi
  test "$1 $2" = 'api --method' || exit 92
  case "$3 $4" in
    'GET -H')
      local id="${6##*/}"
      local name
      name=$(jq -er --argjson id "$id" '.[0].assets[] | select(.id==$id) | .name' "$root/draft.json")
      cat "$root/c40-assets/$name"
      if test "$SCENARIO" = corrupt; then printf 'extra'; fi
      if test "$SCENARIO" = replace; then touch "$root/replaced"; fi
      ;;
    "GET repos/$GITHUB_REPOSITORY/releases")
      if test -f "$root/public"; then cat "$root/published.json"
      elif test -f "$root/replaced"; then jq '.[0].id=43' "$root/draft.json"
      elif test -f "$root/created"; then cat "$root/draft.json"
      else echo '[]'; fi
      ;;
    "PATCH repos/$GITHUB_REPOSITORY/releases/42")
      test "$5 $6 $7 $8" = '-F draft=false -f make_latest=true' || exit 93
      test ! -f "$root/public" || exit 94
      echo publish >> "$root/writes"
      touch "$root/public"
      jq '.[0]' "$root/published.json"
      ;;
    *) exit 95 ;;
  esac
}
