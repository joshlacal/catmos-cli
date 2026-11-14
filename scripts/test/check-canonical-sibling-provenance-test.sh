#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
exact_sibling=$(cd "$repo_root/../catbird-mls" && pwd)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT

mkdir -p "$fixture/dec1-w2/catmos-cli" "$fixture/dec1-w0"
rsync -a --exclude target --exclude _trash --exclude .jj --exclude .git "$repo_root/" "$fixture/dec1-w2/catmos-cli/"
ln -s "$exact_sibling" "$fixture/dec1-w2/catbird-mls"
ln -s "$repo_root/../../dec1-w0/wave1-catbird-atproto" "$fixture/dec1-w0/wave1-catbird-atproto"
if [[ -d "$repo_root/../catbird-atproto" ]]; then
  ln -s "$repo_root/../catbird-atproto" "$fixture/dec1-w2/catbird-atproto"
fi
ln -s "$repo_root/../labyrinth" "$fixture/dec1-w2/labyrinth"

checked_sibling=$(cd "$fixture/dec1-w2/catbird-mls" && pwd)
(cd "$fixture/dec1-w2/catmos-cli" && scripts/check-canonical-sibling-provenance.sh)
metadata=$(cd "$fixture/dec1-w2/catmos-cli" && CMAKE_POLICY_VERSION_MINIMUM=3.5 cargo metadata --format-version 1 --locked)
resolved_manifest=$(jq -er '[.packages[] | select(.name == "catbird_mls") | .manifest_path] | if length == 1 then .[0] else error("expected one catbird_mls package") end' <<<"$metadata")
[[ "$resolved_manifest" == "$checked_sibling/Cargo.toml" ]]

if (cd "$fixture/dec1-w2/catmos-cli" && scripts/check-canonical-sibling-provenance.sh --sibling "$checked_sibling"); then
  printf 'expected sibling override to fail\n' >&2
  exit 1
fi
if (cd "$fixture/dec1-w2/catmos-cli" && scripts/check-canonical-sibling-provenance.sh --manifest /tmp/external-provenance.env); then
  printf 'expected external manifest override to fail\n' >&2
  exit 1
fi

mkdir -p "$fixture/dec1-w2/wrong"
rsync -a "$fixture/dec1-w2/catmos-cli/" "$fixture/dec1-w2/wrong/"
ln -s "$exact_sibling" "$fixture/dec1-w2/catbird-mls-alt"
sed 's#path = "../catbird-mls"#path = "../catbird-mls-alt"#' \
  "$fixture/dec1-w2/wrong/Cargo.toml" > "$fixture/dec1-w2/wrong/Cargo.toml.tmp"
mv "$fixture/dec1-w2/wrong/Cargo.toml.tmp" "$fixture/dec1-w2/wrong/Cargo.toml"
if (cd "$fixture/dec1-w2/wrong" && scripts/check-canonical-sibling-provenance.sh); then
  printf 'expected mismatched Cargo-resolved sibling to fail\n' >&2
  exit 1
fi

printf 'canonical sibling provenance guard test passed\n'
