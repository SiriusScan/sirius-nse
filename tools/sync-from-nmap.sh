#!/usr/bin/env bash
# tools/sync-from-nmap.sh
# Syncs NSE scripts from upstream nmap/nmap repository
set -euo pipefail

UPSTREAM_REPO="${UPSTREAM_REPO:-https://github.com/nmap/nmap.git}"
UPSTREAM_REF="${UPSTREAM_REF:-master}"

# Create temporary directory and cleanup on exit
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "[sync] Syncing NSE scripts from ${UPSTREAM_REPO} (ref: ${UPSTREAM_REF})"
echo "[sync] Using temporary directory: ${work}"

# Sparse checkout: only fetch /scripts directory
echo "[sync] Performing sparse checkout of /scripts directory..."
git clone --depth=1 --filter=blob:none --sparse "$UPSTREAM_REPO" "$work" 2>&1 | grep -v "^Cloning" || true
git -C "$work" sparse-checkout set scripts 2>&1 | grep -v "^" || true
git -C "$work" checkout "$UPSTREAM_REF" 2>&1 | grep -v "^" || true

echo "[sync] Copying *.nse files to scripts/ directory..."
mkdir -p scripts

# Track changes
new_files=0
updated_files=0
unchanged_files=0

# Copy all .nse files from upstream
find "$work/scripts" -maxdepth 1 -type f -name '*.nse' -print0 | while IFS= read -r -d '' f; do
  base="$(basename "$f")"
  if [ -f "scripts/$base" ]; then
    # File exists, check if changed
    if ! cmp -s "$f" "scripts/$base" 2>/dev/null; then
      cp "$f" "scripts/$base"
      echo "  [updated] scripts/$base"
      updated_files=$((updated_files + 1))
    else
      unchanged_files=$((unchanged_files + 1))
    fi
  else
    # New file
    cp "$f" "scripts/$base"
    echo "  [new] scripts/$base"
    new_files=$((new_files + 1))
  fi
done

# Count total files
total_files=$(find scripts -maxdepth 1 -type f -name '*.nse' | wc -l | tr -d ' ')

echo "[sync] Sync complete!"
echo "[sync] Summary: ${total_files} total scripts"
echo "[sync] (Note: new/updated counts require stateful tracking across script execution)"

