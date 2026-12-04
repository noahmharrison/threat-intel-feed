#!/usr/bin/env bash
# Keeps the bot's database between GitHub Actions runs.
#
# A runner starts empty every time, so the database (which records what has
# already been posted) is stored, compressed, as the only file on a branch
# called "state". Each save replaces that branch with a single fresh commit,
# so the repository's history does not grow.
#
#   scripts/ci_state.sh restore    fetch the database, if a saved one exists
#   scripts/ci_state.sh save       store the current database
#
# A save is skipped when the database has not changed since the last restore
# or save in this run, and a rejected push is retried a few times: GitHub can
# refuse a second update to the same branch that arrives seconds after the first.
set -euo pipefail

BRANCH="${STATE_BRANCH:-state}"
DB="${DB_PATH:-data/threatintel.db}"
NAME="threatintel.db.gz"
MARKER="$(dirname "$DB")/.state_saved_sha256"
ATTEMPTS=4

checksum() { sha256sum "$DB" | cut -d' ' -f1; }

case "${1:-}" in
  restore)
    mkdir -p "$(dirname "$DB")"
    if git fetch --quiet --depth=1 origin "$BRANCH" 2>/dev/null; then
      git show "FETCH_HEAD:$NAME" | gunzip > "$DB"
      checksum > "$MARKER"
      echo "State restored: $(du -h "$DB" | cut -f1)"
    else
      echo "No saved state yet (first run): starting with an empty database."
    fi
    ;;
  save)
    if [ ! -s "$DB" ]; then
      echo "No database to save."
      exit 0
    fi
    current="$(checksum)"
    if [ -f "$MARKER" ] && [ "$(cat "$MARKER")" = "$current" ]; then
      echo "Database unchanged since it was last saved: nothing to do."
      exit 0
    fi
    tmp="$(mktemp)"
    gzip -c "$DB" > "$tmp"
    blob="$(git hash-object -w "$tmp")"
    rm -f "$tmp"
    tree="$(printf '100644 blob %s\t%s\n' "$blob" "$NAME" | git mktree)"
    commit="$(
      GIT_AUTHOR_NAME="threat-intel-feed" GIT_AUTHOR_EMAIL="actions@users.noreply.github.com" \
      GIT_COMMITTER_NAME="threat-intel-feed" GIT_COMMITTER_EMAIL="actions@users.noreply.github.com" \
      git commit-tree "$tree" -m "state $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    )"
    attempt=1
    until git push --quiet --force origin "$commit:refs/heads/$BRANCH"; do
      if [ "$attempt" -ge "$ATTEMPTS" ]; then
        echo "::error::Could not save the database after $ATTEMPTS attempts."
        exit 1
      fi
      wait_seconds=$((attempt * 10))
      echo "Save was rejected (attempt $attempt of $ATTEMPTS); trying again in ${wait_seconds}s."
      sleep "$wait_seconds"
      attempt=$((attempt + 1))
    done
    echo "$current" > "$MARKER"
    echo "State saved to branch '$BRANCH'."
    ;;
  *)
    echo "usage: $0 restore|save" >&2
    exit 2
    ;;
esac
