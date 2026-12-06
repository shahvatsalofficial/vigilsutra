#!/usr/bin/env bash
# Posts the file given as $1 as ONE pull request comment and edits it in place on every later run.
# Needs: GH_TOKEN, GITHUB_REPOSITORY, PR_NUMBER and the gh command. Never fails the job: when the token
# cannot write (a pull request from a fork gets a read-only one) the text goes to the job summary.
set -u
file="${1:-}"
marker='<!-- vigilsutra-pr-comment -->'
if [ -z "$file" ] || [ ! -s "$file" ] || ! grep -qF "$marker" "$file"; then
  echo "VigilSutra: no comment text to post."
  exit 0
fi
# GitHub accepts 65,536 characters; stay well below.
body="$(head -c 60000 "$file")"
fallback() {
  echo "::notice::VigilSutra could not write the pull request comment ($1); the text is in the job summary."
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    cat "$file" >>"$GITHUB_STEP_SUMMARY"
  fi
  exit 0
}
if [ -z "${PR_NUMBER:-}" ] || [ -z "${GITHUB_REPOSITORY:-}" ]; then
  fallback "no pull request number"
fi
ids="$(gh api "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" --paginate --jq '.[] | select(.user.type == "Bot" and (.body | contains("'"$marker"'"))) | .id')" || fallback "reading comments failed"
id="$(printf '%s\n' "$ids" | head -n 1)"
if [ -n "$id" ]; then
  gh api --method PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$id" -f body="$body" >/dev/null || fallback "editing failed"
  echo "VigilSutra: updated comment $id."
else
  gh api --method POST "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" -f body="$body" >/dev/null || fallback "posting failed"
  echo "VigilSutra: posted a new comment."
fi
