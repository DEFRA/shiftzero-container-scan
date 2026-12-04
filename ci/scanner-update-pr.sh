#!/usr/bin/env bash
set -euo pipefail

manifest="ci/$SCANNER-version.json"
version=$(jq -er '.version | strings | select(test("^[0-9]+\\.[0-9]+\\.[0-9]+$"))' <<< "$CANDIDATE")
branch="updates/$SCANNER-v$version"
existing=$(gh pr list --repo "$GITHUB_REPOSITORY" --head "$branch" --state all --json url --jq '.[].url')
if [[ -n "$existing" ]]; then
    printf 'An update PR already exists for %s %s.\n%s\n' "$SCANNER_LABEL" "$version" "$existing"
    exit 0
fi

gh auth setup-git --hostname "${GITHUB_SERVER_URL#https://}"
head=$(git ls-remote origin "refs/heads/$BASE_BRANCH")
[[ "$head" == "$GITHUB_SHA"$'\t'"refs/heads/$BASE_BRANCH" ]] || {
    printf '::error::The default branch moved during verification. Retry from its current commit.\n'
    exit 1
}

git config user.name "GitHub Actions scanner updater"
git config user.email '41898282+github-actions[bot]@users.noreply.github.com'
git switch -c "$branch"
jq --indent 2 . <<< "$CANDIDATE" > "$manifest"
git add "$manifest"
git commit -m "Update $SCANNER_LABEL to $version"
existing_branch=$(git ls-remote origin "refs/heads/$branch")
if [[ -n "$existing_branch" ]]; then
    git fetch --depth=2 origin "refs/heads/$branch"
    git diff --exit-code HEAD FETCH_HEAD
    [[ "$(git rev-parse FETCH_HEAD^)" == "$GITHUB_SHA" ]] || {
        printf '::error::The existing update branch has a different baseline.\n'
        exit 1
    }
else
    git push origin "HEAD:refs/heads/$branch"
fi

args=()
case "$DECISION" in
    unchanged) assessment='The findings and build decisions matched on both images.' ;;
    review_required) assessment='Build decisions matched. Review the changed findings in the comparison evidence.' ;;
    gate_changed)
        args+=(--draft)
        assessment='A build decision changed. The required check holds the update pending investigation.'
        ;;
    *) printf '::error::Verification did not produce a recognised result.\n'; exit 1 ;;
esac

body=$(mktemp)
trap 'rm -f "$body"' EXIT
printf 'Update ContainerScan to %s %s.\n\n%s\n\n[Download verification evidence](%s).\n' \
    "$SCANNER_LABEL" "$version" "$assessment" "$EVIDENCE_URL" > "$body"
gh pr create --repo "$GITHUB_REPOSITORY" --base "$BASE_BRANCH" --head "$branch" \
    --title "Update $SCANNER_LABEL to $version" --body-file "$body" "${args[@]}"
