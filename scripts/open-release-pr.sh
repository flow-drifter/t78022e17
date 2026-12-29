#!/bin/sh
# Commits the checkout's changes on a new branch and opens a pull request for main, from a release workflow.
#
#   scripts/open-release-pr.sh BRANCH TITLE < body     GH_TOKEN and GH_REPO: the workflow's
#
# A second try replaces the branch, and keeps the pull request if there is one.
#
# Pull requests opened with a workflow's token start no checks by themselves.
set -eu
cd "$(dirname "$0")/.."
branch=$1
title=$2
body=$(cat)
git switch --quiet --create "$branch"
git add --all
git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
	commit --quiet --message "$title"
# The token goes to git by its environment, so it is in no file and no command line.
# shellcheck disable=SC2016 # git's shell expands it
GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=credential.helper \
	GIT_CONFIG_VALUE_0='!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f' \
	git push --quiet --force "https://github.com/$GH_REPO.git" "HEAD:refs/heads/$branch"
[ -n "$(gh pr list --base main --head "$branch" --state open --json number --jq '.[].number')" ] ||
	gh pr create --base main --head "$branch" --title "$title" --body "$body"
