# setup-go-lib/save's gate: says whether this job may write the cache, as save=true or save=false in
# GITHUB_OUTPUT, with the reason in the log and the job summary. It may when the run is main's
# schedule or dispatch, the workspace's checkout is the run's own commit, and the entry restored is
# not the key's own. Every value comes through env:
#
#   REF, EVENT     the run's ref and event
#   SHA            the run's commit, GITHUB_SHA
#   WORKSPACE      the folder whose checkout must be SHA, the job's workspace
#   SETUP_GO_LIB_KEY, SETUP_GO_LIB_HIT   what setup-go-lib restored
#
# A job dispatched on main that checks out a commit an input names builds that commit's code on
# main's ref: its HEAD is not SHA, and it saves nothing, so main's runs never read what another
# commit built.
set -u
if [ -z "${SETUP_GO_LIB_KEY:-}" ]; then
  echo "::error title=setup-go-lib/save::no setup-go-lib step ran in this job"
  exit 1
fi
save=false
why="$EVENT on $REF reads the cache only"
if [ "$REF" = refs/heads/main ] && { [ "$EVENT" = schedule ] || [ "$EVENT" = workflow_dispatch ]; }; then
  head=$(git -C "$WORKSPACE" rev-parse --verify -q HEAD 2>/dev/null || true)
  if [ "$head" != "$SHA" ]; then
    why="main's $EVENT checked out ${head:-no commit}, not its own $SHA, and saves nothing"
  elif [ "$SETUP_GO_LIB_HIT" = exact ]; then
    why="the cache has $SETUP_GO_LIB_KEY already"
  else
    save=true
    why="main's $EVENT writes $SETUP_GO_LIB_KEY"
  fi
fi
echo "save=$save" >> "$GITHUB_OUTPUT"
echo "setup-go-lib/save: $why"
echo "setup-go-lib/save: $why" >> "$GITHUB_STEP_SUMMARY"
echo "at=$(date +%s)" >> "$GITHUB_OUTPUT"
