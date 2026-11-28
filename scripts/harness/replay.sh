#!/usr/bin/env bash
# Replays one harness story and prints the engine's report and the oracle's verdict:
#   replay.sh regtest 'DustAttack,SpendDust'    on a throwaway regtest node
#   replay.sh memory 'DustAttack,SpendDust'     in memory
# The same command the failure report prints under each failure's Replay heading.
set -eu
DIR="$(dirname "$(readlink -f "$0")")"
REPO="$(cd "$DIR/../.." && pwd)"
tier="${1:?tier: regtest or memory}"
story="${2:?story: pieces separated by commas}"
case "$tier" in
  regtest) test=replay_story_on_regtest ;;
  memory) test=replay_story_from_env ;;
  *) echo "unknown tier $tier" >&2; exit 2 ;;
esac
STEALTH_STORY="$story" cargo test --manifest-path "$REPO/Cargo.toml" -p stealth-engine \
  --test harness "$test" -- --ignored --nocapture
