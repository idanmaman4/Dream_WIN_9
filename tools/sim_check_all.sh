#!/bin/sh
# Compares the simulator with every official scorecard of a defended real run: sh tools/sim_check_all.sh     (about 1 minute, no baseline, folders chk_* are removed again)
cd "$(dirname "$0")/.."
for d in raw_data/real_attack_*; do for c in $d/*_scorecard.json; do [ -e "$c" ] || continue; n=$(basename $c _scorecard.json); case $n in open*) continue;; esac
  s=chk_$n; python3 tools/real_attack_to_sim.py $d $s $n --nobase >/dev/null 2>&1 && python3 tools/sim_check.py $s $n | awk -v n=$n '/^  score /{printf "%-10s official %5.1f simulator %5.1f", n, $2, $3} /^  outcome/{printf "  %s / %s\n", $2, $3}' || echo "$n failed"
  rm -rf attack_holdout/$s; done; done
