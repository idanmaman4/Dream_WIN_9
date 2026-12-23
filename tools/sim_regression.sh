#!/bin/sh
# tools/sim_regression.sh OUTDIR "scenario name [clean|restricted|-] [module]" ...   (JOBS=3 at once, about 40 s each; more overloads a laptop and distorts the timing)
D=$(cd "$(dirname "$0")" && pwd); T=$1; mkdir -p "$T"; T=$(cd "$T" && pwd); shift; cd "$D/.." || exit 1; export D T
printf '%s\n' "$@" | xargs -P ${JOBS:-3} -L 1 sh -c 'python3 "$D/sim_run.py" "$1" "${4:-defender_agent}" 24 "$T/$2" $3 > "$T/$2.out" 2>&1' x
python3 "$D/sim_summary.py" "$T"
