#!/bin/sh
# Runs a command when one of 2 places is free, so that parallel workers do not overload the computer:  sh tools/slot.sh python3 ...
D=/tmp/dreamwin_slots; mkdir -p $D; N=2
while :; do i=1; while [ $i -le $N ]; do L=$D/$i
  if mkdir $L 2>/dev/null; then echo $$ > $L/pid; trap 'rm -rf $L' EXIT; trap 'exit 130' INT TERM HUP; nice -n 15 "$@"; exit $?; fi
  P=$(cat $L/pid 2>/dev/null); if [ -n "$P" ] && ! kill -0 $P 2>/dev/null; then rm -rf $L; fi; i=$((i+1)); done; sleep 1; done
