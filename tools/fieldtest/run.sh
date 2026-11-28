#!/bin/bash
# run.sh NAME "ARGS tc01" "ARGS tc02" "ARGS tc03"   (empty ARGS = machine stays offline)
T=${T:-/home/claude/dcypher-tc-test}; NAME=$1; shift
mkdir -p $T/logs/$NAME
for n in 1 2 3; do
  A="$1"; shift
  [ "$A" = "-" ] && continue
  ( D=${A%%|*}; R=${A#*|}; [ "$D" = "$A" ] && { D=0; R=$A; }
    sleep $D
    ssh ubuntu@10.10.10.10$n "cd ~/dcypher && rm -f logs/$NAME.jsonl && ./bot run --profile profile --pass-file pass --log logs/$NAME.jsonl $R" ) &
done
# sample memory and CPU of the clients once a few seconds in
( sleep 12; for n in 1 2 3; do ssh ubuntu@10.10.10.10$n 'ps -C dcypher-bot -o rss=,pcpu=,etime= | sed "s/^/'"tc0$n"' rss_kb,cpu%,elapsed: /"'; done > $T/logs/$NAME/ps.txt ) &
wait
for n in 1 2 3; do scp -q ubuntu@10.10.10.10$n:dcypher/logs/$NAME.jsonl $T/logs/$NAME/tc0$n.jsonl 2>/dev/null; done
ls $T/logs/$NAME
