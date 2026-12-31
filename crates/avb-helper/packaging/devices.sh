#!/bin/sh
# Lets the access_bpf group open the capture devices, which macOS makes anew at each start.
for number in $(seq 0 63); do
    : <"/dev/bpf$number"
done 2>/dev/null
chgrp access_bpf /dev/bpf* && chmod g+rw /dev/bpf*
