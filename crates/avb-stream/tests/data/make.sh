#!/bin/sh
# Makes the stored pictures tests/cvf.rs sends: FFmpeg's test pattern at
# 320 by 240, coded as a video talker would. H.264 as baseline profile,
# an IDR picture every ten, one slice each; MJPEG with JPEG's own Huffman
# tables, 4:2:0 as RFC 2435 carries it, and FFmpeg's 4:2:2, which it
# cannot (chrominance at 1 by 2 under luminance at 2 by 2).
set -eu
cd "$(dirname "$0")"
source="testsrc2=size=320x240:rate=30"
ffmpeg -nostdin -loglevel error -y -f lavfi -i "$source" -frames:v 30 \
    -pix_fmt yuv420p -c:v libx264 -profile:v baseline -g 10 -bf 0 \
    -tune zerolatency -x264-params threads=1:sliced-threads=0 -crf 30 \
    -f h264 testsrc2-320x240.h264
for sampling in 420 422; do
    ffmpeg -nostdin -loglevel error -y -f lavfi -i "$source" -frames:v 3 \
        -pix_fmt "yuvj$sampling"p -c:v mjpeg -huffman default -q:v 8 \
        -f mjpeg "testsrc2-320x240-$sampling.mjpeg"
done
