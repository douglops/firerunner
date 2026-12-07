#!/usr/bin/env bash
# Record docs/demo/*.gif from the VHS tapes. Offline: the tapes never call Cloudflare.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

export VHS_NO_SANDBOX="${VHS_NO_SANDBOX:-1}"

for cmd in vhs gifsicle ffmpeg ttyd firerunner; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "docs/demo: $cmd is not on PATH" >&2
    echo "install vhs (github.com/charmbracelet/vhs/v0.10.0), ttyd, ffmpeg, and gifsicle; make build writes bin/firerunner" >&2
    exit 1
  fi
done

names=(test lint init diff terraform live)
rm -rf docs/demo/.out

# palettegen on a stuck lavfi input will grow until the cgroup kills it.
watch_ffmpeg() {
  local parent="$1"
  while kill -0 "$parent" 2>/dev/null; do
    local rss
    rss="$(ps -C ffmpeg -o rss= 2>/dev/null | awk '{s+=$1} END {print s+0}')"
    if [ "$rss" -gt 2500000 ]; then
      echo "docs/demo: ffmpeg RSS ${rss}KB, stopping the recording" >&2
      pkill -9 ffmpeg || true
      kill "$parent" 2>/dev/null || true
      return 1
    fi
    sleep 0.5
  done
}

optimize() {
  local gif="$1"
  local tmp
  tmp="$(mktemp)"
  gifsicle -O3 "$gif" -o "$tmp"
  local bytes
  bytes="$(wc -c < "$tmp" | tr -d ' ')"
  if [ "$bytes" -gt 1572864 ]; then
    gifsicle -O3 --lossy=30 --colors 192 "$gif" -o "$tmp"
    bytes="$(wc -c < "$tmp" | tr -d ' ')"
  fi
  mv "$tmp" "$gif"
  if [ "$bytes" -gt 1572864 ]; then
    echo "docs/demo: $gif is ${bytes} bytes, over 1.5MB" >&2
    return 1
  fi
}

for name in "${names[@]}"; do
  echo "docs/demo: recording ${name}"
  vhs "docs/demo/${name}.tape" &
  vpid=$!
  watch_ffmpeg "$vpid" &
  wpid=$!
  set +e
  wait "$vpid"
  status=$?
  set -e
  kill "$wpid" 2>/dev/null || true
  wait "$wpid" 2>/dev/null || true
  if [ "$status" -ne 0 ]; then
    echo "docs/demo: vhs failed for ${name} (exit ${status})" >&2
    exit "$status"
  fi
  optimize "docs/demo/${name}.gif"
done

rm -rf docs/demo/.out
echo "docs/demo: wrote"
for name in "${names[@]}"; do
  gif="docs/demo/${name}.gif"
  bytes="$(wc -c < "$gif" | tr -d ' ')"
  dur="$(ffprobe -v error -show_entries format=duration -of csv=p=0 "$gif")"
  printf '  %s  %s bytes  %ss\n' "$gif" "$bytes" "$dur"
done
