#!/usr/bin/env bash
# Safe, manual UI reference screenshot helper.
# Captures only the focused window after a short countdown so you can switch to
# the page you want. Does NOT connect to any browser debugging port, cookies, or tokens.
set -euo pipefail

OUT_DIR="${1:-/home/aclies/aws-console-sim/ui-refs}"
DELAY="${DELAY:-3}"
mkdir -p "$OUT_DIR"

echo "Saving UI reference screenshots to: $OUT_DIR"
echo "Reminder: crop or hide any real account ID, email, or sensitive names before sharing."
echo "Type a label (e.g. home, services-menu, iam-users, s3-buckets) or 'q' to quit."
echo

i=1
while true; do
  read -r -p "[$i] Label (Enter for shot-$(printf '%02d' "$i"), q to quit): " label || break
  if [[ "$label" == "q" || "$label" == "quit" ]]; then
    echo "Done. Saved screenshots are in: $OUT_DIR"
    break
  fi
  if [[ -z "$label" ]]; then
    safe_name="$(printf 'shot-%02d' "$i")"
  else
    safe_name="$(echo "$label" | tr '[:upper:] ' '[:lower:]-' | tr -cd 'a-z0-9_-')"
    [[ -z "$safe_name" ]] && safe_name="$(printf 'shot-%02d' "$i")"
  fi

  out_file="$OUT_DIR/${safe_name}.png"
  echo "Switch to the window you want — capturing active window in ${DELAY}s..."

  if command -v gnome-screenshot >/dev/null 2>&1; then
    gnome-screenshot -w -d "$DELAY" -f "$out_file"
  elif command -v xfce4-screenshooter >/dev/null 2>&1; then
    xfce4-screenshooter -w -d "$DELAY" -s "$out_file"
  elif command -v import >/dev/null 2>&1; then
    sleep "$DELAY"
    import -window "$(xdotool getactivewindow 2>/dev/null || echo root)" "$out_file"
  else
    echo "No supported screenshot tool found (gnome-screenshot / xfce4-screenshooter / import)." >&2
    exit 1
  fi

  echo "Saved: $out_file"
  echo
  i=$((i + 1))
done
