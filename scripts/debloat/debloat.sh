#!/bin/bash
# debloat.sh — reversible debloat for the Redmi Pad 2 (taiko, HyperOS 3 EEA base).
# Removes packages for user 0 with `pm uninstall --user 0` (no root, no system change);
# restore with `cmd package install-existing --user 0 <pkg>`.
#
# Usage:
#   ./debloat.sh check              verify lists against the connected tablet
#   ./debloat.sh remove [safe]      remove remove_safe.txt (default)
#   ./debloat.sh remove optional    remove remove_optional.txt
#   ./debloat.sh remove <file>      remove packages in a custom list file
#   ./debloat.sh restore <pkg|all>  reinstall a package / everything removed
#   ./debloat.sh status             show kept core apps + count removed
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
ADB=${ADB:-/opt/homebrew/bin/adb}
SERIAL=${SERIAL:-$("$ADB" devices 2>/dev/null | awk 'NR>1 && $2=="device"{print $1; exit}')}
[ -n "$SERIAL" ] || { echo "no adb device connected"; exit 1; }
LOGF="$HERE/removed_${SERIAL}.txt"   # every package this script removed

a() { "$ADB" -s "$SERIAL" "$@" </dev/null 2>&1; }
pkgs() { awk '!/^#/ && NF {print $1}' "$1" | tr -d '\r'; }
is_kept() { grep -qxF "$1" <(awk '!/^#/ && NF {print $1}' "$HERE/keep.txt"); }
installed() { a shell pm list packages | tr -d '\r' | grep -qx "package:$1"; }

[ "$("$ADB" devices 2>/dev/null | awk -v s="$SERIAL" '$1==s && $2=="device"{print "ok"}')" = ok ] \
  || { echo "tablet $SERIAL not connected/authorized (adb devices)"; exit 1; }
if a shell su -c id | grep -q 'uid=0'; then ROOT=1; else ROOT=0; fi

mode=${1:-check}
case "$mode" in
  check)
    for f in "$HERE/remove_safe.txt" "$HERE/remove_optional.txt"; do
      echo "== $(basename "$f")"
      while read -r p; do
        [ -z "$p" ] && continue
        if is_kept "$p"; then echo "  KEPT?    $p (also in keep.txt)"
        elif installed "$p"; then echo "  present  $p"
        else echo "  MISSING  $p"; fi
      done < <(pkgs "$f")
    done ;;
  remove)
    case "${2:-safe}" in
      safe) LIST="$HERE/remove_safe.txt" ;;
      optional) LIST="$HERE/remove_optional.txt" ;;
      *) LIST="$2" ;;
    esac
    [ -f "$LIST" ] || { echo "no such list: $LIST"; exit 1; }
    ok=0; fail=0
    while read -r p; do
      [ -z "$p" ] && continue
      if is_kept "$p"; then echo "skip (kept) $p"; continue; fi
      if ! installed "$p"; then echo "absent      $p"; continue; fi
      out=$(a shell pm uninstall --user 0 "$p" | tr -d '\r')
      if [ "$out" != "Success" ] && [ "${ROOT:-0}" = 1 ]; then
        # product/data-app preloads fail `pm uninstall --user 0` (-1000);
        # `pm disable-user` is reset at reboot → full uninstall through Magisk su
        out=$(a shell su -c "pm uninstall $p" | tr -d '\r')
        [ "$out" = "Success" ] && out="Success (root)"
      fi
      case "$out" in
        Success*)
          echo "removed     $p"; grep -qxF "$p" "$LOGF" 2>/dev/null || echo "$p" >> "$LOGF"; ok=$((ok+1)) ;;
        *)
          echo "FAIL        $p: $out"; fail=$((fail+1)) ;;
      esac
    done < <(pkgs "$LIST")
    echo "done: $ok removed, $fail failed (restore: $0 restore all | <pkg>)" ;;
  restore)
    what=${2:?usage: debloat.sh restore <pkg|all>}
    if [ "$what" = all ]; then list=$(sort -u "$LOGF"); else list="$what"; fi
    for p in $list; do
      out=$(a shell cmd package install-existing --user 0 "$p" | tr -d '\r')
      a shell pm enable --user 0 "$p" >/dev/null
      echo "$out  $p"
      [ "$out" = "Package $p installed for user: 0" ] && sed -i '' "/^$p\$/d" "$LOGF" 2>/dev/null
    done ;;
  status)
    echo "core kept apps:"
    for p in com.android.vending com.google.android.gm com.google.android.apps.docs \
             com.google.android.gms com.google.android.gsf com.google.android.webview \
             com.miui.home com.miui.securitycenter; do
      if installed "$p"; then echo "  ok       $p"; else echo "  MISSING  $p"; fi
    done
    echo "removed by this script: $([ -f "$LOGF" ] && wc -l < "$LOGF" | tr -d ' ' || echo 0) (list: $LOGF)" ;;
  *) sed -n '2,14p' "$0" ;;
esac
