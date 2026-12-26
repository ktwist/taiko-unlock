#!/system/bin/sh
# Run as root (e.g. as /data/local/tmp/ksud launched by LSPrivilege) on Android.
# Requires /data/local/tmp/{rpmb_bsg,unlock_sig.bin,rpmb_key.bin}.
OUT=/data/local/tmp/taiko_unlock_install
mkdir -p "$OUT" 2>/dev/null
umask 022
restore() { echo 1 > /sys/fs/selinux/enforce 2>/dev/null; }
trap restore EXIT
chmod 755 /data/local/tmp/rpmb_bsg 2>/dev/null
rm -f "$OUT/done"
{
  id; getenforce; date
  echo "== counter before =="
  /data/local/tmp/rpmb_bsg counter; echo "rc=$?"
  echo "== backup RPMB blocks =="
  /data/local/tmp/rpmb_bsg read 0xffe0 "$OUT/rpmb_ffe0_before.bin"; echo "rc=$?"
  /data/local/tmp/rpmb_bsg read 0xffe1 "$OUT/rpmb_ffe1_before.bin"; echo "rc=$?"
  /data/local/tmp/rpmb_bsg read 0xffe2 "$OUT/rpmb_ffe2_before.bin"; echo "rc=$?"
  echo "== install unlock record =="
  /data/local/tmp/rpmb_bsg install /data/local/tmp/unlock_sig.bin /data/local/tmp/rpmb_key.bin; echo "install_rc=$?"
  echo "== counter after =="
  /data/local/tmp/rpmb_bsg counter; echo "rc=$?"
  echo "== readback =="
  /data/local/tmp/rpmb_bsg read 0xffe0 "$OUT/rpmb_ffe0_after.bin"; echo "rc=$?"
  /data/local/tmp/rpmb_bsg read 0xffe1 "$OUT/rpmb_ffe1_after.bin"; echo "rc=$?"
  /data/local/tmp/rpmb_bsg read 0xffe2 "$OUT/rpmb_ffe2_after.bin"; echo "rc=$?"
  cmp /data/local/tmp/unlock_sig.bin "$OUT/rpmb_ffe2_after.bin"; echo "sig_cmp=$?"
  od -An -tx1 -N8 "$OUT/rpmb_ffe1_after.bin"
  od -An -tx1 -N8 "$OUT/rpmb_ffe0_after.bin"
} > "$OUT/collect.log" 2>&1
chmod 755 "$OUT" 2>/dev/null
for f in "$OUT"/*; do chmod 644 "$f" 2>/dev/null; done
echo 1 > "$OUT/done"; chmod 644 "$OUT/done" 2>/dev/null
restore
exit 0
