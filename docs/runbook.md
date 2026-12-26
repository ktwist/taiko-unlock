> *Adapted from the internal research tree. Paths like `assets/…`, `lk_unlock_work/…`,
> `notes/…`, `fw304/…` refer to files you build or extract locally from your own device/ROM
> (none of the vendor binaries are shipped here). See `README.md`, `docs/tools.md` and
> `scripts/unlock/README.md`.*

# RUNBOOK — repeat the taiko unlock

All commands below are run from inside `taiko_unlock_repro/` on the Mac
(unless stated).  The folder must stay next to `../mtkclient/` (the project's
venv/package is used by the DA harness and raw fastboot helper).

Quick sanity checks before touching the tablet:

```bash
cd /repo/taiko_unlock_repro
shasum -a 256 -c checksums.sha256
python3 scripts/build_hybrid_lk.py --out /tmp/rebuild_hybrid.bin \
  && cmp /tmp/rebuild_hybrid.bin assets/lk_b_hybrid_4m.bin && echo HYBRID_OK
python3 scripts/sign_token.py --token-file assets/unlock_token_<serial>.txt \
  --key assets/private.pem --out /tmp/sig_test.bin \
  && cmp /tmp/sig_test.bin assets/unlock_sig_<serial>.bin && echo SIG_OK
python3 -m py_compile scripts/fastboot_raw.py && echo PY_OK
```

`PYFB=../mtkclient/.venv/bin/python` is used for `fastboot_raw.py` (it needs
`pyusb`).  `python3` is enough for the other scripts.

**Brick-risk reminder:** `lk_b`/`seccfg`/`misc` writes via DA are proven and
reversible with the backups in `assets/`.  Do not skip the `misc` backup / do
not flash stock `lk_b` unless you intend to relock (see §D).

---

## A. Clean repeat on a taiko on the same build (recommended; LK writes seccfg+RPMB)

Use this to reproduce from a locked taiko on OS3.0.304 (`BP2A.250605.031.A3`,
stock slot `_b`, stock preloader `20261014-161156`).  It needs no temp root,
no per-unit `seccfg` image and no RPMB key: the patched hybrid LK computes
the seccfg digest itself when `fastboot oem unlock` runs.

### A1. Write the hybrid `lk_b` via DA (proven: run 4aa)

Tablet in Android with adb working (`adb devices` shows `device`), then:

```bash
./scripts/da_write.sh lk_b assets/lk_b_hybrid_4m.bin 4aa
```

Expected end of output: `round3 ok lines: 1074`, `CMD:END results: ... OK` and
the log line `Wrote .../lk_b_hybrid_4m.bin to sector 337408 with sector count
1024.` (log in `brom_da_test/logs/l1_round4aa_*.log`).  The tablet is now in
USB preloader/DA state.  Power-cycle it: unplug USB, hold Power + Vol-Up
10–15 s, wait for Android (still locked, closed padlock), reconnect USB.

Optional robustness (do this while you are here): write the same hybrid to
slot A too (slot A currently has the old `lk_patched_4m` image in the original
device and would fail SBC if ever selected):

```bash
./scripts/da_write.sh lk_a assets/lk_b_hybrid_4m.bin lk_a
# power-cycle again afterwards
```

### A2. Get the unit's live token and sign it

Boot to fastboot (`adb reboot bootloader`, or from off: hold Volume-Down +
Power until the fastboot logo).  On this Mac the stock `fastboot` CLI timed
out, so use the raw client:

```bash
PYFB=../mtkclient/.venv/bin/python
$PYFB scripts/fastboot_raw.py getvar unlocked          # expect OKAYno (still locked)
$PYFB scripts/fastboot_raw.py get-token               # prints TOKEN: and writes token_live.txt
python3 scripts/sign_token.py --token-file token_live.txt \
  --key assets/private.pem --out /tmp/live_sig.bin
```

Notes:
- `get-token` expects `INFOtoken: <40 chars>` chunks (LK `oem get_token`);
  it concatenates them to the 80-char base64 token.  If your fastboot output
  differs, run `$PYFB scripts/fastboot_raw.py oem get_token` and copy the
  `token:` chunks manually into a text file.
- Token tag 2 is per unit (CPUID + UFS hash); `assets/unlock_sig_...bin` is
  only for the original unit.  **Always sign a fresh token for another unit.**

### A3. Stage our signature and run `oem unlock` (single raw session)

```bash
$PYFB scripts/fastboot_raw.py unlock-with /tmp/live_sig.bin
```

`unlock-with` does `download:<256>` + data (the `fastboot stage` equivalent)
and then `oem unlock`.  LK does:
`seccfg_set_lock_state(3)` + `rpmb_commit(3)` with the downloaded blob, sets
the recovery `--wipe_data` command, and resets.  Watch for `OKAY` on both.
The tablet will enter HyperOS Recovery and wipe userdata (this is expected).
After the wipe/reboot:
- If it boots Android and the setup wizard asks for the Mi account password,
  that is normal activation lock (enter the account previously bound to the
  tablet).
- If recovery shows `Couldn't initialize user 0` and keeps returning to the
  menu, use Wipe Data once, then if needed flash the clean misc (see A4).

Verify:
```
$PYFB scripts/fastboot_raw.py getvar unlocked   # OKAYyes
$PYFB scripts/fastboot_raw.py oem lks           # INFOlks = 0 / OKAY
adb shell getprop ro.boot.flash.locked          # 0
adb shell getprop ro.boot.verifiedbootstate     # orange
```
(ADB debugging must be enabled in Android Developer options after the wipe.)

This path uses the same LK commands as the official unlock; it was not run
end-to-end on this unit (the unit was unlocked via Path B), but every
component (`download:`, `oem unlock` handler, patched LK cold_verify) was
verified independently.

### A4. Boot-hang / recovery-loop cleanup (verified in the 2026-12-25 session)

If Android hangs at Mi logo with the open padlock or recovery keeps coming
back, from fastboot (Volume-Down + Power):

```bash
PYFB=../mtkclient/.venv/bin/python
$PYFB scripts/fastboot_raw.py erase userdata
$PYFB scripts/fastboot_raw.py flash misc assets/misc_pre_lktest_512k.bin
$PYFB scripts/fastboot_raw.py reboot
```

If it enters HyperOS Recovery with `Couldn't initialize user 0`, choose **Wipe
Data** once (Volume keys + Power), then Reboot; the `misc` flash above is
what prevents the recovery command from sticking on the next reboot.
Wait up to a few minutes for first boot.

---

## B. Exact replay of what was done on 2026-12-25 (verified; needs temp root)

This is the exact sequence that produced the unlocked state on the original
unit; useful to restore the same state without relying on the untested Path A
fastboot flow.  It needs the unit's own `seccfg` lock=3 image and RPMB key
(assets included for serial `<serial>`).

1. DA-write hybrid `lk_b` (same as A1):
   ```bash
   ./scripts/da_write.sh lk_b assets/lk_b_hybrid_4m.bin 4aa
   ```
   Power-cycle, boot Android (locked), reconnect USB.
2. Temp root + RPMB record install on Android (adb working, USB debugging on):
   ```bash
   adb shell 'mkdir -p /data/local/tmp/lspriv'
   adb push assets/tools/lsprivilege /data/local/tmp/lspriv/lsprivilege
   adb push assets/tools/taiko_profile_priv1.bin /data/local/tmp/lspriv/profile.bin
   adb push assets/tools/rpmb_bsg /data/local/tmp/rpmb_bsg
   adb push assets/unlock_sig_<serial>.bin /data/local/tmp/unlock_sig.bin
   adb push assets/rpmb_key_da_derived.bin /data/local/tmp/rpmb_key.bin
   adb push scripts/device_install_rpmb_helper.sh /data/local/tmp/ksud
   adb shell 'chmod 755 /data/local/tmp/ksud /data/local/tmp/rpmb_bsg /data/local/tmp/lspriv/lsprivilege'
   adb shell 'cd /data/local/tmp/lspriv && nohup ./lsprivilege --load-prebuilt-profile profile.bin </dev/null >/data/local/tmp/lspriv/run.log 2>&1 &'
   ```
   Wait ~20–60 s, then check:
   ```bash
   adb shell 'cat /data/local/tmp/taiko_unlock_install/collect.log'
   ```
   Expect `install done: sig_len=256 result=0`, counter +3, `sig_cmp=0`.
   (W1/W2 of LSPrivilege are intermittent; if no done/collect log appears
   after ~60 s, kill any `lsprivilege` via adb and rerun the nohup line.)
   The helper restores SELinux Enforcing before exit.
3. DA-write `seccfg` lock=3 (Android block write to seccfg fails:
   UFS write-protected):
   ```bash
   ./scripts/da_write.sh seccfg assets/seccfg_lock3_4k.bin 4ab
   ```
   (Wait: this requires adb still up; the previous step leaves Android
   running.  If you already power-cycled or adb is gone, use
   `./brom_da_test/run_l1_cold.sh` after powering off and holding
   Vol+ + Vol- while plugging USB — it is the same harness without adb.)
4. Power-cycle.  The boot screen shows the Mi logo with an **open padlock**
   (unlocked) but may hang because userdata still holds old data.  Continue
   with A4 (`erase userdata` → recovery Wipe Data → `flash misc` if recovery
   loops → reboot → Android setup, activation lock).
5. Verify unlocked as in A3.

---

## C. Rebuild the binaries from source (if you need to regenerate assets or use another key/build)

1. **Patched LK**: the existing `assets/lk_patched_304_4m.bin` was made with
   `georgiynesterov/lk-unlock` v2.0 + `R0rt1z2/liblk`/lkpatcher from the
   OS3.0.304 `fw304/.../images/lk.img` (Xiaomi modulus at `lk.img` offset
   `0xD4083` replaced with our `assets/public.pem`; lkpatcher override block
   prepended to the `lk` cert2: 982 → 1072 B; only the `lk` group changed;
   userdata-wipe patch skipped).  The original work note is
   `lk_unlock_work/NOTE.md` in the project; the full cert2 audit is
   `new_findings/preloader_sbc_cert2_audit.md`.
2. **Hybrid container**:
   ```bash
   python3 scripts/build_hybrid_lk.py \
     --patched assets/lk_patched_304_4m.bin \
     --old assets/stock_lk_a_3050_4m.bin \
     --out /tmp/hybrid.bin
   ```
   Verifies every `.2.4`/`.2.1` hash; output must equal `assets/lk_b_hybrid_4m.bin`.
3. **Signature**: `scripts/sign_token.py` (raw private op, PKCS#1 v1.5
   type-1 block `00 01 FF…FF 00 || base64(token)`, 2048-bit; checks itself
   against the public exponent).  Use a fresh token for another unit.
4. **Another unit**:
   - Same model/build (OS3.0.304, same preloader/LK build): use Path A with
     the same `assets/lk_b_hybrid_4m.bin`; sign that unit's token with
     `assets/private.pem`.
   - Different build: rebuild the patched LK + hybrid from that firmware's
     `lk.img`, keeping our key or a new key pair; the old-April
     `bl2_ext` source must be a genuine signed image for that device (current
     old container is OS3.0.5.0 taiko).
5. **Regenerate a per-unit seccfg lock=3 image** (only needed for Path B):
   the existing `assets/seccfg_lock3_4k.bin` digest was computed by the
   device SEJ/HACC; the DA probe can emit it (`L1_PROBE=1 L1_SEJ_LOCK=3` with
   the 3fj rounds, as in the original project's runs 3fy/3fz) or use the LK
   itself via Path A `oem unlock` instead.

---

## D. Roll back to the locked stock chain

Not required for normal use, but for reference:

```bash
# tablet in Android with adb:
./scripts/da_write.sh lk_b assets/stock_lk_b_304_4m.bin rollback_lk
# power-cycle to Android again (still unlocked because seccfg=3/rpmb=3);
# then, from Android:
./scripts/da_write.sh misc assets/misc_pre_lktest_512k.bin rollback_misc
# optional:
./scripts/da_write.sh seccfg assets/seccfg_probe_4k.bin rollback_seccfg
```
After restoring stock `lk_b` (Xiaomi modulus), the RPMB record signed with our
key fails `cold_verify` → RPMB state 4; with seccfg back to 1, resolved = 4
(locked, verified boot green).  Data may need wipe/activation again.  The
RPMB record can be reset to magic + zero length later with temp root
(`rpmb_bsg write 0xffe1`/`0xffe2` zeros with the key) if desired.

---

## E. Harness troubleshooting

- `scripts/da_write.sh` requires the tablet in Android (adb `device`) at
  start; it calls `brom_da_test/run_l1.sh`, which starts the harness then
  `adb reboot edl`.  Never kill the harness mid-run; wait for its `=== result`.
- Cold variant (no adb, e.g. boot loop): from the folder, power the tablet
  off, run:
  ```bash
  L1_FIXRPMB=1 L1_DA1BOOT=1 L1_DA1BOOT_INFO=1 \
  L1_DA2_FILE=brom_da_test/DA_BR_custom_rt.bin \
  L1_CUSTOM=brom_da_test/custom_payload_test.bin \
  L1_ROUND3_FILE=brom_da_test/da1boot/l2run3fj/files.txt \
  L1_WRITE=lk_b L1_WRITE_FILE=assets/lk_b_hybrid_4m.bin \
  ./brom_da_test/run_l1_cold.sh cold1
  ```
  then hold Vol+ + Vol- and plug USB when it says so.
- Logs: `brom_da_test/logs/` inside this folder; traces are large (a few MB),
  the `.log` is the readable summary.  The copies from the original run are in
  `logs/`.
- If the raw fastboot script cannot find the device, check
  `ioreg -p IOUSB -l -w0 | grep -i -E "fastboot|Android|Preloader"`:
  fastboot is `18d1:d00d` with serial `<serial>`; preloader is
  `0e8d:2000`.  Power-button recovery tricks: hold Power + Vol-Up 10–15 s to
  reset; Volume-Down + Power enters fastboot; Volume-Up + Volume-Down + Power
  shows the LK boot menu; Volume-Up + Power enters recovery.
- On this Mac the stock `fastboot` CLI timed out silently; always prefer
  `$PYFB scripts/fastboot_raw.py ...`.  Multiple raw commands in one open are
  fine; the script opens/claims/releases per invocation.
