> *Adapted from the internal research tree. Paths like `assets/…`, `lk_unlock_work/…`,
> `notes/…`, `fw304/…` refer to files you build or extract locally from your own device/ROM
> (none of the vendor binaries are shipped here). See `README.md`, `docs/tools.md` and
> `scripts/unlock/README.md`.*

# Clean stock Android + debloat + minimal Google apps — plan (2026-12-26)

Goal: clean EEA install, Xiaomi bloat removed, only Play Store / Gmail / Drive
(plus what they need) from Google, everything else working normally.

## Base / approach

- No custom ROM exists for taiko (checked 2026-12-25) → base = **stock EEA**
  `OS3.0.304.0.WOVEUXM` (`BP2A.250605.031.A3`), which is what is installed now
  (freshly wiped Dec 25, slot `_b`, Magisk 31.1 via patched `vendor_boot_b`).
- **No ROM reflash is needed for a clean + debloated install.** A factory reset
  gives clean `/data`; `/system` (super) is already pristine stock. The cut is
  done afterwards with `pm uninstall --user 0 <pkg>` over adb (reversible per
  app with `cmd package install-existing <pkg>`, no system partition change,
  root not required).
- The fw304 reflash kit is kept only as insurance (see "Keep" below).

## Device state to preserve (do not lose)

| item | value | asset |
|---|---|---|
| `lk_b` | hybrid 4 M, sha `e02809b2…` | `taiko_unlock_repro/assets/lk_b_hybrid_4m.bin` |
| `lk_a` | old patched 304, sha `9649c913…` (dormant) | `assets/lk_patched_304_4m.bin` |
| `seccfg` | lock=3, first 4 KiB | `assets/seccfg_lock3_4k.bin` |
| RPMB `0xffe0..2` | our signature (key `private.pem`) | `assets/unlock_sig_*.bin`, `rpmb_key_da_derived.bin` |
| `misc` | slot B, normal boot | `assets/misc_pre_lktest_512k.bin` |
| `vendor_boot_b` | Magisk 31.1 patched | `taiko_unlock_repro/root/magisk_vendor_boot_patched.img` |
| stock boot/vbmeta/dtbo | untouched / in backups | `taiko_unlock_repro/root/backups_2026-12-25/taiko_backup/` |

Rules: stay on slot `_b`; **never flash the stock `lk.img` from fw304** (stock
Xiaomi lk fails `cold_verify` on our RPMB record → relocks); never run
`flash_all_lock.sh` (relocks); an OTA also relocks and overwrites
`vendor_boot_b` (loses root).

## Steps

1. (Optional, if you want to start 100% clean) Settings → factory reset, or
   recovery Wipe Data (slot B). Note: after a wipe the setup wizard asks for the
   previous **Mi account password** (activation lock, as on Dec 25). Don't sign
   into Mi Cloud / restore from backup in the wizard — skip everything.
2. Enable Developer options → USB debugging; connect USB; `adb devices`.
3. Inventory the ROM's apps (needed before choosing anything):
   `adb shell pm list packages` (plus `-s` for system, `-d` for disabled).
   Save to `notes/app_inventory_<date>.txt`.
4. Write a debloat script (`debloat/debloat.sh`, one pkg per line,
   `pm uninstall --user 0`), test every removal can be undone with
   `cmd package install-existing`.
   - Remove: Xiaomi bloat (GetApps/Mi Picks, Mi Browser, Mi Community, Mi
     Video/Music/FM, Mi Cloud, MSA/ads/analytics packages, etc. — exact names
     from step 3).
   - Keep what hardware/UI needs (launcher — replace with another launcher
     first if removing; camera; Security/permissions; Mi Share if used) and
     don't strip components other apps depend on.
   - Keep Google: GMS (`com.google.android.gms`), Play Store
     (`com.android.vending`), GSF (`com.google.android.gsf`), Play Services
     pieces, **Gmail** (`com.google.android.gm`), **Drive**
     (`com.google.android.apps.docs`), WebView (`com.google.android.webview` /
     trichrome). Remove the other Google apps (YouTube, Maps, Photos, Chrome,
     Meet, G1/One, Gemini, …) if you don't want them; Gmail/Drive can be
     re-installed from Play Store anytime.
5. Reboot, then verify: Play Store can download/update, Gmail sign-in + sync,
   Drive opens, camera, Wi-Fi/BT, notifications, Play services. `pm uninstall
   --user 0` survives reboots but not a factory reset (rerun the script after
   any reset).
6. OTA: turn off auto-update or accept that an OTA relocks + removes root
   (re-patch vendor_boot with Magisk and watch the lk chain if you ever take one).

## What the project files are needed for this

Minimum to keep for "clean debloated stock + root, with restore insurance"
(~9 GB total, rest of the 188 GB can go):

| Keep | Size | Why |
|---|---:|---|
| `fw304/extracted/taiko_eea_global_images_OS3.0.304.0.WOVEUXM_16.0/images/super.img` + small images + `fw304/extra_images/` (boot.img, vendor_boot.img, md1img, …) + `flash_all*.sh` | ~7.5 G | the only stock EEA 304 system image + partition list = clean-reflash insurance (tgz / super.unsparse.img / unpacked_304 are redundant) |
| `taiko_unlock_repro/` (assets, scripts, root incl. backups, brom_da_test subset) | 485 M | self-contained unlock assets + raw fastboot (`scripts/fastboot_raw.py`) + DA write (`scripts/da_write.sh`) + Magisk patched vendor_boot + stock partition backups |
| `lk_unlock_work/` | 11 M | original `lk_hybrid_bl2old_4m.bin`, `lk_patched_4m.bin`, **`private.pem`**, `unlock_sig.bin` |
| `mtkclient/` (incl. `.venv`) | 1.4 G | pyusb venv for `fastboot_raw.py` / DA harness, DA r/w |
| `brom_da_test/readouts/` (`seccfg_lock3.bin`, `misc_pre_lktest.bin`, `rpmb_tail.bin`, …) | 39 M | seccfg/misc source files (same content also in `taiko_unlock_repro/assets`) |
| `temp_root_tools/` (LSPrivilege APK) + `taiko_unlock_repro/assets/tools/` (lsprivilege, rpmb_bsg) | 12 M | only if the RPMB record / seccfg ever has to be written again |
| `notes/`, `SESSION_NOTES.md`, `taiko_unlock_repro/*.md`, `device_state.md` | small | the procedure/hashes |

For the debloat itself nothing from the firmware folders is needed: the app
list comes from the tablet (`adb shell pm list packages`) and the script lives
in the project (`debloat/`).

Not needed for this goal (safe to drop in the cleanup): every other-device ROM
(`fw_emerald*`, `fw_tanzanite`, `fw_leedsa`, `obsidian_ota`, `fw_rock…`,
`fw_os2_*`, `eng_refs`), all duplicate `.zip`↔`payload.bin` pairs, `fw303in`,
`fw308cn` extras, `fw3050`/`patchdiff` 3.0.5 extracts, `temp_root_attempt`
vendor extracts, `ghidra_projects|full`, `kernel_re`, `refs/`, `colab_upload`,
`.zigpkg`, Windows tools, `official_unlock` (unlock done), old DA logs.

## Caveats

- `fastboot` CLI hangs on this Mac → use
  `mtkclient/.venv/bin/python taiko_unlock_repro/scripts/fastboot_raw.py …`.
  It loads the whole image in RAM (`download:` in one shot), fine for
  misc/vendor_boot (≤64 M); a real `super.img` (6.9 G) reflash needs a chunked
  variant (not written yet) or DA write. Prefer `pm uninstall` / factory reset.
- After a wipe, re-enable USB debugging and (if you want root apps) re-grant
  Superuser in Magisk (v31.1 has no prompt; Superuser tab `+`).
- Exact Xiaomi/Google package names come from step 3; don't uninstall blind.

## Executed 2026-12-26 20:05–20:15 (tablet connected, no reset, no reflash)

- Device was already clean stock EEA 304 (361 pkgs, only Magisk + preloads; no
  user apps, `_b`, unlocked, orange) — no factory reset needed.
- Inventory: `notes/app_inventory_2026-12-26.txt` (props + `pm list packages`
  all/-s/-3/-d).
- Added `debloat/`: `remove_safe.txt` (51 pkgs), `remove_optional.txt` (32
  pkgs, not applied), `keep.txt` (protected core), `debloat.sh`
  (`check` | `remove [safe|optional|<file>]` | `restore <pkg|all>` | `status`).
- Ran `./debloat.sh remove safe`: 51 removed (`pm uninstall --user 0`),
  `com.xiaomi.scanner` failed -1000 → `pm disable-user --user 0` instead
  (listed in `debloat/removed_<serial>.txt`, 52 entries).
  Removed: Xi ads/analytics/services (msa, analytics, miservice, bugreport,
  thirdappassistant, discover), media (Mi Browser, Mi Video, Mi Music, FM,
  barrage), cloud/backup/mover/pay, AI/scanner/Mi Home/WPS, Google extras
  (YouTube, YT Music, Maps, Photos, Meet, One, Home, Gemini, Google app,
  TV, News, Files, Find My Device, Wellbeing, Safety, TalkBack, Switch
  Access, Health Connect, Google Calendar/Contacts, Chrome, Feedback,
  Restore, hotword). All still in inventory (-52 pkgs → 310).
- Reboot OK (`sys.boot_completed=1`, still unlocked/orange). Launch test:
  Play Store → unauthenticated screen, Gmail → WelcomeTour, Drive → Google
  sign-in (GMS). Kept core present: vending, gm, docs, gms, gsf, webview,
  miui.home, securitycenter.
- Not touched (user choice, `remove_optional.txt`): Mi Notes/Calculator/
  Weather/ScreenRecorder/Calendar/Creation/AOD/File Manager, Mi Share/Mi
  Connect/MiLink, Xiaomi account + xmsf, soundrecorder/deskclock, etc.
- Undo: `./debloat/debloat.sh restore all` (or `<pkg>`); `com.xiaomi.scanner`
  needs `pm enable --user 0 com.xiaomi.scanner` (script does it).

## Executed 2026-12-26 20:2x (optional list also removed)

- `./debloat/debloat.sh remove optional`: 26 removed + 6 failed -1000
  (preloads `com.miui.notes`, `com.miui.calculator`, `com.miui.weather2`,
  `com.miui.screenrecorder`, `com.miui.creation`, `com.android.soundrecorder`)
  → `pm disable-user --user 0` (same as scanner; all 7 in the removed list,
  `restore` re-enables). Total removed list: 84 entries; `pm list packages`
  361 → 284.
- Reboot OK: `sys.boot_completed=1`, launcher focused, locked=0, orange.
- After that reboot the tablet dropped off adb (USB shows only the charging
  interface "Redmi Pad 2", PID 0xFF40 — no adbd); Play/Gmail/Drive launch
  was verified before the optional step. Needs the tablet screen woken /
  USB debugging checked / cable replug to finish verification.

## Fix 2026-12-26 20:4x (after restart, adb back)

- After the restart the 7 `pm disable-user` preloads (scanner, notes,
  calculator, weather2, screenrecorder, creation, soundrecorder) were back
  enabled — `disable-user` does not survive reboot on these /product/data-app
  apps. Replaced with full uninstall through Magisk root:
  `su -c 'pm uninstall <pkg>'` → all 7 `Success`. `debloat.sh remove` now falls
  back to that when `pm uninstall --user 0` fails (root detected via `su -c id`).
- Verified: 0 of the 84 removed-list packages still installed, `pm list packages`
  = 277 (3 original disabled), unlocked/orange (`_b`), Play Store / Gmail / Drive
  / launcher processes all start (pidof OK). Device stayed on the lock screen
  during the test (screen lock asks normal unlock after boot).
