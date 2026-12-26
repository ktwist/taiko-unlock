> *Adapted from the internal research tree. Paths like `assets/…`, `lk_unlock_work/…`,
> `notes/…`, `fw304/…` refer to files you build or extract locally from your own device/ROM
> (none of the vendor binaries are shipped here). See `README.md`, `docs/tools.md` and
> `scripts/unlock/README.md`.*

# Taiko (Redmi Pad 2) bootloader unlock — full report (2026-12-25)

**Result:** bootloader **unlocked without a Xiaomi signature** on a Redmi Pad 2
`25040RP0AE` (taiko, MT6789/MT8781V, serial `<serial>`, EEA build
`OS3.0.304.0.WOVEUXM` / `BP2A.250605.031.A3`, slot `_b`), then Android was wiped
and boots normally.  Verified in fastboot and Android: `getvar:unlocked` = `yes`,
`oem lks` = `0`, `ro.boot.flash.locked=0`, `ro.boot.verifiedbootstate=orange`,
`ro.boot.vbmeta.device_state=unlocked`.

This folder is the self-contained record + repeat kit for that unlock.

---

## 1. The vulnerability / chain in one page

### 1.1 Who verifies what

The taiko `lk` partition is a container of sub-images, each followed by its
`cert1` and `cert2`:

`lk` → `bl2_ext` → `aee` → `lk_main_dtb` → `lk_dtbo`

- The **preloader** (stock build `20261014-161156`, OS3.0.304) loads and
  certificate-verifies only the **`bl2_ext`** sub-image of the selected slot
  (`[SEC] cert verify, part = lk_b, img = bl2_ext...ok`), then jumps to it.
- **`bl2_ext`** (MTK's LK-as-BL2-EXT, running at EL3) is what finds, verifies
  and loads **`lk`** (and `aee`, dtbs, logo, modem-firmware images):
  log lines `lk image name found`, `[SEC] lk cert chain vfy pass`,
  `[SEC] image lk header auth pass`, then `Load 'lk_b' partition to
  0xffff000050f00000`.

So the verifier that rejected a patched `lk` on 2026-12-24 (run 3fv: boot loop
with stock OS3.0.304 `bl2_ext`) was **not** the preloader — it was the new
`bl2_ext`'s certificate parser.

### 1.2 Old sec-lib parser vs new parser

`lk_patched_4m.bin` (from lk-unlock v2.0) replaces Xiaomi's RSA modulus in LK
with our own key (`lk_unlock_work/private.pem`, RSA-2048) and prepends an
**lkpatcher override block** (`a0 58` containing forged `.2.4` header-hash and
`.2.1` payload-hash OIDs + 32-byte hashes) to the `lk` cert2 because changing
the `lk` payload invalidates its signed hashes.

- **New parser** (OS3.0.304, Oct 14 2026): after signature verification it
  rebases the field-extraction cursor to the signed TBS
  (`FUN_0023e4ba`: `_DAT_002f9f1c = _DAT_002f9f20`) and only reads `.2.4`/`.2.1`
  from there.  The prepended override block is never consulted → patched `lk`
  rejected by new `bl2_ext`.
- **Old parser** (OS3.0.5.0, April 13 2026; `stock_lk_a_3050_4m.bin`):
  `FUN_0023e8fe` sets the cursor to the raw cert2 payload **once** and never
  rebases it.  Field extraction (`FUN_0023e2d4` / `FUN_0023ec9e`) rescans from
  the payload start and finds the override block's `.2.4` and `.2.1` first.
  Signature verification (`FUN_0023e5b4`) skips non-`0x30` TLVs in a retry loop
  until the genuine outer cert SEQUENCE, so the leading `a0 58` block does not
  break RSA-PSS verification.  This is the `earth-sbc-bypass`-style bug.

Static decompiles used for this conclusion are in the original project under
`ghidra_out/preloader_apr_sbc/`, `ghidra_out/bl2_3050_dec/` (Ghidra project
`bl2_3050_analysis`), `ghidra_out/preloader_sbc_helpers/`; a copy of the
analysis note is `static_analysis_note.md`.

### 1.3 The hybrid `lk_b` container

We keep the stock Oct-14 preloader untouched and build one 4 MiB `lk_b`
container:

| group | source | why |
|---|---|---|
| `lk` | **patched** OS3.0.304 `lk` (our modulus + cert2 override block) | runs with our RSA key |
| `bl2_ext` | **old April OS3.0.5.0 `bl2_ext`** + its untouched cert1/cert2 | its old parser honours the override cert2 of `lk` |
| `aee`, `lk_main_dtb`, `lk_dtbo` | patched OS3.0.304 container (unchanged) | genuine, verified by old `bl2_ext` |

Stock Oct-14 preloader verifies the genuine old `bl2_ext` (new parser handles
genuine certs fine), jumps to it; old `bl2_ext` verifies our patched `lk` with
the old parser → override block matches → patched LK runs with our key.

Built file: `assets/lk_b_hybrid_4m.bin`
(`sha256 e02809b2daf57065652c0145204b0ed1e44cd8494b7fe9ee77ec000267559ebb`).
Rebuild offline with `scripts/build_hybrid_lk.py` (verifies every `.2.4`/`.2.1`
hash against the 16-byte-padded payload / header before writing).

### 1.4 Unlocking with our own key

LK lock decision: `resolved = (seccfg_state == rpmb_state) ? state : 4`;
unlocked iff `resolved == 3`.

- `seccfg` (main block at start of the `seccfg` partition) has `lock_state`
  at +0xc and a SEJ/HACC hardware digest at +0x1c.  Our image
  `assets/seccfg_lock3_4k.bin` is `seccfg_probe_4k.bin` with lock=3 and a valid
  device-computed digest (`d74b33dc…`; preloader accepted it in the earlier 3fz
  test and again here).
- UFS RPMB record at base block `0xffe0`: block `0xffe0` = `"Jz8PNRUF"` +
  zeros; block `0xffe1` = LE32 `sig_len` = 256; block `0xffe2` = 256-byte RSA
  signature.  We wrote it with `rpmb_bsg install` using the unit's DA-derived
  RPMB key (`assets/rpmb_key_da_derived.bin`, key `<unit-rpmb-key>`).
- Signature: raw RSA private operation (`s = m^d mod n`, our key) over the
  PKCS#1 v1.5 **type-1** padded token string `00 01 FF…FF 00 || base64(token)`.
  `cold_verify` accepts a lax type-1 block (no DigestInfo/hash check), base64
  decodes the payload, walks TLVs and compares only **tag 2** (per-unit CPUID
  from efuse + 12-byte SHA-256 of the UFS host record) — the nonce tag 1 is
  ignored.  `assets/unlock_sig_<serial>.bin` signs
  `assets/unlock_token_<serial>.txt` (the Dec-20 `oem get_token`
  token for this unit; its tag 2 is still this unit's tag 2).
- Result on next boot: RPMB state 3 + seccfg state 3 → `resolved = 3` →
  unlocked.  (For a different taiko unit, tag 2 is per-unit — sign that unit's
  own token; see RUNBOOK Path B, which lets LK write seccfg/RPMB itself.)

### 1.5 Why the wipe was needed

We installed seccfg/RPMB directly instead of calling `fastboot oem unlock`, so
LK never wrote its usual recovery `--wipe_data` command.  With the old
userdata still present, Android stuck at the Mi logo with the open padlock.
After `erase userdata` + recovery Wipe Data + clean `misc`, Android booted to
the fresh setup wizard (and asked for the previous Mi account password —
normal activation lock after a wipe).  Once booted, `adb` confirmed unlocked
state.

---

## 2. What was tested on the device (2026-12-25)

| step | action | result |
|---|---|---|
| 18:00 | `lk_b` ← `assets/lk_b_hybrid_4m.bin` via DA (run **4aa**, sector 337408, count 1024) | 1074/1074, CMD:END OK; booted Android normally in slot `_b` → **Combo A works** (`logs/l1_round4aa_1802.log`) |
| 18:17 | temp root (LSPrivilege) on that Android boot; `rpmb_bsg install unlock_sig.bin rpmb_key.bin` | `sig_len=256 result=0`, counter 7551→7554, readback matched |
| 18:17 | Android `dd` write of `seccfg_lock3.bin` to `/dev/block/by-name/seccfg` | silently failed: dmesg `Sense Key 0x7 ASC=0x27 ASCQ=0x1` (UFS write-protected); readback unchanged |
| 18:21 | `seccfg` ← `assets/seccfg_lock3_4k.bin` via DA (run **4ab**, sector 108544, count 2048) | 1074/1074, CMD:END OK (`logs/l1_round4ab_1821.log`) |
| ~18:34 | power cycle | Mi logo with **open padlock**, hung (userdata not wiped) |
| 19:4x | fastboot (Vol-Down + Power), raw pyusb fastboot | `getvar:unlocked` yes, `oem lks` 0, slot `b`; fastboot CLI itself timed out (see pitfalls) |
| 19:5x | `erase:userdata`; reboot → HyperOS Recovery `Couldn't initialize user 0`; Wipe Data; recovery | recovery menu returned; `adb reboot` stayed in recovery because `misc` held a recovery command |
| 20:0x | raw fastboot `flash:misc assets/misc_pre_lktest_512k.bin` (`download:` + `flash:misc`) + `reboot` | Android welcome screen |
| 20:15 | enabled USB debugging; ADB | slot `_b`, `ro.boot.flash.locked=0`, `verifiedbootstate=orange`, `vbmeta.device_state=unlocked` |

Full raw fastboot/ADB output was captured in the session transcript and summary
in `device_state.md`; the two small DA logs are in `logs/`.

---

## 3. Current state of the tablet (end of 2026-12-25)

See `device_state.md` for the full snapshot.  In short:

- Bootloader **unlocked**; Android **freshly wiped and booted** (setup wizard/setup completed;
  adb enabled, shell uid 2000).
- `preloader_a/b`: stock Oct-14 build `20261014-161156` (never modified this session).
- `lk_b`: `assets/lk_b_hybrid_4m.bin` (hybrid; exact 4 MiB write, run 4aa).
- `lk_a`: `lk_unlock_work/lk_patched_4m.bin` (earlier 3fq test; **new** container with new
  `bl2_ext`).  Slot A is not the boot slot, but if slot **A** were ever selected it could fail
  SBC (the new `bl2_ext` rejects patched `lk`) — see "Open items".
- `seccfg`: `assets/seccfg_lock3_4k.bin` (lock=3, valid digest; run 4ab).
- RPMB: record at `0xffe0..0xffe2` = `Jz8PNRUF` / len 256 / `assets/unlock_sig_<serial>.bin`;
  counter `0x1d82` (7554).
- `misc`: `assets/misc_pre_lktest_512k.bin` (slot B active).
- `userdata`: wiped/formatted; `/data/local/tmp` contents gone; Mi account activation lock
  passed with the account password.
- **Key dependency:** current unlock relies on patched `lk_b` + `assets/private.pem`.
  Restoring stock `lk_b` (or an OTA that reflashes `lk`/preloader) relocks unless the official
  Xiaomi signature is also installed.

---

## 4. Folder contents

```
taiko_unlock_repro/
├── README.md                         this report
├── RUNBOOK.md                        exact repeatable commands (same unit / another unit / rollback)
├── device_state.md                   snapshot of the unlocked tablet (hashes, props, backups)
├── static_analysis_note.md           original static-analysis note (old/new parser evidence)
├── checksums.sha256                  SHA-256 of all key assets + scripts + harness files
├── assets/
│   ├── lk_b_hybrid_4m.bin            final hybrid lk_b container (4 MiB, sha e02809b2…)
│   ├── lk_patched_304_4m.bin         3.0.304 lk container patched by lk-unlock (source of hybrid)
│   ├── stock_lk_b_304_4m.bin         stock OS3.0.304 slot B rollback image
│   ├── stock_lk_a_3050_4m.bin        stock OS3.0.5.0 (April) slot A dump (source of old bl2_ext)
│   ├── seccfg_lock3_4k.bin           seccfg lock=3 image with this unit's valid SEJ digest
│   ├── seccfg_probe_4k.bin           original lock=1 seccfg backup (rollback)
│   ├── misc_pre_lktest_512k.bin      known-good misc (slot B active)
│   ├── unlock_sig_<serial>.bin  256-byte signature for this unit's token
│   ├── unlock_token_<serial>.txt  its base64 token (tag 2 = this unit)
│   ├── private.pem / public.pem      our RSA-2048 unlock key pair (KEEP PRIVATE.PEM SAFE)
│   ├── rpmb_key_da_derived.bin       this unit's DA-derived UFS RPMB key (32 B)
│   └── preloader_stock_20261014_371268.bin  stock preloader reference/rollback (not modified)
├── scripts/
│   ├── build_hybrid_lk.py            rebuild + verify the hybrid container offline
│   ├── sign_token.py                 sign any token with private.pem (raw type-1 RSA)
│   ├── fastboot_raw.py               raw pyusb fastboot client (works around CLI timeout)
│   └── da_write.sh                   wrapper: DA-write a partition (3fj route)
├── brom_da_test/                     self-contained subset of the proven DA write harness
├── fw304/extra_images/               DA_BR.bin + auth_sv5.auth required by the harness
├── logs/                             l1_round4aa_1802.log, l1_round4ab_1821.log
└── root/                             Magisk root work: backups_2026-12-25/ (original boot/vendor_boot/vbmeta/dtbo images), README.md, Magisk APK, patched vendor_boot
```

`brom_da_test/` is the actual working 3fj/3fk da1boot harness from the project,
copied with its hard-coded paths changed to be folder-relative.  It needs the
original project's `mtkclient/` folder as a sibling of this folder (for
`mtkclient/.venv/bin/python` and the `mtkclient` Python package; override
`MTKCLIENT_DIR` / `PYTHON` if moved).

---

## 5. How to reuse it

- **Exact same tablet, same state** (e.g. something went wrong, restore):
  see `RUNBOOK.md` §A — write `assets/lk_b_hybrid_4m.bin` to `lk_b` via
  `scripts/da_write.sh`, write `assets/seccfg_lock3_4k.bin` to `seccfg`, install
  RPMB record (`rpmb_bsg install` with the asset sig/key) or simply use the
  fastboot `oem unlock` path.
- **Another taiko unit on the same build** (clean, preferred): `RUNBOOK.md` §B —
  DA-write only the hybrid `lk_b`, boot it, get that unit's token with raw
  fastboot, sign with `sign_token.py`, then raw fastboot `unlock-with sig.bin`
  (`download:` + `oem unlock`) lets LK itself write `seccfg=3` and the RPMB
  record and trigger the data wipe.  (Per-unit: token/CPUID signature; no need
  for this unit's seccfg or RPMB key.  Path B was not separately run on this
  unit — all its individual mechanisms were verified.)
- **Rebuild the hybrid from stock sources** (if another build or key): run
  lk-unlock v2.0 / lkpatcher on the target firmware's `lk.img` with our public
  key (or a new key), then `scripts/build_hybrid_lk.py` with the stock old
  April container as `--old`.

---

## 6. Pitfalls / notes (important)

1. **Keep `private.pem`.** It is the only key that can sign unlock records
   accepted by the patched LK.  Back it up outside the tablet.  The RPMB key
   file is also unit-specific/sensitive.
2. **UFS write protection:** from booted Android the kernel's write to
   `/dev/block/by-name/seccfg` returned success but was rejected by the UFS
   device (`Sense Key 0x7 ASC=0x27` = write protected).  Always write `seccfg`
   via DA (as in §A) or let LK write it (`oem unlock` in §B).
3. **Stock `fastboot` CLI timed out** on this Mac (silent; `getvar` hung) while
   raw pyusb bulk fastboot (`scripts/fastboot_raw.py`) worked and accepted
   multiple commands in one connection.  If fastboot CLI hangs, use the raw
   script.
4. **Do not flash stock `lk_b`** (or take an OTA) while relying on this unlock:
   stock LK has Xiaomi's modulus, so our RPMB signature fails `cold_verify` →
   RPMB state 4 → relocked.  The official Dec-28 window remains an option for a
   stock-chain permanent unlock later.
5. **After unlock a data wipe is mandatory** (otherwise Android stays at Mi
   logo with the open padlock).  Recovery may print `Couldn't initialize user 0`
   until Android's first normal boot formats `/data`.  If recovery keeps
   returning, flash clean `assets/misc_pre_lktest_512k.bin`.
6. **Activation lock:** after the wipe the setup wizard asks for the Mi account
   password previously bound to the tablet — that is normal FRP/Find-Device
   protection, not a bootloader issue.
7. **Slot A caveat (open robustness item):** slot A still holds
   `lk_patched_4m.bin` (new container with new `bl2_ext`), which would fail SBC
   if slot A were chosen.  To make both slots bootable, write
   `assets/lk_b_hybrid_4m.bin` to `lk_a` as well (e.g. raw fastboot
   `flash:lk_a assets/lk_b_hybrid_4m.bin`, or DA write) — not done in the
   unlock session; `misc` selects slot B.
8. `lk_b`/`seccfg`/`misc` assets are exact-byte images for this build/unit.
   `seccfg_lock3_4k.bin` contains this unit's HACC digest; another unit needs
   its own (DA probe `L1_SEJ_LOCK=3`, or Path B where LK computes it).
