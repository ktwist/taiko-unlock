> *Adapted from the internal research tree. Paths like `assets/…`, `lk_unlock_work/…`,
> `notes/…`, `fw304/…` refer to files you build or extract locally from your own device/ROM
> (none of the vendor binaries are shipped here). See `README.md`, `docs/tools.md` and
> `scripts/unlock/README.md`.*

# Creative combo — old-parser SBC override via the bl2_ext slot (2026-12-25 evening)

Question from the user: no new online progress; find a combination of what we
already have that can unlock without the Xiaomi signature.  Result: a concrete
new chain that needs **no Xiaomi key and no eng preloader** — only one `lk_b`
write (recoverable) to test.

## 1. Key realisation: the verifier that rejected patched LK was the *new
## bl2_ext*, not the preloader

- The preloader verifies only the `bl2_ext` sub-image of the `lk_b` container
  (`cert verify, part = lk_b, img = bl2_ext...ok`), then jumps to it.
- `bl2_ext` (LK_AS_BL2_EXT) is what scans the container for `lk`, verifies it
  (`[SEC] lk cert chain vfy pass`, `[SEC] image lk header auth pass`, `image lk
  auth pass`) and loads it to `0xffff000050f00000` (`seccfg=3` boot log lines
  `lkimagenamefound...lkcertchainvfypass...Load'lk_b'partitionto0x...50f00000`).
- 3fv wrote `lk_patched_4m.bin` = 3.0.304 container with only the `lk` group
  patched (lkpatcher override cert2 + our modulus).  Its `bl2_ext` group is
  the new OS3.0.304 bl2_ext → its **new cert2 parser** rejected `lk` → loop.
  So "stock preloader rejects patched LK" is really "new bl2_ext's parser
  rejects it"; swapping the `bl2_ext` group changes the verifier while the
  stock Oct-14 preloader stays untouched.

## 2. Static evidence: old (April) sec-lib parser honours the override block

New parser (3.0.304, `fw304/.../preloader_taiko.bin`, audit
`new_findings/preloader_sbc_cert2_audit.md` + re-checks): after signature
verify `func_23e4ba` rebases the field cursor to the signed TBS
(`_DAT_002f9f1c = _DAT_002f9f20`), so a prepended lkpatcher `a0 58` block is
never read for `.2.4`/`.2.1`.

Old parser (April, `patchdiff/preloader_taiko_3050_prefix.bin`, build
20260413-184711; Ghidra project `preloader_diff` program `os3050.bin`,
decompiles `ghidra_out/preloader_apr_sbc/`):

- `FUN_0023e8fe` sets `_DAT_002f9f1c = param_1 + param_1[0xd]` (cert2 payload
  start) **once**; no function in the cert2 path rebases it.
- Field extraction `FUN_0023e2d4` always restarts from `_DAT_002f9f1c` and
  scans with `FUN_0023ec9e` (mode 0 walker: descends constructed TLVs, skips
  primitives).  A prepended `a0 58` block is therefore entered and its OIDs
  `.2.4` (id 10) and `.2.1` (id 5) are found **before** the genuine TBS
  fields; both use BIT STRING type 3, matching lkpatcher's
  `OID + 03 21 00 + 32 B` override encoding.
- Signature pass `FUN_0023e5b4` tolerates the prefix: from payload start it
  retries `FUN_0023ee18(0x30, ..., mode 0)` in a loop (`LAB_0023e63e`) until
  the first `0x30` SEQUENCE (the genuine outer cert, skipping the `a0` block
  and its children), enters it, takes the next `0x30` as TBS and verifies the
  genuine RSA-PSS signature over it (`FUN_00240178`/`40196`/`401b6`).
- This is the `earth-sbc-bypass`/lkpatcher-override vulnerable shape, unlike
  the Oct-14 parser.

Old bl2_ext (`lk_slots_2026-12-15/lk_a.bin` group at 0xf4d10: image
1,187,744 B sha256 7618babd…, cert1 1733 B, cert2 982 B; carve to
`/tmp/bl2_3050.bin`, Ghidra project `bl2_3050_analysis`, decompiles
`ghidra_out/bl2_3050_dec/`): cert-chain verify `FUN_ffff000062f7b5ec` calls
cert2 parser `FUN_ffff000062f7ed48`, which sets the saved cursor
`_DAT_ffff0000630cc388/390 = param_1 + header[0x34]` (payload start) once and
uses a separate working copy (`0x630cc648/650`) for the SPKI scan — same
old layout, no TBS rebase in the function.  Old cert2 fields match the new
ones used by preloader checks: `.2.2` = 1, `.2.9` = 0, `.3.2` = 1; old cert1
`.1.1` root-key hash == efuse anchor `d1d93cd4…c691` (same as all taiko
builds; checked the 524-B payload pattern in old/new/OS4/OS3.0.311 preloaders).
Still to confirm on device (one test).

## 3. Combo A (first test, low risk): hybrid `lk_b` container, stock preloader

Build an `lk_b` container = new 3.0.304 container (our existing
`lk_unlock_work/lk_patched_4m.bin`) with its `bl2_ext` group replaced by the
**old April bl2_ext group** (old `bl2_ext` + old cert1 + old cert2 sub-images
from `lk_a.bin`).  Keep the new `lk` group patched (override cert2 + our key),
and new aee/dtbs.

Chain: stock Oct-14 preloader verifies old genuine `bl2_ext` (new parser,
genuine hashes/version 1 → pass) → old bl2_ext verifies patched `lk` with old
parser → override block supplies our `.2.4`/`.2.1` hashes → patched LK boots.

1. Hybrid container **built offline**: `lk_unlock_work/lk_hybrid_bl2old_4m.bin`
   (4 MiB, sha256 e02809b2…559ebb; groups: lk = patched 3.0.304 `lk` +
   cert1 + 1072-B override cert2, bl2_ext = old April `bl2_ext` 1,187,744 B
   + old cert1/cert2, aee/dtbs = new).  Verified: every cert2 `.2.1`/`.2.4`
   equals SHA-256 of the 16-byte-padded payload / header; old bl2_ext body
   and its cert group byte-identical to `lk_a.bin`; headers differ only in
   size.  Same 0x200-byte headers, 16-byte padding (earth `sbc_craft.py`
   rebuild pattern).
2. Backup exists: `lk_slots_2026-12-15/lk_b.bin` (stock 3.0.304).
3. Write hybrid to `lk_b` with the proven DA 4 MiB write (3fj rounds +
   `L1_WRITE=lk_b`), power cycle.
4. Success = patched LK boots (fastboot/ADB up, not Mi-logo loop).  Then
   offline unlock without Xiaomi: `fastboot oem get_token`; build raw RSA sig
   with `lk_unlock_work/private.pem` over the PKCS#1 type-1 padded base64
   token (cold_verify only checks tag 2 = CPUID/UFS hash); `fastboot stage
   sig.bin` + `fastboot oem unlock` (writes seccfg 3 + RPMB record), or from
   temp root `rpmb_bsg install sig.bin key.bin` + write
   `brom_da_test/readouts/seccfg_lock3.bin`; reboot → `getvar unlocked: yes`.
5. Failure (Mi-logo loop) = restore stock `lk_b` with cold-preloader DA write
   (`run_l1_cold.sh`, proven 3fx); no state lost.

Caveats: cross-version mix (old bl2_ext + new lk/dtb); if old bl2_ext rejects
new `lk` group/boot tags or old parser differs, go to Combo B.

## 4. Combo B (fallback, more capable): full April boot chain

- Write the official April preloader (`patchdiff/preloader_taiko_3050_prefix.bin`,
  371,308 B, build 20260413-184711) to the preloader partition(s) (dump both
  `preloader_raw_a/b` first; `preloader_raw_b.img` backup exists; note
  `preloader_raw_b` dm is read-only (`blockdev --getro 1`) — use DA/underlying
  partition or clear ro).  Root anchor same → BROM SBC expected to accept;
  BROM rollback/version check untested.
  Then use the old 3.0.5.0 container (`lk_a.bin`) with old `lk` patched by
  lk-unlock (old modulus at 0xD2BE3 per `scan_lk_a.txt`), or patch old
  `bl2_ext` itself (old preloader verifies it with old parser → override
  cert2 lets us modify bl2_ext to skip `lk` verification).
- Extra capabilities of the April preloader (new, from decompile
  `dec_apr/FUN_00208ec4_208ec4.c`): pre-DA USB commands **0xD0 READ16, 0xD1
  READ32, 0xD4 WRITE32** (also 0xA1/0xA2; whitelist `FUN_00236364`/`236304`):
  writes allowed only WDT `0x10007000..0x10008000`, `0x1001a080..84`
  (`misc_lock` area 0x1001a080+0x80 = 0x1001a100), `0x0..5`; reads add eFuse
  window `0x11f10000..0x11f11000` (mtkclient `efuse_addr`).  So old preloader
  gives a pre-DA raw eFuse dump and MMIO pokes; WDT/misc_lock not needed for
  unlock but eFuse dump could reveal OTP versions/fields.
- Old build likely predates the Oct-14 sec-lib rewrite that (probably) fixed
  CVE-2026-68669 (dateReserved 2026-07-31); downgrading reopens that lane
  (old preloader 0x2095f8/0x209686 handlers + old sec lib).

## 5. Other combos noted (not needed if A/B works)

- **DA custom code exec → jump to patched LK directly**: custom DA2 (3fk)
  could read patched LK from flash into RAM and jump to it, bypassing preloader
  + bl2_ext verification entirely; feasibility unknown (LK expects bl2_ext /
  boot-tag state); keep as speculative lane.
- **After patched LK boots**: seccfg=3 + our own RPMB record from temp root
  `rpmb_bsg` (key <unit-rpmb-key>, record layout in `notes/temp_root_uses_2026-12-24.md`
  §4) is already ready; no fastboot needed.
- `seccfg=3` alone stays useless (resolved = 4 while RPMB = 4; policy tables
  identical in all 5 builds — already recorded 12-25 01:00).

## 6. Open checks / next actions

1. ~~Offline: assemble hybrid container (Combo A)~~ done (artifact above);
   optionally build old-patched-LK (Combo B/A2) if lk-unlock can be rerun on
   the April LK (modulus 0xD2BE3).
2. Device (one run): backup `preloader_raw_a` if going to B later; write
   `lk_hybrid_bl2old_4m.bin` to `lk_b`, power cycle, observe; rescue = stock
   `lk_b`.
3. If A boots: generate our own unlock signature, install, verify
   `getvar unlocked: yes`.  If A fails: Combo B (preloader downgrade) or
   static check of old bl2_ext parser.
4. Optional research: old preloader eFuse dump via 0xD1 (if B) and
   CVE-2026-68669 old-build audit.

No device run and no flash write this session; files only.

## 7. Result — verified on device (2026-12-25 18:00–20:00)

- **Combo A works.** Run 4aa wrote `lk_hybrid_bl2old_4m.bin` to `lk_b` (DA 1074/1074,
  `l1_round4aa_1802.log`); the tablet booted Android normally (slot B, stock
  Oct-14 preloader, old April `bl2_ext` accepted the patched `lk` with the
  lkpatcher override cert2).
- Temp root installed the unlock record: `rpmb_bsg install
  /data/local/tmp/unlock_sig.bin /data/local/tmp/rpmb_key.bin` → `sig_len=256
  result=0`, counter 7551→7554; readbacks matched. Signature =
  `lk_unlock_work/unlock_sig.bin` (raw RSA over PKCS#1 type-1 padded
  `unlock_queries/get_token.txt` base64 token with `lk_unlock_work/private.pem`).
- Android block-device write to `seccfg` silently failed: dmesg `sdc Sense Key 0x7
  ASC=0x27/ASCQ=0x1` (write protected) on sdc21 → use DA. Run 4ab wrote
  `brom_da_test/readouts/seccfg_lock3.bin` to `seccfg` (DA 1074/1074,
  `l1_round4ab_1821.log`).
- Boot showed Mi logo with **open padlock** but hung; fastboot (Vol-Down + Power)
  verified via raw pyusb: `getvar:unlocked` = `OKAYyes`, `oem lks` = `0`,
  `getvar:current-slot` = `b`. (`fastboot` CLI timed out on this Mac; raw
  pyusb bulk fastboot commands work and allow multiple commands.)
- Wipe/boot: raw fastboot `erase:userdata`; reboot entered HyperOS Recovery
  ("Couldn't initialize user 0"), Wipe Data; `adb reboot` kept landing in
  recovery because `misc` held a recovery boot command → flashed clean
  `misc_pre_lktest.bin` over raw fastboot (`download:` + `flash:misc`) → reboot →
  Android welcome screen; bootloader unlocked (`ro.boot.flash.locked=0`,
  verifiedbootstate orange) and Android boots. Userdata is fresh (setup wizard;
  `/data/local/tmp` tools gone; adb debugging not enabled yet — USB MTP 2717:ff40).
- Artifacts kept: `lk_unlock_work/{lk_hybrid_bl2old_4m.bin,unlock_sig.bin,private.pem}`,
  stock `lk_slots_2026-12-15/lk_b.bin`, `brom_da_test/readouts/misc_pre_lktest.bin`.
  Note: unlocking depends on the patched LK + our key; restoring stock `lk_b`
  (or an OTA) relocks unless the official Xiaomi signature is later installed.
