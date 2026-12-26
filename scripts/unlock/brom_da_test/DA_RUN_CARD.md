# Run card — da_sla_auth_test.py (SPFT-mirroring SLA sequence)

Purpose: determine whether the firmware's `auth_sv5.auth` satisfies the
DA's XML SLA gate when delivered in the SP Flash Tool order, on both
DA builds. Read-only (`printgpt` only; no flash writes, no erase, no
seccfg).

Cost per run: ~4 min + one tablet wedge (Power + Volume Up recovery
afterwards). Two runs planned (oct, then apr).

## Pre-flight

1. **Recover the tablet** if it's in DA mode: hold Power + Volume Up
   10–15 s until it boots to Android.
2. Tablet connected over USB; I verify: `adb get-state`, build
   fingerprint, `locked=1`, green boot, SELinux Enforcing.

## Run 1 — October DA (default)

Me (background, unconfined — required for libusb):

```
mtkclient/.venv/bin/python brom_da_test/da_sla_auth_test.py --variant oct
```

Then `adb reboot edl`; auto-connect ~6 s. Flow:

1. DAA passes (proven), DA stage 2 boots,
2. `DA XML SLA is enabled`,
3. **step 0:** `GET-DEV-INFO` (device challenge — logged),
4. **allinone full auth file** (SPFT order),
5. validation probe + re-sync + bounded `get_hw_info` after the upload,
6. **flash-policy full auth file** → same validation,
7. **flash-policy last 0x100** → same,
8. **allinone last 0x100** → same,
9. dummy baseline (known-locked comparison).

All verdicts in `/tmp/slatest.log` + the main log.

### Reading the results

- Any candidate where the **bounded `get_hw_info` returns data**
  (not timeout/error): the DA XML SLA gate was passed with the auth
  file — session authenticated; `printgpt` follows automatically as
  the end-to-end proof.
- All candidates rejected + dummy also rejected: the auth file is not
  the DA SLA credential in this delivery form; the SV5 format itself
  (or a decryption step) is the missing piece.
- `get_dev_info` timing out at step 0: the challenge step is the
  blocker; different diagnosis.

## Parse-wall fix (2026-12-18) — get the challenge, no crash

The Dec-17 runs (v9b/v9c) reached the DA, uploaded the auth file, then
crashed with `KeyError: 'rnd'`. Cause: taiko's `GET-DEV-FW-INFO` answer
is a **binary** structure, but stock mtkclient only parses the old
**XML** form, so `get_dev_info()` returns `{}` and stock `upload_da()`
does `self.dev_info["rnd"]` → KeyError (and `rsakey` is `None` →
`rsakey.key` would AttributeError right after).

The harness now:

1. captures the **full** DEV-FW-INFO payload (earlier logs truncated it
   at 200 bytes and only to `/tmp`, which was lost),
2. parses it best-effort: full hex, ASCII runs, a TLV walk, and the
   **rnd candidate** = the 16 bytes after the `03 10` marker,
3. **persists** raw `.bin` + parsed `.txt` to `brom_da_test/logs/`,
4. **exits cleanly** (`SystemExit 0`) instead of hitting the stock
   crash — because we have no Xiaomi SLA RSA key to sign the challenge
   with (the key wall is unchanged; this only turns the crash into data).

### Fastest: capture the challenge only (recommended first)

```
mtkclient/.venv/bin/python brom_da_test/da_sla_auth_test.py --variant oct --capture-challenge
```

Then `adb reboot edl`. It fetches + parses + dumps the challenge and
stops **before** the (known-failing, slow, wedging) SLA sweep. Look for
the `[challenge]` block in the log and the new
`brom_da_test/logs/dev_fw_info_<ts>.bin/.txt`. Paste the `raw_hex` back
— with the full bytes I can pin the exact field layout.

The full sweep (Runs 1/2 below) still works and now also dumps the
challenge and exits cleanly at the end instead of crashing.

## Run 2 — April DA (version-gate + vulnerable-build test)

After recovery:

```
mtkclient/.venv/bin/python brom_da_test/da_sla_auth_test.py --variant apr
```

Same flow with the 2025-11-05 build (custom version 2). Outcomes:

- Stage 1 accepted → **OTP minimum ≤ 2** → the pre-fix build is
  loadable; with `--devinfo-first`/candidate results we also learn
  whether its SLA behaves like mtkclient expects.
- Stage 1 rejected (`0x7024`/version) → OTP minimum is 3 → April DA
  closed; October DA is the only target.

## Cleanup (after each run)

- Terminate the client (I do), power-cycle the tablet if wedged,
- verify: boots normally, `locked=1`, green boot, SELinux Enforcing,
- no helper files, no persistent changes.

## After both runs

The results decide the DA-research branch: either an authenticated DA
session (research surface opens; write steps separately gated) or a
proven closure with the exact failing gate documented.
