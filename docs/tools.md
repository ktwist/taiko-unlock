# Tools used

None of these are bundled in this repository (except the scripts in `scripts/`).
Install them from their own sources; licenses remain their authors'.

| Tool | Used for | Source / notes |
|---|---|---|
| **adb** (Android platform-tools) | device shell, reboot to EDL/fastboot, package management, debloat | Google, Apache-2.0; `/opt/homebrew/bin/adb` on macOS in the original work |
| **Python 3** + `pyusb` | `fastboot_raw.py`, DA harness, builders | `pyusb` (BSD) needed for raw USB fastboot. The original work used an `mtkclient` venv (it ships pyusb). `capstone` (BSD) for `build_*.py` |
| **openssl** | `sign_token.py` reads the RSA private key (`openssl rsa -text`); key generation | system package |
| **mtkclient** | MediaTek DA / partition read-write helpers, DA XML patching experiments | <https://github.com/bkerler/mtkclient> (GPL-3.0). **Not vendored**; local changes used in this work are in [`patches/mtkclient-local-changes.patch`](../patches/mtkclient-local-changes.patch) (apply with `git apply` to your checkout). Note: on this tablet the stock preloader does not handshake with mtkclient's usual flow — the DA exploit harness is what talks to the DA. |
| **lk-unlock v2.0 / lkpatcher** (liblk) | patch `lk.img`: replace Xiaomi's RSA modulus with your public key and prepend the override cert2 block (`.2.4`/`.2.1` hashes) | <https://github.com/georgiynesterov/lk-unlock> (v2.0) and `lkpatcher` from <https://github.com/R0rt1z2/liblk>. Used on your own `lk.img`. |
| **Magisk** (v31.1, 31100) | root: patch `vendor_boot.img`, flash to `vendor_boot_b` | <https://github.com/topjohnwu/Magisk> (GPL-3.0). Patch **vendor_boot**, not boot (boot has no ramdisk on this firmware). |
| **LSPrivilege** (v1.2) | per-boot temp root (CVE-2026-43499) used to run the RPMB install helper on Android | <https://github.com/LSPosed/LSPrivilege> (GPL-3.0). The CLI/APK binary and a matching kernel-profile file are not included; build/obtain them for your firmware. |
| **rpmb_bsg.c** / **opentest.c** (this repo) | on-device RPMB/BSG helper (C): `rpmb_bsg read/counter/install` through `/dev/bsg`; built statically for aarch64 (e.g. `zig cc -target aarch64-linux-musl -O2 -static`) | our code, in `scripts/unlock/` |
| **Ghidra** (12.2) | static analysis of preloader / `bl2_ext` / `lk` / DA (results summarized in docs/static-analysis.md; no decompiled code shipped) | <https://github.com/NationalSecurityAgency/ghidra> (Apache-2.0) |
| **lpunpack / simg2img** (AOSP `otatools`) | unpack `super.img`, sparse↔raw conversion | AOSP |
| **payload_dumper** | unpack Android OTA `payload.bin` | e.g. <https://github.com/ssut/payload-dumper-go> or any payload dumper |
| **payload_range_fetch.py** (this repo) | fetch a single image (e.g. `preloader_raw`) out of a Xiaomi recovery ROM `payload.bin` by HTTP Range without downloading the whole ROM | our script, `scripts/util/` |
| **7-Zip / tar / unzip** | unpack fastboot `.tgz` and OTA `.zip` ROMs | standard |
| **fastboot CLI** | not usable here in practice — the stock CLI timed out against this bootloader; `fastboot_raw.py` (pyusb raw bulk fastboot) is used instead | — |

## Notes on local patches and helpers

- `patches/mtkclient-local-changes.patch`: small local modifications (DA `v6.py`
  custom-command extension, FUSE fallbacks, preloader length guard, GUI tweaks) used
  during the experiments. Apply to a matching mtkclient checkout; it is derivative
  work of mtkclient (GPL-3.0).
- `scripts/unlock/scripts/fastboot_raw.py`: alternative raw fastboot client over
  pyusb (VID `18d1`, PID `d00d`); works when the stock CLI hangs. No fastboot CLI
  necessary.
- `scripts/util/payload_range_fetch.py`: HTTP Range reader for Xiaomi recovery
  ROM `payload.bin` (used to pull a newer preloader for comparison). Needs the ROM
  URL as argument; it downloads only the requested bytes.
- On-device steps use only `adb shell` / `su` tools (`pm`, `cmd package`, `am`,
  `dumpsys`, `settings`, `/proc/stat`, `/proc/interrupts`).
