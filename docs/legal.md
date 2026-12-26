# Legal notice, copyright and disclaimer

## Affiliation

This is an independent, unofficial research project. It is not affiliated with,
endorsed by, or sponsored by Xiaomi, Redmi, MediaTek or Google.
All product names, trademarks and registered trademarks are the property of their
respective owners and are used here only for identification.

## What this repository contains (and what it does not)

This repository contains **only our own text, scripts, measurements and
observations**. In particular it does **not** contain or redistribute:

- Xiaomi/Redmi firmware images, ROMs, `lk` / `preloader` / `boot` / `super` /
  `vendor_boot` images or any other part of the stock software;
- MediaTek binaries (Download Agent `DA_BR.bin`, `auth_sv5.auth`, DA XML, etc.);
- decompiled or disassembled listings of vendor code (the docs contain our own
  summary notes, addresses and function names from analysis);
- third-party APKs (Magisk, LSPrivilege, mtkclient, lkpatcher/lk-unlock are linked,
  not redistributed).

To follow the instructions you must obtain the firmware for your own device from
Xiaomi's official channels (or dump it from your device) and use it for
interoperability/repair/educational purposes under your local law. Do not
redistribute vendor firmware from here; link to the official source instead.

The unlock method relies on parsing behaviour observed in the device's own
bootloader and on writing your own key/signature to your own device
(interoperability / research). No Xiaomi or MediaTek code is copied into this
repository, and no cryptographic protection is broken: you replace the trusted key
on your unlocked-so-far device with a key you generate.

## Personal data

All device-specific private data from the original work is excluded or redacted:
device serial number, Mi account identifiers, RSA private key, unit RPMB key,
unlock token/signature files, partition dumps and browser/account sessions. Where
filenames are mentioned in the adapted docs, `<serial>` stands for your unit's
serial number.

## Licenses

- **Our scripts and documentation**: MIT License, see [`../LICENSE`](../LICENSE).
- **`patches/mtkclient-local-changes.patch`**: a patch against mtkclient
  (<https://github.com/bkerler/mtkclient>), which is GPL-3.0. The patch is provided
  under the same terms as the project it patches; it is not standalone code.
- **Third-party tools** (mtkclient, lk-unlock / lkpatcher, Magisk, LSPrivilege,
  Ghidra, AOSP tools, etc.) are not included and remain under their own licenses.

## Disclaimer / risk

Bootloader unlocking, flashing, running pre-auth DA exploits and writing `lk` /
`seccfg` / RPMB / `vendor_boot` are **risky**:

- A wrong write can brick the device or leave it in preloader-only mode (this
  model's preloader does not handshake with the standard mtkclient flow; a
  preloader-only state can mean no fastboot and need specialist recovery).
- Unlocking wipes user data and voids warranty in most regions; some regions have
  legal rules about unlocking; carrier/corporate devices may differ.
- Taking an OTA or flashing the stock `lk.img` again will **relock** the device
  (the stock LK verifies with Xiaomi's modulus) and overwrite `vendor_boot_b`
  (losing root).
- The procedure is specific to the **Redmi Pad 2 (taiko)** and the firmware versions
  described; other models/firmware may differ.
- The token signature tag-2 is per unit (CPUID + UFS hash); a signature made for
  another device will not verify.

Everything is provided **AS IS**, without warranty of any kind. You are responsible
for your device, your data and your backups. Keep your RSA private key safe: the
patched LK trusts only that key for future unlock state.
