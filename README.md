# Unlocking the bootloader on Sharp AQUOS R2 compact

> **[中文版](README_zh.md)** | English

Notice: this was assisted by DeepSeek V4.1 Flash 1017/1214!

This was possible thanks to a lot of people — see [Credits](#credits)!

## 1. Update to the latest firmware

The root exploit is adapted only to the latest firmware, so update first.
[OTA list](https://gist.github.com/transaero21/2c36a23a6d845a0af90d958070b43a19)
(build -> build and package URL).

Download the package for your build into `local-ota/packages/` (use the
filename from the URL), or start the proxy without `--offline` so it downloads
the package from Google.

```sh
python3 -m pip install cryptography protobuf
python3 local-ota/ota_proxy.py --offline --listen 0.0.0.0 --port 8443
```

In a second terminal:

```sh
adb reverse tcp:8443 tcp:8443
adb shell settings put global http_proxy 127.0.0.1:8443
adb shell am start -a android.settings.SYSTEM_UPDATE_SETTINGS
```

Press **Check for updates** and install. The phone clock must be on or after
`2025-05-14`.

The proxy answers the checkin with the cached Sharp response and serves the
package from `local-ota/packages/<original-filename>.zip`. Without
`--offline` it downloads the original URL when the file is missing. Packages
are resolved by filename, so the map needs no edit.

After the update:

```sh
adb shell settings put global http_proxy :0
adb reverse --remove tcp:8443
```

Google can blacklist the keychain entry used by the proxy. If the update check
fails, factory-reset the phone, do not connect it to Wi-Fi, and run the proxy
before the first checkin.

## 2. Enable OEM unlocking

In **Developer options**, tick **OEM unlocking**. This is not just a UI switch:
it writes the OEM-unlock bit to the `frp` partition, and the bootloader reads
that bit before it accepts `fastboot flashing unlock`.

Turn it on before flashing the ABL. With it off, Android writes the bit back to
`0`, and Fastboot refuses the unlock.

## 3. Temporary root

The exploit is a [GhostLock](https://github.com/hsh114514) (CVE-2026-43499)
adaptation to 4.9 kernels, reversed from hsh114514's work.

`make -C root` needs the Android NDK. Set `NDK=/path/to/ndk` if it is not in
the default location.

```sh
make -C root
adb push out/root-sharp-r2c /data/local/tmp/root-sharp-r2c
adb shell chmod 755 /data/local/tmp/root-sharp-r2c
adb shell /data/local/tmp/root-sharp-r2c root
adb shell "su -c 'id'"
```

Expected: `uid=0(root) gid=0(root)`. Root lives in tmpfs, so a reboot removes
it.

## 4. Enter EDL

Sharp's own updater enters EDL by writing the `NBSOFTUPDATEENABLED` marker into
`shdiag` (area 3, offset `0x60`). On the next boot ABL sees it, selects the
`IMEI_LOADER` boot mode, and hands off to Qualcomm EDL instead of Android.
`shdiag.py` writes the marker, re-encrypts the block, and updates its SHA-1
table, so the patched image is accepted.

The root daemon cannot create files in `/data/local/tmp`, so the dump goes to
`/dev/kf/stage` and is pulled from there. Writing the patched image back works
directly from `/data/local/tmp`.

```sh
adb shell "su -c 'dd if=/dev/block/by-name/shdiag of=/dev/kf/stage/shdiag.bin bs=4096'"
adb pull /dev/kf/stage/shdiag.bin shdiag.bin

./edl/shdiag.py enable shdiag.bin -o shdiag_edl.bin
adb push shdiag_edl.bin /data/local/tmp/shdiag_edl.bin

adb shell "su -c 'dd if=/data/local/tmp/shdiag_edl.bin of=/dev/block/by-name/shdiag bs=4096'"
adb reboot
```

The phone enumerates as Qualcomm EDL (`05c6:9008`). The marker stays set until
step 7.

## 5. Load the Firehose programmer

[Katana](https://github.com/Daniel224455/katana) is a BootROM exploit
(CVE-2021-30327) that makes the phone accept a test-signed Firehose programmer.
Its payload comes from
[sdm845-payloads](https://github.com/Daniel224455/sdm845-payloads).

Build the payload (needs `aarch64-elf-gcc`):

```sh
git clone https://github.com/Daniel224455/sdm845-payloads
cd sdm845-payloads
make PAYLOAD=coyote
python3 main.py -s sdm845 -p coyote
```

This produces `sdm845-exploit-coyote.elf`. Then clone Katana and run it with
that payload and the programmer from `assets/`:

```sh
git clone https://github.com/Daniel224455/katana
cd katana

python3 katana.py -s sdm845 \
  -e /path/to/sdm845-payloads/sdm845-exploit-coyote.elf \
  -f /path/to/sharp-pucci-unlock/assets/prog_firehose_ddr_845.elf
```

Wait for `Loader uploaded successfully` and `Exploit finished!`. The phone stays
`05c6:9008`, now in Firehose mode.

## 6. Flash the unlock ABL

[edl](https://github.com/bkerler/edl) is the Firehose client
(`pipx install edlclient`).

```sh
edl w abl_a assets/abl-unlock.img
edl w abl_b assets/abl-unlock.img
```

Both slots are written because the active slot can change.

If OEM unlocking could not be ticked in Android, set the same bit in EDL:

```sh
edl r frp frp.bin
python3 - <<'PY'
p = "frp.bin"
b = bytearray(open(p, "rb").read())
b[-1] = (b[-1] & ~1) | 1
open(p, "wb").write(b)
PY
edl w frp frp.bin
```

Only the last byte changes. Fastboot reads it once at startup, so do this
before step 8.

## 7. Leave EDL

Clear the marker so the next boot goes to Android:

```sh
edl rs 6 512 shdiag_now.bin
./edl/shdiag.py disable shdiag_now.bin -o shdiag_off.bin
edl w shdiag shdiag_off.bin
edl reset
```

If the marker stays set, every boot returns to EDL.

## 8. Unlock

The unlock ABL carries a different AVB signature than the stock ABL (the
mismatch is in the AVB chain, not in Secure Boot), so AVB verification fails
and the system does not boot after `edl reset`. The bootloader marks the active
slot unbootable, which shows as the LED blinking in R-G-B-W (red, green, blue,
white) order. Enter Fastboot mode manually by holding the Power key and
Volume Up (+) until the device starts.

```sh
fastboot flashing unlock
```

Confirm on the phone with the volume keys; this wipes user data. Unlocking
disables verification enforcement, so select the slot that holds the system and
check the state:

```sh
fastboot set_active a
fastboot getvar unlocked
```

Expected: `unlocked: yes`; use `b` with `set_active` if the system is installed
in slot B. Reboot with `fastboot reboot`.

If the engineering ABL is kept, AVB can also be disabled by flashing vbmeta.

If Fastboot refuses the unlock, the OEM-unlock bit is off; tick it in Android
(step 2) or set the byte in EDL (step 6).

## Credits

- [Ruyue-Kinsenka](https://github.com/Ruyue-Kinsenka) — Unlockable ABL
- [hsh114514](https://github.com/hsh114514) — GhostLock, CVE-2026-43499 for 4.9 kernels
- [Daniel224455](https://github.com/Daniel224455) — Katana, CVE-2021-30327 for SDM845
- DeepSeek V4.1 Flash 1017/1214 — I love opensource LLM :3
