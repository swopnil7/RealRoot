# Porting RealRoot to a new kernel build

RealRoot ships one multi-profile exploit binary (`app/src/main/assets/realroot`, built from `app/src/main/assets/timer.c`). Adding support for a phone or firmware build means deriving a `target_profile` from that build's kernel image, adding it to the profile table, mapping its label in the app, and validating it on the device.

The exploit is the same CVE-2026-98260 POSIX CPU timer use-after-free for every profile. Kernel generations differ in symbol addresses, struct layout, slab geometry, trace event offsets and SELinux credential blob placement.

## How profiles are selected

Both the app and the binary read `uname -r`:

- `kernel_match` is matched as a substring of `uname -r`, so a trailing build suffix such as `-4k` or `-ab123456` still resolves.
- If several devices share one GKI image, give each extra profile a `device_match` prefix. It is matched against `ro.product.device` and `ro.product.model`, covering both Realme `RMX...`/`RE6...` and OPPO `CPH...` conventions.
- Pinned profiles are checked first. A generic profile (no `device_match`) is only considered after every pinned profile has been checked, so a pinned entry wins over a generic entry with the same `kernel_match`.
- If no profile matches, the binary prints the unsupported kernel and the known profiles, then exits without touching the kernel.
- The app's `BinaryDeployer` picks the same label independently for display. The binary's choice is authoritative.

Profiles sharing one kernel string with no `device_match` are ambiguous: only the first matching entry in `g_profiles[]` is used. Add a `device_match` pin instead of relying on table order.

## Layouts by kernel generation

The derived profile carries the layout values explicitly. `derive_profile.py` prints the correct values for the image; the table below is only a sanity check.

| Generation | KMI | `task_struct` | `cred` / uid offset | `task->cred` | `k_itimer` / `it` | SELinux cred blob | Trace `bytes_req` / `bytes_alloc` |
|---|---|---|---|---|---|---|---|
| 6.1 | `android14-6.1` | `0x12c0` (max `0x16c0`) | `0xb0` / `4` | `0x838` | `0x108` / `0x78` | `0` (verify from LSM metadata) | `+0x10` / `+0x18` |
| 6.6 | `android15-6.6` | `0x12c0` (max `0x16c0`) | `0xb8` / `8` | `0x820` | `0x108` / `0x78` | `0` (verify from LSM metadata) | `+0x10` / `+0x18` |
| 6.18 | `android17-6.18` | `0x1280` (max `0x1780`) | `0xb8` / `8` | `0x908` | `0x180` / `0xe0` | `0x10` (landlock before selinux) | `+0x18` / `+0x20` |

Notes for 6.18:

- The task allocation is in `dup_task_struct`, not `copy_process`.
- `k_itimer` is 384 bytes. SLUB order depends on the CPU count. With 15 or fewer present CPUs the cache is order 1 (`8192` bytes, 21 objects). A 16+ CPU variant needs order 2 (`16384` bytes), so verify `/sys/devices/system/cpu/present` and update the slab fields if needed.
- The trace event gained `__data_loc_name`, which moves `bytes_req` and `bytes_alloc` by 8 bytes.

Do not copy addresses from a sibling profile. Only copy a profile when the derived output matches it field-for-field and the new kernel differs only in the `uname -r` hash string.

## Step 1: get the kernel image

Use the stock `boot.img` or full OTA for the exact firmware build.

### From a full OTA

1. Extract `payload.bin` from the OTA zip.
2. Dump the boot partition:

```bash
payload_dumper --partitions boot --out boot_out payload.bin
```

3. Extract the kernel from `boot.img`. `unpack_bootimg` from AOSP works for header v0 and v4 images:

```bash
unpack_bootimg --boot_img boot_out/boot.img --out boot_unpacked
```

The kernel is `boot_unpacked/kernel` (some devices put it in `vendor_boot` or `init_boot`; look for the partition containing the `Linux version` string). MediaTek images are often LZ4-legacy compressed; if the extracted kernel starts with the LZ4 legacy magic `02 21 4c 18`, decompress it before deriving. Snapdragon images seen so far are uncompressed.

Verify that the image matches the phone before deriving:

```bash
strings -a Image | grep -m1 'Linux version'
adb shell uname -r
```

The release string must match exactly.

### Optional: OPlus component OTA query

`tools/ota_query.py` queries the OPlus component OTA v3 endpoint for a firmware version. It needs `requests`, `cryptography`, and the public key in `tools/pubkey_in.txt` (or `OTA_PUBKEY_IN`). Pass the phone's exact model and Android/ColorOS versions:

```bash
python3 tools/ota_query.py 'RMX3851_16.0.5.1300(EX01)' \
  --model RMX3851IN --android Android16.0 --coloros ColorOS16 --region IN
```

The response includes the download URL for the OTA package. The helper is optional; a boot image from any other trusted firmware source works the same way.

## Step 2: derive the profile

Requirements:

- Python 3
- `capstone` (`pip install capstone`)
- `vmlinux-to-elf` (set `VMLINUX_TO_ELF` to its checkout directory, or install it where Python can import it)

Run:

```bash
python3 tools/derive_profile.py Image Image.cache.pkl <profile-name> "<uname -r>"
```

Example profile name: `gt6-1701`. The release string must be the exact `uname -r` value. Optional flags: `--slab-order` and `--slab-size` override the default order-1 8 KB slab geometry (use order 2 / 16384 for 6.18 builds with 16+ CPUs), and `--device-match PREFIX` fills the `device_match` pin.

The script:

1. Recovers kallsyms with `vmlinux-to-elf` and caches symbols.
2. Parses the embedded BTF for `task_struct.cred`, `cred.uid`, `sizeof(task_struct)`, `sizeof(cred)`, `sizeof(k_itimer)`, `k_itimer.it`, `cred_security_struct` and the `kmem_cache_alloc` trace event fields.
3. Disassembles and cross-checks:
   - `do_timer_create`: `bl kmem_cache_alloc` followed by `cbz x0` gives the timer call site.
   - `init_posix_timers` / `posixtimer_init`: timer cache size must equal BTF `sizeof(k_itimer)`.
   - `copy_process` or `dup_task_struct`: `bl kmem_cache_alloc_node` gives the task allocation site.
   - `prepare_creds`: loads `task->cred` at the BTF offset and copies `sizeof(cred)`.
   - `cred_init`: cred cache size must equal BTF `sizeof(cred)`.
   - `begin_new_exec`: checks whether timer cleanup runs after fallible exec work. The output must say `PRE-FIX/vulnerable`. If it says `FIXED - do not use`, stop.
4. Parses built-in LSM metadata to compute SELinux's cred blob offset from the configured LSM order.
5. Prints a ready `struct target_profile` initializer plus the profile-dependent constants.

Review the printed output before using it:

- `PRE-FIX/vulnerable` must be present.
- `begin_new_exec calls` should show `posix_cpu_timers_exit` after `exec_mmap` or `set_mm_exe_file`/`exec_task_namespaces`.
- BTF sizes, `task->cred`, `cred.uid`, `k_itimer.it`, trace offsets and LSM order should match the generation table or show the expected new layout.
- `task_alloc_site` should name `copy_process` on 6.1/6.6 and `dup_task_struct` on 6.18 unless the image changed.

If the kernel has no embedded BTF or kallsyms recovery fails, the script raises an error; do not guess the missing values.

## Step 3: add the profile to the exploit

In `app/src/main/assets/timer.c`:

1. Add `static const struct target_profile profile_<name>` next to related profiles, using the derived output.
2. Set `device_match` when the kernel string is shared with another device. Use the model prefix reported by the phone (`RMX...`, `RE6...`, or `CPH...`). Leave it `NULL` for a unique kernel string.
3. Add the profile to `g_profiles[]`. Pinned profiles are checked first regardless of position, but keeping them next to their kernel siblings makes the table easier to review.

Rebuild the binary asset:

```bash
$NDK/toolchains/llvm/prebuilt/<host>/bin/clang \
  --target=aarch64-linux-android21 -O2 -Wall -Wextra -Wno-unused-result -pthread \
  app/src/main/assets/timer.c -o app/src/main/assets/realroot
```

## Step 4: update the app and docs

- `app/src/main/java/com/swopnil7/realroot/shizuku/BinaryDeployer.kt`: add the kernel release constant and the `profileLabel` mapping. If the release string is shared and the label differs by device, add the same `ro.product.device` / `ro.product.model` check used by the binary.
- `app/src/main/java/com/swopnil7/realroot/ui/screens/AboutScreen.kt`: add the profile and kernel release to the Supported devices list.
- `README.md`: add the device/kernel row to the supported devices table.
- `CHANGELOG.md`: record the new device/build.
- Run `./gradlew testDebugUnitTest assembleRelease`.

## Step 5: verify on the phone

Never mark a build supported from static analysis alone. Test on the real device with Shizuku and one of the supported root managers installed.

Run the safe diagnostics in About > Developer options > Binary diagnostics, in order:

1. **Target**: prints device, kernel, selected profile and timer site. Confirm the profile label and addresses match the derived profile.
2. **Probe**: traces timer allocations and votes on the slab base. No plant writes.
3. **Leak**: runs calibration and credential leak. No plant writes and no root granted.
4. **Fake**: run from Home with **Root now**. This is the full fake-credential and KernelSU late-load chain.

Only after target, probe and leak look correct should you run fake. A failed fake run can panic and reboot the phone (it is temporary, not a brick). If the log reports base calibration failed, reboot and retry rather than immediately running fake again. Never kill a parked exploit process after a failed run; reboot cleans it up.

Success is a `KSU_LOADED` marker plus a working `su` check in the app. Record the verified build in the README and changelog.

## Shared GKI images

Several phones ship the same GKI kernel image. Add a pinned profile only when the label differs:

| Kernel release | Profiles |
|---|---|
| `6.1.157-android14-11-o-g00d81d97d759` | `gt6t-1310`, device-pinned `p3pro-1300` |
| `6.1.157-android14-11-o-gfa18a61ca1b1` | `gt6-1701`, device-pinned `k13-1701` |
| `6.1.172-android14-11-o-gf87ad508a2ff` | `p3ultra-1702`, device-pinned `reno13-1701` and `rmx5120-cos17` |
| `6.6.118-android15-8-...` | one profile per release string, shared layout |

If a new device reports an already-supported release string and the generic profile already matches its layout, it only needs the README/About device list updated. Derive from its boot image first if there is any doubt about the shared layout.

## Checklist

- [ ] Exact stock kernel image obtained and version string verified against `uname -r`.
- [ ] `derive_profile.py` reports `PRE-FIX/vulnerable` and plausible BTF/LSM/trace values.
- [ ] Profile added to `timer.c` and `g_profiles[]`; `device_match` set if the kernel string is shared.
- [ ] Binary asset rebuilt.
- [ ] `BinaryDeployer`, About supported devices, README and CHANGELOG updated.
- [ ] Unit tests and release build pass.
- [ ] Target, probe, leak and fake verified on the real device.

## Tools

- `tools/derive_profile.py`: derive a `target_profile` from a GKI `Image`.
- `tools/ota_query.py`: optional OPlus component OTA lookup.
- `tools/survey/`: read-only on-device survey kit for collecting kernel data when a firmware image is not available. Survey output can guide a tentative profile, but static derivation from the stock image and on-device validation are still required.
