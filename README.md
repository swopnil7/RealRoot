# RealRoot

**One-tap temporary root for supported Realme phones. No bootloader unlock. No patched boot image. No PC.**

RealRoot uses a kernel timing exploit to load KernelSU in memory and hand you root until you reboot. Nothing permanent is changed on the phone: reboot (or tap **Turn off root & reboot**) and root is gone.

> **Derived from upstream TimerRoot by boXken, based on the original CVE-2026-98260 exploit by YuKongA et al.** RealRoot is maintained by [swopnil7](https://github.com/swopnil7) and supports the GT6T, GT6, GT7, GT 7 Pro, GT 7T, Realme 16, Realme 16 Pro, C100x, P3, P3 Pro, P3 Ultra, P4, OPPO K13, OPPO K13 Turbo, OPPO K14 Plus 5G, OPPO Reno13 and OPPO Reno14. More devices will be added over time.

> **Use on a phone you own.** Root is temporary and nothing permanent is flashed. A failed run may reboot the phone once; auto-root won't keep retrying after an unfinished attempt.

## Supported devices

| Device | Kernel |
|---|---|
| Realme GT6T (RMX3853) | `6.1.141-android14-11-o-gf61012bbfa24`<br>`6.1.157-android14-11-o-g00d81d97d759`<br>`6.1.157-android14-11-o-g81a959b30460`<br>`6.1.157-android14-11-o-gfa18a61ca1b1` |
| Realme GT6 (RMX3851) | `6.1.157-android14-11-o-gb97151f644be`<br>`6.1.157-android14-11-o-gfa18a61ca1b1` |
| Realme P3 (RMX5070) | `6.1.157-android14-11-o-g8efbdb60faf9`<br>`6.1.157-android14-11-o-g459d796344bf` |
| Realme P3 Pro (RMX5032) | `6.1.157-android14-11-o-g00d81d97d759`<br>`6.1.157-android14-11-o-ga6a5f9ef684f` |
| Realme P3 Ultra (RMX5030) | `6.1.157-android14-11-o-gb2e0d6cd47c6`<br>`6.1.172-android14-11-o-gf87ad508a2ff` |
| Realme P4 (RMX5110) | `6.1.157-android14-11-o-g27a80b5f4580`<br>`6.1.157-android14-11-o-ga11e33d2fead` |
| Realme GT7 (RMX5061) | `6.1.157-android14-11-o-g78d995d4a8ab`<br>`6.1.172-android14-11-o-gda8dce8b8555` |
| OPPO K13 (CPH2729) | `6.1.157-android14-11-o-gfa18a61ca1b1` |
| OPPO Reno13 5G (CPH2689) | `6.1.157-android14-11-o-gbf9fbdc161f1`<br>`6.1.172-android14-11-o-gf87ad508a2ff` |
| OPPO Reno14 5G (CPH2737) | `6.1.157-android14-11-o-gad1c2d96acb2` |
| OPPO K13 Turbo (CPH2761) | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` |
| Realme GT 7 Pro (RMX5011) | `6.6.118-android15-8-gcfe96e1b603c-ab16683816-4k` |
| Realme GT 7T (RMX5085) | `6.6.118-android15-8-g443a198f58bf-ab16467009-4k` |
| Realme C100x (RMX5266) | `6.18.21-android17-5-o-g0c713bb30395-4k` |
| Realme 16 (RMX5171) | `6.18.21-android17-5-o-g7ce1be52d785-4k` |
| Realme 16 Pro (RMX5120) | `6.1.172-android14-11-o-gf87ad508a2ff` |
| OPPO K14 Plus 5G (CPH3009) | `6.1.172-android14-11-g91529065029f-ab16631367` |

More devices will be added over time. If your exact kernel build is not supported, RealRoot will refuse to run rather than guess.

## Quick start

RealRoot needs two things installed by you (it never installs anything itself):

1. **A root manager**: KernelSU-Next (verified), stock KernelSU, SukiSU-Nova, BakaSU or YukiSU. Any of them works, pick it in the dropdown.
2. **Shizuku** running, with permission granted to RealRoot.

Then:

1. Open RealRoot and check the status card shows a ready backend.
2. Pick your manager in the dropdown and tap **Root now**.
3. Watch the step checklist, or open the **Log** tab for full output.
4. Open your KernelSU manager app and allow root for your apps there.

**After a reboot:** start Shizuku again and tap Root now. Or turn on **Auto-root on boot** in Options: RealRoot then roots automatically once Shizuku is running, which is seamless if your Shizuku autostarts at boot (for example Shizuku-Next).

**To remove root:** tap **Turn off root & reboot**. The phone restarts, root is off (and Auto-root is switched off too), and the exploit's parked process is cleaned up.

**Switching managers:** select the other manager in the dropdown, then Turn off root & reboot, then Root now. Switching always goes through a reboot; there is no same-boot switch.

## Good to know

- Root is **temporary by design**: it lives in RAM only until reboot. Nothing is flashed and the boot image is untouched.
- **AntiRoot dialog handling** is on by default. On OPlus builds that expose the `anti_root_dialog` service, RealRoot temporarily disables `com.oplus.exsystemservice` during a root run so the kernel `root_check` event cannot trigger the 15-second force-reboot dialog. The package is always re-enabled in a finally block, and the next app start repairs it if a run was interrupted. The toggle and Binary diagnostics live in the Developer options section on the About tab.
- **Appearance → Refresh rate** locks the app window to 60, 90 or 120 Hz while RealRoot is open (Android 12+). Changes apply immediately; unsupported rates fall back to Auto.
- If a run reports **“base calibration failed”**, reboot before retrying.
- Never force-kill the parked exploit process after a failed run; rebooting cleans it up.
- A failed run may reboot the phone once. Because nothing permanent is flashed, rebooting returns it to stock Android.
- This is a new app with a new package name: if you have an earlier build installed under a different package name, uninstall it first and re-grant Shizuku permission, since permissions do not carry over between packages.

## Download

Release builds are on the [Releases page](../../releases) as `RealRoot.apk` (built by GitHub Actions from a `v*` tag), or build it yourself below.

---

## Technical details

### How it works

1. RealRoot reads `uname -r` through Shizuku and picks the matching kernel profile.
2. It deploys the single multi-profile exploit binary (`realroot`, source in `timer.c`) to `/data/local/tmp/realroot` and runs it as the shell user.
3. Before the exploit, RealRoot checks for the OPlus `anti_root_dialog` service. When present and the Developer options toggle is enabled (default on), it disables `com.oplus.exsystemservice` for the run and always re-enables it in a finally block; the next app start also repairs it if an app process was killed mid-run.
4. The exploit chain plants a fake credential structure so a child process briefly runs as root, flips SELinux to permissive, and late-loads the selected manager's KernelSU module (`ksud late-load`). `su` is verified live afterwards; a log marker alone is never trusted.
5. Safeguards: unsupported kernels are rejected before anything runs, the exploit is never re-run on a live module, and a per-boot lock refuses a second run in the same boot (warm slab caches make recalibration fail). If the loaded manager differs from the selected one, the log warns.

Both the app and the binary select the profile independently from `uname -r`; the binary's choice is authoritative. Every profile uses the same CVE-2026-98260 POSIX CPU timer use-after-free exploit; the 6.1, 6.6 and 6.18 kernel generations only change the layout, symbol addresses, trace offsets and slab geometry.

### Diagnostics

About → Binary diagnostics runs three safe stages of the exploit, in this order:

| Button | Runs | Purpose |
|---|---|---|
| **Target** | `realroot target` | Print device, kernel, profile and timer site. No writes. |
| **Probe** | `realroot probe` | Trace timer allocations and run slab-base voting. No plant writes. |
| **Leak** | `realroot leak` | Full calibration + credential leak. No plant writes, no root granted. |
| **Fake** | `realroot fake` | Full fake-cred + KernelSU late-load chain (via Root now). |

For an unverified profile, always run target, probe and leak before any fake.

### Auto-root on boot

A boot receiver starts a foreground watchdog service that waits for Shizuku (up to 15 minutes) and then runs the same guarded one-tap flow in the background, logging to the boot log. Shizuku's server does not survive reboot on its own: start Shizuku once after boot and auto-root runs automatically; with a Shizuku build that autostarts itself, the whole flow is automatic. If auto-root attempts are interrupted by rebooting in three distinct boots, a boot-loop guard disarms the feature and Home shows a banner with a Re-enable button.

### Adding a device

See [PORTING.md](PORTING.md) for the full maintainer workflow covering 6.1, 6.6 and 6.18 kernels: getting the stock kernel image, deriving a profile with `tools/derive_profile.py`, handling shared GKI images, rebuilding the binary and validating target, probe, leak and fake on the device.

If derived addresses match an existing profile field-for-field, only the release string is new: runtime matching keys on `uname -r`. Devices that share a kernel string get a `device_match` pinned profile when the label differs.

### Building

Requirements: JDK 21+, Android SDK 37, Gradle CLI (Android Studio optional). This project builds with AGP 9.3.1 / Kotlin 2.4.21 / Compose BOM 2026.09.00 (Material 3 Expressive).

```bash
# App
./gradlew assembleDebug
./gradlew assembleRelease

# Exploit binary (NDK clang, from app/src/main/assets/timer.c)
$NDK/toolchains/llvm/prebuilt/<host>/bin/clang \
  --target=aarch64-linux-android21 -O2 -Wall -Wextra -Wno-unused-result -pthread \
  app/src/main/assets/timer.c -o app/src/main/assets/realroot
```

Release builds use the shared signing key at `keystore/realroot.keystore` so local builds and GitHub release builds install as updates over each other. CI can override it with the `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS` and `KEY_PASSWORD` secrets. Pushing a `v*` tag builds `RealRoot.apk` in GitHub Actions and attaches it to the GitHub release; in-app updates use that same release asset.

### Project structure

```
.
├── app/
│   └── src/main/
│       ├── assets/                # tracked in this repo
│       │   ├── realroot           # multi-profile exploit binary
│       │   └── timer.c            # exploit source (all profiles)
│       ├── java/com/swopnil7/realroot/
│       │   ├── MainActivity.kt
│       │   ├── shizuku/           # Shizuku manager, user service, deployer, executor
│       │   └── ui/                # ViewModel + Compose screens/theme
│       └── aidl/                  # IUserService
├── gradle/                        # wrapper + version catalog
├── tools/                         # profile derivation, OTA lookup and survey kit
├── PORTING.md                     # adding a new device or kernel build
└── README.md
```

### Credits

- **[YuKongA](https://github.com/YuKongA/CVE-2026-98260)**: original CVE-2026-98260 exploit (MIT).
- **[kpgc10kai](https://github.com/kpgc10kai)** and **[TimerRoot / aurora port](https://github.com/boXken/timerROOT_GT6T)**: Android porting work, timer LPE port and KernelSU late-load chain (MIT).
- **[zenrgit](https://github.com/zenrgit)**: Realme GT6T `.1320` profile offsets (ported from that repo); no other code.
- **[Rikka](https://github.com/RikkaApps/Shizuku)**: Shizuku and Shizuku-API (Apache-2.0).
- **[KernelSU](https://github.com/tiann/KernelSU) / [KernelSU-Next](https://github.com/rifsxd/KernelSU-Next)**: late-load root path (GPL-2.0).

### License

MIT. The upstream exploit and TimerRoot app code are MIT-licensed; Shizuku is Apache-2.0 and KernelSU is GPL-2.0. Those components keep their own licenses.

### Disclaimer

Not affiliated with Realme, OPPO, Google, KernelSU, or Shizuku. The authors take no responsibility for data loss, bricked devices, voided warranties, or anything else that happens to hardware you point this at.
