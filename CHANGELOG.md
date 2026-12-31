# Changelog

## v1.4

### AntiRoot dialog fix
- Added an inline **Developer options** section in About with the default-on **AntiRoot dialog bypass** toggle and **Binary diagnostics** for OPlus builds that expose the `anti_root_dialog` service.
- Before the exploit runs, RealRoot temporarily disables `com.oplus.exsystemservice` so the kernel `root_check` kevent cannot trigger the 15-second force-reboot dialog.
- Bypass detection now only checks package presence, so boot-time auto-root still disables the service before its first registration.
- The package is always re-enabled in a `finally` block, and every app start checks for and repairs a package left disabled by an interrupted run.
- Disable verification is logged, and the run continues without the bypass if the shell is denied the change.
- Moved **Binary diagnostics** into the inline About > Developer options section.
- Added **Clear run history** to the History tab.

### Auto-root and Log
- Turning Auto-root off now stops the pending boot watchdog/watcher immediately and rechecks the setting before the exploit starts.
- The boot receiver now exits silently when Auto-root is off; stale boot-attempt log lines are cleared instead of being replayed into the app log.
- Verify now keeps probing `su` and enforcing its timeout while the exploit is idle, so a successful load can no longer leave the UI stuck on "Verify su".
- Auto-root now skips silently when root is already active for the current boot (for example after a ColorOS soft restart), avoiding duplicate history entries and notifications.
- Aligned the Log toolbar action buttons and added long-press tooltips for Auto-scroll, Copy, Share and Clear.

### New devices and exploit
- Added **Realme 16 (RMX5171)** profile for `6.18.21-android17-5-o-g7ce1be52d785-4k` (ColorOS 17, 4K pages).
- Added **Realme C100x (RMX5266)** profile for `6.18.21-android17-5-o-g0c713bb30395-4k` (ColorOS 17, 4K pages).
- Added **Realme 16 Pro (RMX5120)** profile for `6.1.172-android14-11-o-gf87ad508a2ff` (ColorOS 17, 4K pages, pinned by model).
- Added **OPPO K14 Plus 5G (CPH3009)** profile for `6.1.172-android14-11-g91529065029f-ab16631367` (ColorOS 17, 4K pages, pinned by model).
- Generalized the 6.18 `k_itimer` and trace-event offsets and added kernel-to-profile labels and supported-device entries for the new builds.
- Parked fake-cred child now detaches from the launcher session and ignores termination signals so it never exits through `exit_creds()`.

### Documentation and consistency
- Replaced the GT6-only porting notes with `PORTING.md`, a device-agnostic guide covering 6.1, 6.6 and 6.18 kernels, shared GKI images, profile derivation, binary rebuild and on-device validation.
- Generalized `tools/ota_query.py` for arbitrary models and Android/ColorOS versions, and removed local-path assumptions from the derivation tooling.
- Aligned README, About/Supported devices UI, profile comments and deployment labels for GT 7 Pro, GT 7T, C100x, K14 Plus, Realme 16 and Realme 16 Pro.
- Clarified that every profile uses the single CVE-2026-98260 POSIX CPU timer exploit; 6.1, 6.6 and 6.18 profiles differ only in layout, symbols, trace offsets and slab geometry.
- Rebuilt the shipped multi-profile `realroot` binary from `timer.c`.
