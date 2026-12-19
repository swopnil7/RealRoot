# RealRoot survey kit

Helps add support for a new kernel build (for example a Realme UI 7 /
ColorOS 17 build that RealRoot does not recognize yet). The script runs
read-only diagnostics on the phone and saves one text file to send back
to the maintainer. It does not root the phone, unlock anything, or
change any settings. It takes about 1 to 2 minutes. Keep the phone
connected and unlocked while it runs.

## What you need

- A computer: Windows, macOS, or Linux
- Python installed:
  - Windows and macOS: download from https://www.python.org/downloads/
    On Windows, tick **Add python.exe to PATH** during install.
  - Linux: usually already installed as `python3`.
- Android platform tools (for `adb`): download from
  https://developer.android.com/tools/releases/platform-tools
  Unzip it. Either put the `adb` file (or `adb.exe` on Windows) in this
  folder, next to `survey.py`, or add the unzipped folder to your PATH.
  The script checks this folder first, then PATH.
- A USB cable (wireless debugging via `adb connect` also works)

## Steps

1. On the phone: open Settings, go to About phone, and tap the build
   number (for example `Build Number` or `Version`) 7 times until
   Developer options are enabled. Then open Developer options and turn
   on **USB debugging**.
2. Connect the phone to the computer with USB. Unlock the phone. If a
   prompt asks to allow USB debugging, tap **Allow**.
3. Run the script from this folder:
   - Windows: open this folder, click the address bar, type `cmd`,
     press Enter, then run `python survey.py` (or `py survey.py`).
   - macOS and Linux: open a terminal in this folder and run
     `python3 survey.py`.
4. Wait until it prints **Done**. Do not unplug during the run. The
   probe step can take about a minute.
5. Open the `output` folder created next to `survey.py` and send the
   generated `.txt` file back to the maintainer. That one file is all
   that is needed. The temporary tool copy is removed from the phone
   automatically.

## Troubleshooting

- `adb not found`: do step "What you need" for platform tools, then
  either drop `adb` in this folder or fix your PATH.
- `no phone found`: cable not seated, USB debugging off, or phone
  locked. Reconnect, unlock, and check Developer options again.
- `not authorized`: unlock the phone and tap **Allow** on the USB
  debugging prompt, then run the script again.
- Several devices listed: pick your phone's number, or unplug the
  others and run again.

## For maintainers

The output file contains the kernel string, build fingerprint, and two
binary runs: `survey` (grouped timer/task allocation candidates with
call-site and sizes) and `probe` (slide and base voting). From these,
derive a tentative profile: timer site and copy_process from the
survey candidates (task site minus `0x160`), data statics from the
closest sibling profile, then validate on the device in order:
target, probe, leak, and only then fake.
