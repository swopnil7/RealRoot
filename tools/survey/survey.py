#!/usr/bin/env python3
"""RealRoot kernel survey kit: collect porting diagnostics from a phone.

Runs the bundled read-only survey binary over adb and saves everything
to one text file in output/. No root needed, nothing on the phone is
modified: the binary only creates and deletes its own timers and child
processes, then the temp copy is removed from the phone.

Usage: python survey.py [--no-pause]
Needs: python3, plus adb (either next to this script, or on PATH).
"""
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
BINARY = HERE / "realroot-survey"
REMOTE_BIN = "/data/local/tmp/realroot-survey"


def find_adb():
    for name in ("adb.exe", "adb"):
        cand = HERE / name
        if cand.is_file():
            return str(cand)
    found = shutil.which("adb")
    if found:
        return found
    print("ERROR: adb not found.")
    print("Install Android platform-tools from:")
    print("  https://developer.android.com/tools/releases/platform-tools")
    print("Then either put the adb file in this folder,"
          " next to survey.py, or add the platform-tools folder to PATH.")
    sys.exit(1)


def run(adb, args, timeout=60):
    return subprocess.run([adb] + args, capture_output=True, text=True,
                          errors="replace", timeout=timeout)


def pick_device(adb):
    out = run(adb, ["devices"]).stdout
    serials = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            serial, state = parts[0], parts[1]
            if state == "device":
                serials.append(serial)
            elif state == "unauthorized":
                print("ERROR: a phone is connected but not authorized.")
                print("Unlock the phone and tap Allow on the"
                      " USB debugging prompt, then run this again.")
                sys.exit(1)
    if not serials:
        print("ERROR: no phone found over adb.")
        print("Check: cable connected, USB debugging ON"
              " (Settings > Developer options), phone unlocked.")
        sys.exit(1)
    if len(serials) == 1:
        return serials[0]
    print("More than one device/connection found:")
    for i, s in enumerate(serials, 1):
        print(f"  {i}. {s}")
    try:
        choice = input("Pick yours (number): ").strip()
        return serials[int(choice) - 1]
    except (EOFError, ValueError, IndexError):
        print("No valid choice read, using the first one.")
        return serials[0]


def adb_shell(adb, serial, command, timeout=60):
    return run(adb, ["-s", serial, "shell", command], timeout=timeout)


def shell_text(adb, serial, command):
    peers = adb_shell(adb, serial, command)
    return (peers.stdout or "").strip().replace("\r", "")


def main():
    no_pause = "--no-pause" in sys.argv
    try:
        adb = find_adb()
        if not BINARY.is_file():
            print(f"ERROR: survey binary missing next to this script: {BINARY}")
            sys.exit(1)

        print("[1/5] Looking for your phone...")
        serial = pick_device(adb)
        print(f"Using device: {serial}")

        print("[2/5] Reading phone info...")
        kernel = shell_text(adb, serial, "uname -r")
        model = shell_text(adb, serial, "getprop ro.product.model")
        android = shell_text(adb, serial, "getprop ro.build.version.release")
        build = shell_text(adb, serial, "getprop ro.build.fingerprint")
        print(f"Model: {model} | Android: {android}")
        print(f"Kernel: {kernel}")

        outdir = HERE / "output"
        outdir.mkdir(exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        safe_kernel = re.sub(r"[^0-9A-Za-z._-]", "_", kernel) or "unknown-kernel"
        outpath = outdir / f"realroot-survey-{safe_kernel}-{stamp}.txt"

        lines = [
            "RealRoot kernel survey output",
            f"collected: {datetime.now().isoformat(timespec='seconds')}",
            f"device serial (adb): {serial}",
            f"model: {model}",
            f"android version: {android}",
            f"build fingerprint: {build}",
            f"kernel: {kernel}",
            "",
            "===== SURVEY =====",
        ]

        print("[3/5] Sending the survey tool to the phone...")
        push = run(adb, ["-s", serial, "push", str(BINARY), REMOTE_BIN],
                   timeout=120)
        if push.returncode != 0:
            print("ERROR: could not copy the survey tool to the phone:")
            print(push.stdout, push.stderr)
            sys.exit(1)
        adb_shell(adb, serial, f"chmod 755 {REMOTE_BIN}")

        print("[4/5] Running survey (few seconds)...")
        survey = adb_shell(adb, serial, f"{REMOTE_BIN} survey", timeout=180)
        lines.append(survey.stdout or "")
        if survey.stderr:
            lines.append("[stderr]\n" + survey.stderr)
        lines.append("")
        lines.append("===== PROBE =====")

        print("[5/5] Running probe (can take a minute, keep the phone"
              " connected and unlocked)...")
        probe = adb_shell(adb, serial, f"{REMOTE_BIN} probe", timeout=360)
        lines.append(probe.stdout or "")
        if probe.stderr:
            lines.append("[stderr]\n" + probe.stderr)

        adb_shell(adb, serial, f"rm -f {REMOTE_BIN}")

        outpath.write_text("\n".join(lines), encoding="utf-8")
        print()
        print("Done. Please send this file back to the maintainer:")
        print(f"  {outpath}")
    finally:
        if "--no-pause" not in sys.argv:
            try:
                input("\nPress Enter to exit...")
            except EOFError:
                pass


if __name__ == "__main__":
    main()
