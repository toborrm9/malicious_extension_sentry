#!/usr/bin/env python3
"""
MalExt - Malicious Extension Scanner
Cross-platform tool to check your browser extensions for known threats
Supports: Windows, macOS, Linux
"""

import csv
import io
import json
import re
import ssl
import sys
import time
import urllib.request
import platform
import os
from pathlib import Path

# Database URL
CSV_URL = "https://raw.githubusercontent.com/toborrm9/malicious_extension_sentry/refs/heads/main/malicious_extensions_detailed.csv"

# Only these verdicts are reported as malicious. Every other verdict is shown as listed.
MALICIOUS_VERDICTS = {"Malware", "Spyware"}

# Chrome/Chromium built-in "component" extensions that ship with the browser.
# These are not user-installed and only add noise to the scan.
INTERNAL_EXTENSION_IDS = {
    "nmmhkkegccagdldgiimedpiccmgmieda",  # Chrome Web Store Payments
    "ghbmnnjooekpmoecnnnilnnbdlolhkhi",  # Google Docs Offline
    "pkedcjkdefgpdelpbcmbmeomcjbeemfm",  # Chrome Media Router / Cast
    "mhjfbmdgcfjbbpaeojofohoefgiehjai",  # Chrome PDF Viewer
    "neajdppkdcdipfabeoofebfddakdcjhd",  # Google Network Speech
    "aapocclcgogkmnckokdopfmhonfmgoek",  # Slides (bundled)
    "aohghmighlieiainnegkcijnfilokake",  # Docs (bundled)
    "apdfllckaahabafndbhieahigkjlhalf",  # Google Drive (bundled)
    "blpcfgokakmgnkcojhhkbfbldkacnbeo",  # YouTube (bundled)
    "pjkljhegncpnkpknbcohdijeoejaedia",  # Gmail (bundled)
    "coobgpohoikkiipiblmjeljniedjpjpf",  # Search by Image (bundled)
}


def banner():
    """Display banner"""
    print("\n╔════════════════════════════════════════════════════════════════════╗")
    print("║        ███╗   ███╗ █████╗ ██╗     ███████╗██╗  ██╗████████╗        ║")
    print("║        ████╗ ████║██╔══██╗██║     ██╔════╝╚██╗██╔╝╚══██╔══╝        ║")
    print("║        ██╔████╔██║███████║██║     █████╗   ╚███╔╝    ██║           ║")
    print("║        ██║╚██╔╝██║██╔══██║██║     ██╔══╝   ██╔██╗    ██║           ║")
    print("║        ██║ ╚═╝ ██║██║  ██║███████╗███████╗██╔╝ ██╗   ██║           ║")
    print("║        ╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝   ╚═╝           ║")
    print("║                       Extension Scanner v2.0                       ║")
    print("║                       Created by: @toborrm9                        ║")
    print("║       GitHub: github.com/toborrm9/malicious_extension_sentry       ║")
    print("╚════════════════════════════════════════════════════════════════════╝\n")


def clean(text):
    """Make untrusted text safe to print.

    Extension names and database fields can contain terminal control codes or
    text-direction characters that hide or rewrite the output.
    """
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def list_dirs(path, skipped=None):
    """Return the subdirectories of path, or [] if it is missing or unreadable.

    Unreadable paths are added to skipped, when given, so they can be reported.
    """
    try:
        return [p for p in path.iterdir() if os.path.isdir(p)]
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError:
        if skipped is not None:
            skipped.append(str(path))
        return []


def is_profile_name(name):
    """Check if a directory name is a Chromium profile name"""
    return name == "Default" or name.startswith("Profile")


def get_browser_paths():
    """Get browser paths based on OS (known + discovered Chromium-style data dirs)"""
    os_name = platform.system()
    paths = []
    seen = set()
    local_app_data = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
    roaming_app_data = Path(os.environ.get("APPDATA", Path.home() / "AppData/Roaming"))

    if os_name == "Darwin":  # macOS
        paths = [
            ("Chrome", Path.home() / "Library/Application Support/Google/Chrome"),
            ("Edge", Path.home() / "Library/Application Support/Microsoft Edge"),
            (
                "Brave",
                Path.home() / "Library/Application Support/BraveSoftware/Brave-Browser",
            ),
            ("Chromium", Path.home() / "Library/Application Support/Chromium"),
            ("Vivaldi", Path.home() / "Library/Application Support/Vivaldi"),
            (
                "Opera",
                Path.home() / "Library/Application Support/com.operasoftware.Opera",
            ),
            ("Arc", Path.home() / "Library/Application Support/Arc/User Data"),
            ("Thorium", Path.home() / "Library/Application Support/Thorium/User Data"),
            ("Helium", Path.home() / "Library/Application Support/Helium/User Data"),
        ]
    elif os_name == "Windows":
        paths = [
            ("Chrome", local_app_data / "Google/Chrome/User Data"),
            ("Edge", local_app_data / "Microsoft/Edge/User Data"),
            ("Brave", local_app_data / "BraveSoftware/Brave-Browser/User Data"),
            ("Chromium", local_app_data / "Chromium/User Data"),
            ("Vivaldi", local_app_data / "Vivaldi/User Data"),
            ("Opera", roaming_app_data / "Opera Software/Opera Stable"),
            ("Opera GX", roaming_app_data / "Opera Software/Opera GX Stable"),
            ("Arc", local_app_data / "Arc/User Data"),
            ("Thorium", local_app_data / "Thorium/User Data"),
            ("Helium", local_app_data / "Helium/User Data"),
            ("Comodo Dragon", local_app_data / "Comodo/Dragon/User Data"),
            (
                "Avast Secure Browser",
                local_app_data / "AVAST Software/Browser/User Data",
            ),
            ("AVG Secure Browser", local_app_data / "AVG/Browser/User Data"),
        ]
    elif os_name == "Linux":
        paths = [
            ("Chrome", Path.home() / ".config/google-chrome"),
            ("Edge", Path.home() / ".config/microsoft-edge"),
            ("Chromium", Path.home() / ".config/chromium"),
            ("Brave", Path.home() / ".config/BraveSoftware/Brave-Browser"),
            ("Vivaldi", Path.home() / ".config/vivaldi"),
            ("Opera", Path.home() / ".config/opera"),
            ("Thorium", Path.home() / ".config/thorium"),
            ("Arc", Path.home() / ".config/arc"),
            ("Helium", Path.home() / ".config/helium"),
            ("Comodo Dragon", Path.home() / ".config/comodo-dragon"),
            ("Avast Secure Browser", Path.home() / ".config/avast-browser"),
            ("Chromium (Snap)", Path.home() / "snap/chromium/common/chromium"),
            (
                "Brave (Snap)",
                Path.home() / "snap/brave/current/.config/BraveSoftware/Brave-Browser",
            ),
        ]

    discovered = discover_browser_paths(os_name, local_app_data, roaming_app_data)

    combined = []
    for browser, path in paths + discovered:
        key = str(path).lower()
        if key in seen:
            continue
        seen.add(key)
        combined.append((browser, path))

    return combined


def discover_browser_paths(os_name, local_app_data, roaming_app_data):
    """Discover Chromium-style browser data dirs so less common browsers are included"""
    roots = []
    if os_name == "Windows":
        roots = [local_app_data, roaming_app_data]
    elif os_name == "Darwin":
        roots = [Path.home() / "Library/Application Support"]
    elif os_name == "Linux":
        roots = [Path.home() / ".config", Path.home() / ".var/app"]

    discovered = []
    seen = set()

    for root in roots:
        for data_dir in find_data_dirs(root):
            key = str(data_dir).lower()
            if key in seen:
                continue
            seen.add(key)
            discovered.append((infer_browser_name(data_dir), data_dir))

    return discovered


def find_data_dirs(root):
    """Return Chromium data directories under a root, recognised by their layout"""
    matches = []
    max_depth = 4
    stack = [(root, 0)]

    while stack:
        current, depth = stack.pop()
        children = list_dirs(current)
        name_lower = current.name.lower()

        # Opera can keep Extensions directly in the data directory
        has_extensions = any(
            is_profile_name(c.name) and os.path.isdir(c / "Extensions")
            for c in children
        ) or (
            ("opera" in name_lower or name_lower == "user data")
            and any(c.name == "Extensions" for c in children)
        )
        if has_extensions:
            matches.append(current)
            continue

        if name_lower != "user data" and depth < max_depth:
            stack.extend((child, depth + 1) for child in children)

    return matches


def infer_browser_name(path):
    """Infer browser name from path for dynamically discovered directories"""
    parts = [p.lower() for p in path.parts]
    tokens = {
        "brave-browser": "Brave",
        "bravesoftware": "Brave",
        "vivaldi": "Vivaldi",
        "microsoft edge": "Edge",
        "edge": "Edge",
        "microsoft-edge": "Edge",
        "microsoft-edge-beta": "Edge Beta",
        "microsoft-edge-dev": "Edge Dev",
        "chrome": "Chrome",
        "google-chrome": "Chrome",
        "google-chrome-beta": "Chrome Beta",
        "google-chrome-unstable": "Chrome Dev",
        "chromium": "Chromium",
        "arc": "Arc",
        "thorium": "Thorium",
        "helium": "Helium",
        "dragon": "Comodo Dragon",
        "comodo": "Comodo Dragon",
        "avast software": "Avast Secure Browser",
        "avast": "Avast Secure Browser",
        "avg": "AVG Secure Browser",
        "opera gx stable": "Opera GX",
        "opera stable": "Opera",
        "com.operasoftware.opera": "Opera",
        "opera": "Opera",
    }

    suffix = " (Flatpak)" if ".var" in parts else ""
    for part in reversed(parts):
        if part in tokens:
            return tokens[part] + suffix

    if path.name.lower() == "user data":
        return path.parent.name + suffix
    return path.name + suffix


def download_database():
    """Download the extension list. Returns {extension_id: {"verdict", "source"}}"""
    print("📥 Downloading latest extensions database...")
    try:
        with urllib.request.urlopen(CSV_URL, timeout=10) as r:
            content = r.read().decode("utf-8-sig")
        db = {}
        for row in csv.DictReader(io.StringIO(content)):
            ext_id = (row.get("extension_id") or "").strip()
            if is_extension_id(ext_id):
                db[ext_id] = {
                    "verdict": clean(row.get("reason") or "") or "Unspecified",
                    "source": clean(row.get("source") or ""),
                }
        if not db:
            raise ValueError("database is empty or its format has changed")
        print(f"✅ Loaded {len(db)} listed extension IDs\n")
        return db
    except Exception as e:
        if isinstance(getattr(e, "reason", e), ssl.SSLCertVerificationError):
            print("❌ Could not verify the database server's certificate.")
            print("   Scan stopped, because the list could have been tampered with.")
            if platform.system() == "Darwin":
                print("   If you installed Python from python.org, open its folder in")
                print("   Applications and run 'Install Certificates.command'.")
            print("   On a work network, a proxy may be intercepting the connection.\n")
        else:
            print(f"❌ Error: {e}\n")
        return {}


def print_matches(matches, database):
    """Print each match with its own verdict and source"""
    for t in matches:
        entry = database[t["id"]]
        profiles = ", ".join(dict.fromkeys(t["profiles"]))
        verdict = entry["verdict"]
        if entry["source"].startswith("https://malext.io/reports/"):
            verdict += " (MalExt assessment)"
        print(f"• {t['name']}")
        print(f"   Verdict: {verdict}")
        print(f"   ID: {t['id']}")
        print(f"   Browser: {t['browser']} ({profiles})")
        if entry["source"]:
            print(f"   Source: {entry['source']}")
        print(f"   URL: https://chromewebstore.google.com/detail/{t['id']}\n")


def is_extension_id(name):
    """Chrome extension IDs are exactly 32 chars in the range a-p.

    This filters out non-extension directories (e.g. "Temp") that Chrome
    leaves inside the Extensions folder.
    """
    return len(name) == 32 and all("a" <= c <= "p" for c in name)


def get_extensions():
    """Get all installed extensions, deduplicated across profiles.

    The same extension appears under every Chrome profile it is installed in
    (Default, Profile 1, ...). We collapse those into a single entry per
    (browser, id) and record which profiles it was found in, so the reported
    count reflects distinct extensions rather than profile copies.

    Returns (extensions, skipped), where skipped lists unreadable folders.
    """
    unique = {}
    skipped = []
    browsers = get_browser_paths()

    for browser, path in browsers:
        for profile in get_profile_dirs(path, skipped):
            for ext in list_dirs(profile / "Extensions", skipped):
                # Skip non-extension dirs and Chrome's built-in components
                if not is_extension_id(ext.name):
                    continue
                if ext.name in INTERNAL_EXTENSION_IDS:
                    continue

                key = (browser, ext.name)
                if key in unique:
                    unique[key]["profiles"].append(profile.name)
                else:
                    unique[key] = {
                        "id": ext.name,
                        "name": get_name(ext),
                        "browser": browser,
                        "profiles": [profile.name],
                    }

    return list(unique.values()), skipped


def get_profile_dirs(browser_path, skipped):
    """Return profile directories for a browser data path"""
    children = list_dirs(browser_path, skipped)
    profiles = [c for c in children if is_profile_name(c.name)]
    if any(c.name == "Extensions" for c in children):
        profiles.insert(0, browser_path)
    return profiles


def resolve_message(value, version_dir, default_locale):
    """Resolve a Chrome __MSG_key__ placeholder to a human-readable string.

    Localized manifest fields use the form "__MSG_someKey__" which maps to an
    entry in _locales/<locale>/messages.json. Message keys are case-insensitive
    per the Chrome spec. Returns the resolved string, or None if it can't be
    resolved.
    """
    if not (value.startswith("__MSG_") and value.endswith("__")):
        return value

    key = value[len("__MSG_") : -len("__")].lower()

    # Try the manifest's default locale first, then common fallbacks.
    locales_dir = version_dir / "_locales"
    candidates = [default_locale, "en", "en_US"]
    seen = set()
    for locale in candidates:
        if not locale or locale in seen:
            continue
        seen.add(locale)
        messages_file = locales_dir / locale / "messages.json"
        if not messages_file.exists():
            continue
        try:
            with open(messages_file, "r", encoding="utf-8-sig") as f:
                messages = json.load(f)
        except Exception:
            continue
        # Match key case-insensitively
        for msg_key, entry in messages.items():
            if msg_key.lower() == key and isinstance(entry, dict):
                msg = entry.get("message")
                if msg:
                    return msg

    return None


def version_key(version_dir):
    """Sort key that compares version folders as numbers, so 10.0 beats 9.0"""
    return [int(n) for n in re.findall(r"[0-9]+", version_dir.name)]


def get_name(ext_path):
    """Get extension name from manifest, resolving localized names."""
    try:
        versions = [f for f in ext_path.iterdir() if f.is_dir()]
        if not versions:
            return "Unknown"
        version_dir = max(versions, key=version_key)
        manifest = version_dir / "manifest.json"
        if not manifest.exists():
            return "Unknown"

        with open(manifest, "r", encoding="utf-8-sig") as f:
            data = json.load(f)

        default_locale = data.get("default_locale")
        for field in ("name", "short_name"):
            value = data.get(field)
            if not value:
                continue
            resolved = resolve_message(value, version_dir, default_locale)
            if resolved and not resolved.startswith("__MSG_"):
                return clean(resolved) or "Unknown"
    except Exception:
        pass
    return "Unknown"


def print_skipped(skipped):
    """Tell the user which folders could not be scanned"""
    if not skipped:
        return
    print(f"⚠️  {len(skipped)} folder(s) could not be read and were NOT scanned:")
    for path in skipped:
        print(f"   {clean(path)}")
    print("   Give your terminal permission to read them, then scan again.\n")


def main():
    """Main function"""
    # Redirected output on Windows may use an encoding without emoji or box characters
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    banner()
    time.sleep(1.5)

    # Detect OS platform
    os_name = platform.system()
    os_display = {"Darwin": "macOS", "Windows": "Windows", "Linux": "Linux"}.get(
        os_name, os_name
    )
    print(f"💻 Detected OS: {os_display}\n")

    # Get database
    database = download_database()
    if not database:
        return

    # Scan extensions
    print("🔎 Scanning installed extensions...")
    extensions, skipped = get_extensions()

    if not extensions:
        print("❌ No extensions found")
        if skipped:
            print()
            print_skipped(skipped)
        else:
            print(f"   Make sure Chrome or Edge is installed on {os_display}\n")
        return

    # Count by browser
    browser_counts = {}
    for e in extensions:
        browser_counts[e["browser"]] = browser_counts.get(e["browser"], 0) + 1

    count_str = ", ".join([f"{b}: {c}" for b, c in browser_counts.items()])
    print(f"✅ Found {len(extensions)} extensions ({count_str})\n")

    # Check for matches
    threats = [e for e in extensions if e["id"] in database]
    malicious = [e for e in threats if database[e["id"]]["verdict"] in MALICIOUS_VERDICTS]
    listed = [e for e in threats if database[e["id"]]["verdict"] not in MALICIOUS_VERDICTS]

    print("=" * 70)
    print("📊 SCAN RESULTS")
    print("=" * 70 + "\n")
    print_skipped(skipped)

    if threats:
        if malicious:
            print(f"⚠️  WARNING: {len(malicious)} MALICIOUS EXTENSION(S) DETECTED!\n")
            print("🔴 REMOVE THESE IMMEDIATELY:")
            print("-" * 70)
            print_matches(malicious, database)
        if listed:
            print(f"🟠 {len(listed)} LISTED EXTENSION(S) FOUND")
            print("Read the verdict and source, then decide whether to keep them:")
            print("-" * 70)
            print_matches(listed, database)

        # OS-specific removal instructions
        if os_name == "Windows":
            print("🛡️  HOW TO REMOVE (Windows):")
            print(f"   1. Open {threats[0]['browser']}")
            print("   2. Type: chrome://extensions in address bar")
            print("   3. Find the extension and click 'Remove'\n")
        elif os_name == "Darwin":
            print("🛡️  HOW TO REMOVE (macOS):")
            print(f"   1. Open {threats[0]['browser']}")
            print("   2. Go to Extensions (⋮ menu → Extensions → Manage Extensions)")
            print("   3. Find the extension and click 'Remove'\n")
        else:
            print("🛡️  HOW TO REMOVE (Linux):")
            print(f"   1. Open {threats[0]['browser']}")
            print("   2. Type: chrome://extensions in address bar")
            print("   3. Find the extension and click 'Remove'\n")
    elif skipped:
        print("🟠 No listed extensions found, but the scan is incomplete.\n")
        print(f"   None of the {len(extensions)} extensions scanned are in the database.\n")
    else:
        print("✅ GOOD NEWS: No listed extensions found!\n")
        print(f"   None of your {len(extensions)} extensions are in the database.\n")

    print("📌 Not checked: extensions added with 'Load unpacked'.")
    print("   Look for any you don't recognise on your browser's extensions page.\n")

    print("=" * 70)
    print(f"📊 Database: {len(database)} listed extensions")
    print(f"🌐 Source: {CSV_URL}")
    print("=" * 70 + "\n")
    print("🙏 Star the repo: github.com/toborrm9/malicious_extension_sentry \n")
    print("🌐 Check the live dashboard at https://malext.io\n")
    print("🐛 Report threats on https://malext.io/report\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Scan cancelled\n")
    except Exception as e:
        print(f"\n❌ Error: {e}\n")
