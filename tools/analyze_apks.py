#!/usr/bin/env python3
"""Read-only inventory of APKS archives, nested APKs, DEX and ELF modules.
No APK or contained binary is executed or modified.
"""
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

PATTERNS = [
    rb"@Ace_Crack", rb"Ace_Crack", rb"NASAMOD", rb"nasamod",
    rb"esp_box", rb"esp_health", rb"esp_skeleton", rb"activate_all_esp",
    rb"imgui", rb"ImGui", rb"JNI_OnLoad", rb"libUE4\.so",
    rb"libBangjo", rb"ShadowTrackerExtra", rb"com\.rekoo\.pubgm",
    rb"user_key", rb"INVALID KEY", rb"Enter key",
    rb"libanogs\.so", rb"libtersafe\.so", rb"ptrace", rb"dlopen",
]
SCAN_LIMIT_BYTES = 192 * 1024 * 1024
MAX_SCAN_FILES_PER_PACKAGE = 18
MAX_INNER_APKS = 40

def scan_file(zf, entry):
    if entry.file_size == 0:
        return {}
    patterns = {p: p.decode("ascii") for p in PATTERNS}
    found = {}
    read_total = 0
    prev = b""
    with zf.open(entry) as reader:
        while read_total < SCAN_LIMIT_BYTES:
            data = reader.read(min(4 * 1024 * 1024, SCAN_LIMIT_BYTES-read_total))
            if not data:
                break
            read_total += len(data)
            chunk = prev + data
            for needle, label in patterns.items():
                if needle not in found:
                    match = re.search(needle, chunk, re.IGNORECASE)
                    if match:
                        found[label] = read_total - len(data) - len(prev) + match.start()
            prev = chunk[-128:]
    return {"found": found, "bytes_scanned": read_total, "scan_truncated": entry.file_size > read_total}

def nested_apk(outer, entry, scratch):
    result = {"name": entry.filename, "size": entry.file_size}
    local = scratch / ("nested-" + str(abs(hash(entry.filename))) + ".apk")
    with outer.open(entry) as fi, open(local, "wb") as fo:
        shutil.copyfileobj(fi, fo, length=4 * 1024 * 1024)
    try:
        with zipfile.ZipFile(local) as apk:
            files = [x for x in apk.infolist() if not x.is_dir()]
            libs = [x for x in files if re.search(r"^lib/[^/]+/[^/]+\.so$", x.filename)]
            dexs = [x for x in files if re.search(r"(^|/)classes[0-9]*\.dex$", x.filename)]
            result["file_count"] = len(files)
            result["abi_counts"] = dict(Counter(x.filename.split("/")[1] for x in libs))
            result["libraries"] = [
                {"name": x.filename, "size": x.file_size}
                for x in sorted(libs, key=lambda x:x.file_size, reverse=True)
            ]
            result["dex"] = [{"name":x.filename,"size":x.file_size} for x in dexs]
            result["interesting_other"] = [
                {"name":x.filename,"size":x.file_size}
                for x in files
                if any(k in x.filename.lower() for k in ("inject","plugin","cheat","mod","lua","license","loader","hook","patch","ace_crack"))
            ][:100]
            report_scan = []
            # Scan a bounded number of likely custom libraries; record evidence only.
            priority = lambda x: (
                int(not any(k in x.filename.lower() for k in ("mod", "hook", "imgui", "ace", "bangjo","cheat","menu","inject","esp","helper"))),
                -min(x.file_size, SCAN_LIMIT_BYTES)
            )
            for x in sorted(libs+ dexs, key=priority)[:MAX_SCAN_FILES_PER_PACKAGE]:
                hits = scan_file(apk, x)
                if hits["found"]:
                    report_scan.append({"file":x.filename, **hits})
            result["string_evidence"] = report_scan
            result["native_total_bytes"] = sum(x.file_size for x in libs)
            result["manifest_present"] = "AndroidManifest.xml" in apk.namelist()
    except Exception as exc:
        result["error"] = repr(exc)
    finally:
        try: local.unlink()
        except OSError: pass
    return result

def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: analyze_apks.py FILE.apks")
    src = Path(sys.argv[1])
    report = {"source":src.name,"size":src.stat().st_size,"packages":[]}
    with zipfile.ZipFile(src) as zf:
        all_files=[x for x in zf.infolist() if not x.is_dir()]
        report["outer_file_count"]=len(all_files)
        report["outer_files"]=[{"name":x.filename,"size":x.file_size} for x in all_files[:300]]
        apkfiles=[x for x in all_files if x.filename.lower().endswith(".apk")]
        report["nested_apk_count"]=len(apkfiles)
        with tempfile.TemporaryDirectory() as d:
            for index, entry in enumerate(sorted(apkfiles,key=lambda x:x.file_size, reverse=True)[:MAX_INNER_APKS],1):
                print(f"[{index}/{min(len(apkfiles),MAX_INNER_APKS)}] inspect {entry.filename}, bytes={entry.file_size}", flush=True)
                report["packages"].append(nested_apk(zf,entry,Path(d)))
    out=Path("nasamod-static-inventory.json")
    out.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    print("REPORT_PATH",out,flush=True)
    print("REPORT_TOP_LEVEL",json.dumps({
       "source":report["source"],"size":report["size"],
       "nested_apk_count":report["nested_apk_count"],
       "packages":[{"name":p["name"],"file_count":p.get("file_count"),"dex":p.get("dex"),
                    "top_libs":p.get("libraries",[])[:25],"evidence":p.get("string_evidence",[])}
                   for p in report["packages"]]
    },ensure_ascii=False)[:50000],flush=True)

if __name__=="__main__":
    main()
