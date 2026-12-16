#!/usr/bin/env python3
"""Read-only targeted analysis: DEX identifiers, native module strings and ELF metadata."""
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

TARGET = {"base.apk", "split_config.arm64_v8a.apk"}
RELEVANT = re.compile(r"(ace.?crack|nasa|esp|aim|hook|inject|loadlibrary|dlopen|key|auth|login|loginactivity|license|ue4|shadowtracker|rekoo|jni|modmenu|flutter|overlay|zygisk|substrate)",re.I)

def dex_strings(buf):
    if not buf.startswith(b"dex\n"): return []
    size, offset = struct.unpack_from("<II",buf,0x38)
    res=[]
    for i in range(size):
        off=struct.unpack_from("<I",buf,offset+4*i)[0]
        if off >= len(buf): continue
        p=off
        while p<len(buf):
            v=buf[p]; p+=1
            if not (v&0x80):break
        end=buf.find(b"\x00",p)
        if end<0:continue
        txt=buf[p:end].decode("utf-8","replace")
        res.append(txt)
    return res

def run(cmd):
    try:
        p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,encoding="utf-8",errors="replace",timeout=60)
        return p.stdout[:200000] if p.returncode==0 else p.stderr[:3000]
    except Exception as e:
        return repr(e)

def inspect(apks):
    result={"input":apks.name,"nested":{}}
    with zipfile.ZipFile(apks) as z, tempfile.TemporaryDirectory() as td:
        for entry in z.infolist():
            name=Path(entry.filename).name
            if name not in TARGET: continue
            nested=Path(td)/name
            with z.open(entry) as src, open(nested,"wb") as target:
                shutil.copyfileobj(src,target,length=4*1024*1024)
            r={"name":name}
            with zipfile.ZipFile(nested) as n:
                names=set(n.namelist())
                r["special_files"] = [s for s in sorted(names) if RELEVANT.search(s)][:80]
                if name=="base.apk":
                    dex_reports=[]
                    for dexname in [x for x in sorted(names) if re.fullmatch(r"classes[0-9]*\.dex",x)]:
                        content=n.read(dexname)
                        ss=dex_strings(content)
                        dex_reports.append({
                            "name":dexname,
                            "sha256":hashlib.sha256(content).hexdigest(),
                            "string_count":len(ss),
                            "interesting_strings":[s[:240] for s in ss if RELEVANT.search(s)][:240],
                            "loadlibrary_strings":[s for s in ss if s.lower() in ("loadlibrary","load","nasax46","ace_crack") or "NASAx46" in s][:30]
                        })
                    r["dex"]=dex_reports
                else:
                    libs=[]
                    for fn in sorted(names):
                        if not fn.endswith(".so"): continue
                        x=n.getinfo(fn)
                        libs.append({"name":fn,"size":x.file_size})
                    r["libraries"]=libs
                    for libname in ["lib/arm64-v8a/libNASAx46.so","lib/arm64-v8a/libUE4.so"]:
                        if libname not in names:continue
                        data=n.read(libname) if "NASAx46" in libname else None
                        obj={"size":n.getinfo(libname).file_size}
                        if data is not None:
                            so=Path(td)/"mod.so"
                            so.write_bytes(data)
                            obj["sha256"]=hashlib.sha256(data).hexdigest()
                            obj["elf_header"]=run(["readelf","-h",str(so)])[:3500]
                            obj["dynamic_dependencies"] = "\n".join(line for line in run(["readelf","-d",str(so)]).splitlines() if any(q in line for q in ["NEEDED","SONAME","INIT","RUNPATH","RPATH"]))[:6000]
                            symboltext=run(["readelf","-Ws",str(so)])
                            obj["interesting_exported_symbols"]=[line[:300] for line in symboltext.splitlines() if "FUNC" in line and "GLOBAL" in line and "UND" not in line][:80]
                            tokens=re.findall(rb"[\x20-\x7e]{6,}",data)
                            strings=[t.decode("ascii","replace")[:200] for t in tokens if RELEVANT.search(t.decode("ascii","replace"))]
                            obj["interesting_strings"]=list(dict.fromkeys(strings))[:350]
                            obj["string_match_total"]=len(strings)
                            obj["so_sections"]=[line for line in run(["readelf","-W","-S",str(so)]).splitlines() if any(x in line for x in [".init_array",".fini_array",".preinit_array"])][:15]
                        r[libname]=obj
            result["nested"][name]=r
    Path("nasamod-deep-inspect.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
    print("DEEP_SUMMARY",json.dumps({
      "dex":{x["name"]:{"strings":x["interesting_strings"][:50],"loadlibrary":x["loadlibrary_strings"]}
             for x in result["nested"].get("base.apk",{}).get("dex",[])},
      "libNASAx46":{k:v for k,v in result["nested"].get("split_config.arm64_v8a.apk",{}).get("lib/arm64-v8a/libNASAx46.so",{}).items() if k not in ("interesting_strings","elf_header","interesting_exported_symbols")},
      "libNASAx46_string_highlights": result["nested"].get("split_config.arm64_v8a.apk",{}).get("lib/arm64-v8a/libNASAx46.so",{}).get("interesting_strings",[])[:120],
      "libNASAx46_exports": result["nested"].get("split_config.arm64_v8a.apk",{}).get("lib/arm64-v8a/libNASAx46.so",{}).get("interesting_exported_symbols",[])[:25]
    },ensure_ascii=False)[:45000],flush=True)

if __name__=="__main__":
    inspect(Path(sys.argv[1]))
