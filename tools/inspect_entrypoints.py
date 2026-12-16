#!/usr/bin/env python3
"""Read-only manifest / DEX method inspection via Androguard.
No executable is loaded or run.
"""
import json
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path
from androguard.core.apk import APK
from androguard.core.dex import DEX

PATS = re.compile(r"(NASAx46|loadLibrary|@Ace_Crack|com/nasa/mod|com\.nasa\.mod|Launcher|Login|StaticActivity|JNI_OnLoad|libUE4|License|Enter key)", re.I)

def safe(call):
    try: return call()
    except Exception as e: return "parse_unavailable: "+repr(e)

def inspect(apks):
    report={"input":apks.name}
    with zipfile.ZipFile(apks) as z, tempfile.TemporaryDirectory() as td:
        base=next(x for x in z.namelist() if x.endswith("/base.apk") or x=="base.apk")
        path=Path(td)/"base.apk"
        with z.open(base) as r, open(path,"wb") as w:
            shutil.copyfileobj(r,w,length=4*1024*1024)
        apk=APK(str(path), raw=False, skip_analysis=True)
        report["manifest"]={
            "package":safe(lambda: apk.get_package()),
            "version_name":safe(lambda: apk.get_androidversion_name()),
            "main_activity":safe(lambda: apk.get_main_activity()),
            "activities":safe(lambda: apk.get_activities()[-100:]),
            "application":safe(lambda: apk.get_attribute_value("application","name")),
            "services":safe(lambda: apk.get_services()[-100:]),
            "receivers":safe(lambda: apk.get_receivers()[-100:]),
        }
        with zipfile.ZipFile(path) as a:
            buf=a.read("classes7.dex")
        dex=DEX(buf)
        detail=[]
        for c in dex.get_classes():
            cname=c.get_name()
            methods=[]
            for m in c.get_methods():
                code=m.get_code()
                if not code: continue
                try: ops=[(x.get_name(), x.get_output()) for x in code.get_bc().get_instructions()]
                except Exception:continue
                matched=[{"name":op, "output":output[:280]} for op,output in ops if PATS.search(output)]
                if matched or ("/nasa/" in cname.lower() and any(q in m.get_name().lower() for q in ["oncreate","init","load","check","login"])):
                    methods.append({"method":m.get_name(),"descriptor":m.get_descriptor(),"matches":matched[:40]})
            if methods or "/nasa/" in cname.lower() or "/ace/" in cname.lower():
                detail.append({"class":cname,"methods":methods[:35]})
        report["dex7_classes"]=detail[:120]
        report["dex7_class_count"]=len(dex.get_classes())
    Path("nasamod-entrypoints.json").write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    print("MANIFEST",json.dumps(report["manifest"],ensure_ascii=False),flush=True)
    print("DEX7_CLASS_COUNT",report["dex7_class_count"],flush=True)
    # Limit to key methods in logs, artifact contains all.
    for c in detail:
        relevant=[m for m in c["methods"] if any(PATS.search(x["output"]) for x in m["matches"])]
        if relevant:
            print("CLASS_ENTRY",json.dumps({"class":c["class"],"methods":relevant[:12]},ensure_ascii=False)[:5000],flush=True)

if __name__=="__main__":
    inspect(Path(sys.argv[1]))
