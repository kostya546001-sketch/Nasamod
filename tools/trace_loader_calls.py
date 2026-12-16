#!/usr/bin/env python3
"""Read-only cross-DEX call-site tracing for com.nasa.mod.Loader.Init.
Does not execute or patch any APK content.
"""
import json, re, shutil, sys, tempfile, zipfile
from pathlib import Path
from androguard.core.dex import DEX

TARGET_CLASS = "Lcom/nasa/mod/Loader;"
PATTERNS = ("Lcom/nasa/mod/Loader;->Init", "Lcom/nasa/mod/Loader;->",
            "Ljava/lang/System;->loadLibrary", "NASAx46")
NAMES = ("Lcom/nasa/mod/Loader;", "Lcom/nasa/mod/Launcher;",
         "Lcom/nasa/mod/StaticActivity;")

def instrs(method):
    code = method.get_code()
    if not code: return []
    try:
        return [{"op":x.get_name(), "target":x.get_output()}
                for x in code.get_bc().get_instructions()]
    except Exception as exc:
        return [{"error":type(exc).__name__}]

def inspect(archive):
    result={"input":archive.name,"dex":[],"calls":[],"target_methods":[]}
    with zipfile.ZipFile(archive) as outer, tempfile.TemporaryDirectory() as td:
        entry=next(i for i in outer.infolist() if i.filename=="base.apk" or i.filename.endswith("/base.apk"))
        base=Path(td)/"base.apk"
        with outer.open(entry) as src, open(base,"wb") as dst:
            shutil.copyfileobj(src,dst,length=4*1024*1024)
        with zipfile.ZipFile(base) as apk:
            names=sorted((n for n in apk.namelist() if re.fullmatch(r"classes[0-9]*\.dex",n)),
                         key=lambda n:0 if n=="classes.dex" else int(n[7:-4]))
            for name in names:
                data=apk.read(name)
                presence={p: p.encode("ascii") in data for p in (TARGET_CLASS,"NASAx46")}
                info={"name":name,"byte_size":len(data),"string_presence":presence}
                if not any(presence.values()):
                    result["dex"].append(info); continue
                try:
                    d=DEX(data)
                    info["classes"]=len(d.get_classes())
                except Exception as exc:
                    info["parse_error"]=repr(exc)
                    result["dex"].append(info); continue
                result["dex"].append(info)
                for c in d.get_classes():
                    cname=c.get_name()
                    for method in c.get_methods():
                        method_name=method.get_name()
                        ins=instrs(method)
                        selected=[{"index":i,**x} for i,x in enumerate(ins)
                                  if "target" in x and any(p.lower() in x["target"].lower() for p in PATTERNS)]
                        if selected:
                            result["calls"].append({"dex":name,"class":cname,"method":method_name,
                                  "descriptor":method.get_descriptor(),"matches":selected[:30]})
                        if cname in NAMES and (method_name in ("Init","onCreate","onStart","<clinit>",
                                                              "attachBaseContext","init","start")
                                              or (cname==TARGET_CLASS and "Init" in method_name)):
                            result["target_methods"].append({"dex":name,"class":cname,
                                 "method":method_name,"descriptor":method.get_descriptor(),
                                 "instructions":ins[:180]})
    out=Path("nasamod-callgraph.json")
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
    print("CROSS_DEX",json.dumps(result["dex"],ensure_ascii=False),flush=True)
    print("CALL_SITE_COUNT",len(result["calls"]),flush=True)
    for site in result["calls"]:
        print("CALL_SITE",json.dumps(site,ensure_ascii=False)[:4000],flush=True)
    for method in result["target_methods"]:
        print("TARGET_METHOD",json.dumps({
              "dex":method["dex"],"class":method["class"],"method":method["method"],
              "instructions":method["instructions"][:100]},ensure_ascii=False)[:10000],flush=True)

if __name__=="__main__":
    inspect(Path(sys.argv[1]))
