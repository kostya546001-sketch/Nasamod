#!/usr/bin/env python3
"""Read-only DEX scan for launcher service references and Android app metadata.
Never runs, edits or installs game code.
"""
import json, re, shutil, sys, tempfile, zipfile
from pathlib import Path
from androguard.core.dex import DEX
from androguard.core.apk import APK

TERMS = (
    "Lcom/nasa/mod/Launcher;", "Lcom/nasa/mod/MainActivity;",
    "Lcom/nasa/mod/StaticActivity;", "Lcom/nasa/mod/Loader;",
    "Landroid/content/Context;->startService",
    "Landroid/content/Context;->startForegroundService",
    "Landroid/app/Activity;->startService",
    "Landroid/app/Service;->startService",
    "Landroid/content/ContextWrapper;->startService",
    "->bindService", "->stopService", "Landroid/content/Intent;-><init>"
)
CATS = ("startService","startForegroundService","bindService","stopService",
        "Launcher;","MainActivity;","StaticActivity;","Loader;")

def inspect(apks):
    result={"input":apks.name,"dex_summary":[],"call_sites":[],"classes":[]}
    with zipfile.ZipFile(apks) as z, tempfile.TemporaryDirectory() as td:
        entry=next(x for x in z.namelist() if x.endswith("/base.apk") or x=="base.apk")
        path=Path(td)/"base.apk"
        with z.open(entry) as src, open(path,"wb") as target:
            shutil.copyfileobj(src,target,length=4*1024*1024)
        with zipfile.ZipFile(path) as apk:
            names=[n for n in apk.namelist() if re.fullmatch(r"classes[0-9]*\.dex",n)]
            names.sort(key=lambda s:0 if s=="classes.dex" else int(s[7:-4]))
            for name in names:
                buf=apk.read(name)
                needles=[v for v in ("Lcom/nasa/mod/Launcher;","Lcom/nasa/mod/Loader;","startService") if v.encode() in buf]
                if not needles:
                    result["dex_summary"].append({"name":name,"size":len(buf),"searched":False})
                    continue
                dex=DEX(buf)
                result["dex_summary"].append({"name":name,"size":len(buf),"searched":True,
                                               "classes":len(dex.get_classes()),"markers":needles})
                for cls in dex.get_classes():
                    cname=cls.get_name()
                    is_nasa=cname.startswith("Lcom/nasa/mod/")
                    if is_nasa and name=="classes7.dex":
                        result["classes"].append({"class":cname,"super":cls.get_superclassname()})
                    for method in cls.get_methods():
                        if not method.get_code(): continue
                        try:
                            ins=[(x.get_name(),x.get_output()) for x in method.get_code().get_bc().get_instructions()]
                        except Exception:
                            continue
                        hits=[i for i,(op,txt) in enumerate(ins)
                              if any(t in txt for t in TERMS)]
                        if not hits:continue
                        if not is_nasa and not any("Launcher;" in ins[i][1] or "Loader;" in ins[i][1]
                                                   for i in hits):
                            continue
                        concise=[]
                        for i in hits[:18]:
                            op,txt=ins[i]
                            if any(t in txt for t in CATS):
                                preceding=[{"op":x,"value":y[:200]} for x,y in ins[max(0,i-5):i]
                                           if x in ("const-class","new-instance","const-string",
                                                    "move-object","invoke-direct","invoke-static",
                                                    "invoke-virtual")]
                                concise.append({"index":i,"op":op,"target":txt[:250],"preceding":preceding})
                        if concise:
                            result["call_sites"].append({"dex":name,"class":cname,
                                 "method":method.get_name(),"descriptor":method.get_descriptor(),
                                 "hits":concise})
        try:
            a=APK(str(path), raw=False, skip_analysis=True)
            result["manifest"]={
                "package":a.get_package(),
                "application":a.get_attribute_value("application","name"),
                "activity_count":len(a.get_activities()),
                "service_count":len(a.get_services()),
                "nasa_services":[x for x in a.get_services() if "nasa" in x.lower()],
            }
        except Exception as exc:
            result["manifest"]={"parse_error":repr(exc)}
    Path("nasamod-launcher-service.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
    print("LAUNCHER_CLASSES",json.dumps([x for x in result["classes"] if
         x["class"].endswith(("/Launcher;","/MainActivity;","/Loader;","/StaticActivity;"))],
         ensure_ascii=False),flush=True)
    print("LAUNCHER_MANIFEST",json.dumps(result["manifest"],ensure_ascii=False),flush=True)
    print("LAUNCHER_CALL_SITE_COUNT",len(result["call_sites"]),flush=True)
    for site in result["call_sites"]:
        print("LAUNCHER_CALL_SITE",json.dumps(site,ensure_ascii=False)[:5200],flush=True)

if __name__=="__main__":
    inspect(Path(sys.argv[1]))
