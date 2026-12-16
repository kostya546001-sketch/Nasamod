#!/usr/bin/env python3
"""Read-only ELF startup/JNI inspection of the user's NASAMOD release.

No code from the APK is executed or modified.
"""
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

INTERESTING = re.compile(
    r"JNI_OnLoad|JNI_OnUnload|Java_com_nasa_mod_StaticActivity_Check|"
    r"DobbyHook|DobbyDestroy|xhook_register|xhook_refresh|"
    r"Java_bangjo_Zzz_signature_KillerApplication_hookApkPath", re.I
)

def symbols(elf):
    table=elf.get_section_by_name(".dynsym")
    if table is None: return []
    return [{"name":sym.name, "address":int(sym["st_value"]),
             "size":int(sym["st_size"]), "type":sym["st_info"]["type"]}
            for sym in table.iter_symbols()
            if sym.name and INTERESTING.search(sym.name)]

def elf_data(path):
    report={}
    with open(path,"rb") as f:
        elf=ELFFile(f)
        report["machine"]=elf["e_machine"]
        report["entry_point"]=int(elf["e_entry"])
        report["selected_symbols"]=symbols(elf)
        report["dynsym_count"]=elf.get_section_by_name(".dynsym").num_symbols() if elf.get_section_by_name(".dynsym") else 0
        sec=elf.get_section_by_name(".init_array")
        if sec:
            raw=sec.data()
            report["init_array"]={"offset":int(sec["sh_offset"]), "address":int(sec["sh_addr"]),
                                  "size":len(raw), "entry_count":len(raw)//8,
                                  "entries_raw":[hex(v) for v in struct.unpack("<"+"Q"*(len(raw)//8),raw)]}
        dyn=elf.get_section_by_name(".dynamic")
        if dyn:
            need=[]
            soname=[]
            for tag in dyn.iter_tags():
                if tag.entry.d_tag=="DT_NEEDED": need.append(tag.needed)
                elif tag.entry.d_tag=="DT_SONAME": soname.append(tag.soname)
            report["needed"]=need
            report["soname"]=soname
        segments=[s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD"]
        md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        dis={}
        for sym in report["selected_symbols"]:
            if sym["type"]!="STT_FUNC" or sym["address"]==0: continue
            v=sym["address"]
            seg=next((x for x in segments if int(x["p_vaddr"]) <= v < int(x["p_vaddr"])+int(x["p_filesz"])),None)
            if seg is None: continue
            seek=int(seg["p_offset"])+(v-int(seg["p_vaddr"]))
            length=min(sym["size"] or 96, 128)
            f.seek(seek)
            code=f.read(length)
            dis[sym["name"]]= [{"address":hex(op.address),"mnemonic":op.mnemonic,
                                 "operands":op.op_str} for op in md.disasm(code,v)][:30]
        report["symbol_prologues"]=dis
        init_items=[]
        if sec:
            for v in struct.unpack("<"+"Q"*(len(raw)//8),raw):
                if v==0: continue
                seg=next((x for x in segments if int(x["p_vaddr"]) <= v < int(x["p_vaddr"])+int(x["p_filesz"])),None)
                if seg is None: continue
                seek=int(seg["p_offset"])+(v-int(seg["p_vaddr"]))
                f.seek(seek)
                code=f.read(40)
                init_items.append({"address":hex(v),"instructions":[
                    op.mnemonic+" "+op.op_str for op in md.disasm(code,v)][:9]})
        report["init_prologues"]=init_items
    return report

def main(apks):
    result={"input":apks.name}
    with zipfile.ZipFile(apks) as z, tempfile.TemporaryDirectory() as td:
        item=next(x for x in z.namelist() if x.endswith("split_config.arm64_v8a.apk"))
        nested=Path(td)/"split.apk"
        with z.open(item) as src, open(nested,"wb") as target:
            shutil.copyfileobj(src,target,length=4*1024*1024)
        with zipfile.ZipFile(nested) as apk:
            for name in ("lib/arm64-v8a/libNASAx46.so", "lib/arm64-v8a/libUE4.so"):
                if name not in apk.namelist():continue
                with tempfile.NamedTemporaryFile(dir=td,suffix=".so") as tmp:
                    with apk.open(name) as src: shutil.copyfileobj(src,tmp,length=4*1024*1024)
                    tmp.flush()
                    result[name]=elf_data(tmp.name)
    Path("nasamod-native-startup.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
    n=result.get("lib/arm64-v8a/libNASAx46.so",{})
    ue=result.get("lib/arm64-v8a/libUE4.so",{})
    print("STARTUP_SUMMARY",json.dumps({
        "nasa":{k:v for k,v in n.items() if k not in ("symbol_prologues","init_prologues")},
        "entrypoints":{k:v for k,v in n.get("symbol_prologues",{}).items() if
                       any(q in k for q in ["JNI_OnLoad","StaticActivity_Check","DobbyHook"])},
        "init_prologues":n.get("init_prologues",[])[:10],
        "ue4":{k:v for k,v in ue.items() if k in ("machine","soname","needed","init_array")},
    },ensure_ascii=False)[:35000],flush=True)

if __name__=="__main__":
    main(Path(sys.argv[1]))
