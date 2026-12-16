# NASAMOD: embedded-module startup — static report

Date: 2026-12-16. Scope: the owner's release `NASAMOD_TW_4.7.0.@Ace_Crack.apks` and supplied original `NASA LOADER 4.7.0 V3.apk`.

## Verified DEX call path

In `base.apk`:
```
classes.dex: Lcom/epicgames/ue4/GameActivity;->onStart()
  -> Lcom/nasa/mod/Loader;->checkForUpdate(Context, Runnable)
classes7.dex: Lcom/nasa/mod/Loader;->checkForUpdate(...)
  -> Lcom/nasa/mod/Loader;->Init(Context, Runnable)
classes7.dex: Loader.Init(...)
  -> System.loadLibrary("NASAx46"), once per process
  -> callback.run(), if non-null
```

Also found independent call sites in `com.nasa.mod.MainActivity.onCreate` and `com.nasa.mod.StaticActivity.Start`. These are static call sites, not proof that every pathway is exercised on-device. `Launcher` is a service with floating UI using WindowManager and preferences (`espValue`). Exact service-start call chain was not established in this step.

## Native modules / ELF findings

| Property | NASA LOADER: libBangjo.so | Embedded NASAMOD: libNASAx46.so |
|---|---|---|
| Size | 12,552,032 bytes | 18,732,144 bytes |
| SHA-256 | `c56a21b27de16f7ab9467cd4e4f6530fae119bbc4715225082c5ff5137e299b4` | `b7b351c9419f44a6ac9212d223243a113bd97a1fb36df29336a84caf6088144e` |
| ELF machine | AArch64 | AArch64 |
| SONAME | `libBangjo.so` | `libNASA.so` |
| DT_NEEDED libraries | 10 | 10 (same names) |
| `.init_array` entries | 6 | 7 |
| Dynamic symbol entries | 6,997 | 7,058 |
| Export `Java_com_nasa_mod_StaticActivity_Check` | `0x118f58` (size 3712) | `0x1079b4` (size 16972) |
| Export `DobbyHook` | `0x2e6c6c` (size 268) | `0x95c35c` (size 268) |
| Export `JNI_OnLoad` | not present in the dynamic symbol table | `0x134df4` (size 204) |

`JNI_OnLoad` in the embedded module contains JNI VM interaction in its prologue. Its full logic has not been reconstructed. Seven `.init_array` entry addresses found: `0xfbcc0`, `0x134448`, `0xd1f48`, `0xd33e0`, `0xd340c`, `0xd3440`, `0xd3464`. Recorded entry addresses are ELF virtual addresses (ASLR adds the runtime load base).

The embedded `libUE4.so` has DT_NEEDED references to `libanogs.so` and various game system libraries but **no DT_NEEDED entry for `libNASAx46.so`**. This is consistent with the DEX explicit `System.loadLibrary` call.

## What is not established

- Whether the native module starts ESP automatically or shows a key/login window at runtime.
- Exact `Launcher` service-start path and lifecycle beyond the identified class and `onCreate`.
- Whether `@Ace_Crack | License: Active | Perpetual` reflects a functioning perpetual license; currently it is only a static string.
- Whether embedded `libUE4.so` differs from the original PUBG 4.7.0 version. A verified stock version with matching build and region is required for a grounded binary comparison.
- End-to-end behavior on Android: no runtime execution performed.

## Reproducible checks

- [GitHub Actions ELF/JNI scan](https://github.com/kostya546001-sketch/Nasamod/actions/runs/49773338210)
- [Cross-DEX call site scan](https://github.com/kostya546001-sketch/Nasamod/actions/runs/49772687364)
- Scripts: `tools/trace_loader_calls.py`, `tools/inspect_native_startup.py`

No original APK or game binaries were committed to Git. All tooling is read-only. This report and tools reside on the isolated `analysis/nasamod-release` branch; `main` is unchanged.

## Next concrete investigation

1. Trace the `Launcher` service start call sites and permissions from `classes7.dex` and the manifest.
2. Reconstruct the JNI native registration and `.init_array` function call graph without modifying the ELF.
3. Compare `libUE4.so` with a trustworthy matching stock game binary if available.
