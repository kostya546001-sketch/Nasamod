# Offline License Demo
Standalone Android licensing demonstration. No original APK or game loader is included.
Requires JDK 17, Gradle 8.9, Android SDK 35. Minimum API 26.
Generate a pair locally with `python issuer/license_tool.py init ./keys` (install issuer/requirements.txt first). Never upload private.pem. Copy only keys/public.b64 to app/src/main/assets/public.b64 or provide the public key in the manual CI workflow. Build with gradle :app:assembleDebug. Copy device fingerprint from the installed app and run `python issuer/license_tool.py issue --private keys/private.pem --device FINGERPRINT --days 30` (or --permanent).
Blank public key fails closed. Offline expiry depends on local clock; device ID is not hardware attestation. Debug builds are for testing, not distribution.
