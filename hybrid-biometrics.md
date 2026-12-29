# Add opt-in StrongBox RSA hybrid biometric unlock

## Problem

On some StrongBox devices — verified on a Motorola Edge 50 Neo (JavaCard StrongBox, Android 16) — KeePassDX's biometric/device-credential unlock fails intermittently with `AEADBadTagException` / `VERIFICATION_FAILED (-30)` when using:

- a StrongBox-backed **AES-GCM** Keystore key with
- `setUserAuthenticationRequired(true)` and per-use authentication.

The KDBX database itself is unaffected; the failure is in the Keystore-protected copy of the master credential used for quick unlock.

A secondary issue: routing only by `FEATURE_STRONGBOX_KEYSTORE` is too broad, because every StrongBox device reports that feature, including devices where StrongBox AES-GCM works correctly. The new path therefore has to be user-selectable rather than forced on all StrongBox devices.

## Summary

Adds an opt-in **StrongBox hybrid encryption** mode for device unlocking:

- A per-use, biometric-bound **StrongBox RSA-2048 OAEP-SHA256** wrapping key protects a random **AES-256-GCM DEK**.
- The DEK encrypts the stored credential (master password) in software, using a 12-byte IV, a 128-bit GCM tag, and database-URI-bound AAD.
- Only the StrongBox private-key unwrap is authorized through `BiometricPrompt.CryptoObject`; the public-key wrap does not use a `CryptoObject`.
- Existing AES-GCM behavior remains the default. Users on affected StrongBox devices can enable the hybrid mode in settings.

## User-facing setting

**Settings → Device unlocking → Hybrid StrongBox encryption**

- Disabled by default → existing AES-GCM Keystore path.
- Enabled → StrongBox RSA hybrid path for new enrollment/encryption.
- The switch is visible/supported only when `Build.VERSION.SDK_INT >= 28` and `PackageManager.FEATURE_STRONGBOX_KEYSTORE` is present.
- Toggling the switch shows the existing key-deletion confirmation dialog and removes stored device-unlock credentials and Keystore keys, so the next link uses the selected mode and the user starts from a clean state.
- The preference is included in app-properties import/export.

## How it works

### Envelope format

`cipher_database.encrypted_value` (Base64 in Room) stores:

```text
"KPH1" (4 bytes) | version 1 (1 byte) | wrapped DEK (256 bytes) | AES-GCM ciphertext + 128-bit tag
```

`cipher_database.specs_parameters` (Base64) continues to store the 12-byte GCM IV.

AAD is:

```text
"com.kunzisoft.keepass.biometric:v1:" + databaseUri
```

so an entry cannot be moved to another database URI.

### Key and cipher usage

- `StrongBoxHybridCipher.kt` creates/loads the RSA wrapping key under alias `com.kunzisoft.keepass.biometric.rsa.key`:
  - RSA-2048, OAEP-SHA256, MGF1-SHA256
  - `setIsStrongBoxBacked(true)`
  - `setUserAuthenticationRequired(true)`
  - `setInvalidatedByBiometricEnrollment(true)`
  - API 35+: explicit `setMgf1Digests(SHA256)`
  - API 30+: `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` or `AUTH_DEVICE_CREDENTIAL`
  - API 28/29: legacy validity-duration authentication path
- Key creation and unwrap validate that the key is inside secure hardware and (on Android 12+) has `SECURITY_LEVEL_STRONGBOX`; otherwise `KeyPermanentlyInvalidatedException` triggers the existing cleanup/re-enrollment flow.
- The AES-GCM DEK is generated per encryption with `SecureRandom`, used for a single credential wrap, and zeroed in `finally` blocks.
- Decryption detects the hybrid envelope by its `KPH1` magic. Legacy entries without the magic continue through the existing AES-CBC/AES-GCM code path.

### Selection and lifecycle

- `DeviceUnlockManager` uses hybrid enrollment/encryption only when **all** of these are true:
  - API 28+
  - `StrongBoxHybridCipher.isSupported(context)`
  - the `Hybrid StrongBox encryption` preference is enabled
- Decryption is envelope-driven: an existing `KPH1` entry still decrypts through the StrongBox RSA path even if the preference is later turned off; old entries stay on the legacy path.
- `initDecryptData`/`decryptData` receive the encrypted value and database URI so detection and AAD binding work at unlock time.
- Legacy API 28/29 device-credential unlock (no `CryptoObject`, Keyguard confirmation with 5-second validity) re-initializes the RSA unwrap cipher after confirmation.
- `deleteKeystoreKey()` also deletes the StrongBox RSA alias, so both old AES aliases and the new RSA key are cleaned up by the existing delete-key actions.

## Compatibility / migration

- No Room schema change; existing columns/tables are reused.
- Existing legacy AES entries remain decryptable as long as their old Keystore key exists.
- Users on a device where the old StrongBox AES-GCM path fails should:
  1. Enable **Hybrid StrongBox encryption** (accepting the key deletion prompt).
  2. Unlock the database with the master password.
  3. Link device unlocking again.
- Existing hybrid entries already created during testing continue to work after upgrade because decryption is magic-based.

## Files changed

- `app/src/main/java/com/kunzisoft/keepass/biometric/StrongBoxHybridCipher.kt` (new)
- `app/src/main/java/com/kunzisoft/keepass/biometric/DeviceUnlockCryptoPrompt.kt`
- `app/src/main/java/com/kunzisoft/keepass/biometric/DeviceUnlockFragment.kt`
- `app/src/main/java/com/kunzisoft/keepass/biometric/DeviceUnlockManager.kt`
- `app/src/main/java/com/kunzisoft/keepass/viewmodels/DeviceUnlockViewModel.kt`
- `app/src/main/java/com/kunzisoft/keepass/settings/PreferencesUtil.kt`
- `app/src/main/java/com/kunzisoft/keepass/settings/NestedAppSettingsFragment.kt`
- `app/src/main/res/values/donottranslate.xml`
- `app/src/main/res/values/strings.xml`
- `app/src/main/res/xml/preferences_device_unlock.xml`

## Testing performed

Build:

```bash
./gradlew compileLibreDebugKotlin
./gradlew assembleLibreDebug
```

Both succeeded. Installed on a Motorola Edge 50 Neo (Android 16) via:

```bash
adb install -r app/build/outputs/apk/libre/debug/app-libre-debug.apk
```

Verified on-device:

- Enrollment and biometric unlock work with **Hybrid StrongBox encryption** enabled.
- Stored credential in `cipher_database` decodes to:
  - first bytes `4b 50 48 31 01` → `KPH1` + version 1
  - total 283 bytes (5-byte header + 256-byte wrapped DEK + 22-byte ciphertext/tag)
  - 12-byte GCM IV in `specs_parameters`
- No `AEADBadTagException` / `VERIFICATION_FAILED (-30)` on unlock.
- Preference off retains the legacy AES-GCM path; existing `KPH1` entries still decrypt while preference is off.

Additional manual scenarios worth checking before merge:

- Wrong fingerprint / cancel leaves the entry intact.
- New biometric enrollment invalidates the StrongBox key, deletes the entry, and allows re-enrollment after master-password unlock.
- Device without StrongBox: hybrid preference is hidden and legacy AES path remains unchanged.
- API 28/29 device-credential path with the preference enabled.
