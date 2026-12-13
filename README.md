# apkkit

Single-file APK toolkit for RE workflows: split-set merging, signing, and content patching
with automatic re-signing. Python 3.9+, standard library only (optional: `cryptography` for
the built-in Python signer).

```bash
# merge a split APK set (.apks) into one installable .apk and sign it
python3 apkkit.py merge app.apks                      # → app.apk

# zipalign + sign an .apk
python3 apkkit.py sign app.apk                        # → app-signed.apk

# patch entries in an .apk and auto re-sign
python3 apkkit.py replace app.apk --file classes.dex=patched.dex \
         --file assets/new.txt=new.txt --remove 'assets/old.bin'
                                                      # → app-patched.apk

# rebuild an entire .apk from a directory (apktool build output etc.)
python3 apkkit.py replace app.apk --from-dir decoded/ -o rebuilt.apk

# verify a signature
python3 apkkit.py verify app.apk
```

## Subcommands

### `merge` — .apks → .apk

Merges a split APK set (`.apks` / APK Set archive, plain zip of `base.apk` + `split_*.apk` /
`config.*.apk` both work) into a single installable APK. Uses [APKEditor](https://github.com/REAndroid/APKEditor):
resource tables, assets and manifests from all splits are merged. The result is
auto-signed (`--no-sign` to skip).

| Option | Description |
|---|---|
| `-o, --output PATH` | Output path (default: input stem + `.apk`) |
| `--apkeditor JAR` | Path to `APKEditor.jar` |
| `--no-download` | Never download APKEditor (fail if not found instead) |
| `--allow-base-only` | Without APKEditor/Java: extract just `base.apk` (split content is **dropped**) |
| `--sign / --no-sign` | Sign the merged APK (default: yes) |

APKEditor lookup order: `--apkeditor` → `$APKEDITOR_JAR` → `./APKEditor.jar` → script dir →
`~/.config/apkkit/APKEditor.jar` → auto-download from the latest GitHub release.
Merging requires Java (`java` on PATH).

### `sign` — zipalign + sign

| Option | Description |
|---|---|
| `-o, --output PATH` | Output path (default: `<stem>-signed.apk`) |
| `--align / --no-align` | Rewrite + zipalign before signing (default: yes) |
| `--keep-signature` | Keep existing `META-INF` signature entries instead of stripping them |
| `--page-align-so` | Page-align uncompressed `lib/*.so` per ELF alignment (default: yes) |

Signing an already-signed APK works: stale v1 signature files and the old v2/v3 signing
block are dropped and replaced.

### `replace` — patch entries + auto-sign

Adds, replaces or removes ZIP entries, then re-signs. The rewrite is archive-order
preserving and streams entries it doesn't touch byte-for-byte.

| Option | Description |
|---|---|
| `--file DST=SRC` | Add/replace entry `DST` with local file `SRC` (repeatable) |
| `--remove PATTERN` | Remove entries matching glob `PATTERN` (repeatable, e.g. `assets/*.bin`) |
| `--from-dir DIR` | Rebuild the whole APK from `DIR` (skips `apktool.yml`, `original/`, signature files; requires `AndroidManifest.xml`) |
| `-o, --output PATH` | Output path (default: `<stem>-patched.apk`) |
| `--sign / --no-sign` | Auto-sign after patching (default: yes) |
| `--keep-signature`, `--page-align-so` | As in `sign` |

Compression rules for new/patched content: `resources.arsc` is always stored + 4-byte
aligned (Android 11+ requirement), `lib/*.so` is stored + page-aligned (ELF `PT_LOAD`
`p_align`, matching `zipalign -p`), everything else is deflated. Unchanged entries keep
their original compression and CRC.

### `verify`

`apksigner verify --print-certs -v` passthrough. Without apksigner/Java, falls back to a
structural check (presence of a v2 signing block).

### `config`

`--init` writes a scaffold config (default `~/.config/apkkit/signing_config.json`) and
generates the default keystore if missing; `--force` overwrites an existing config.
Without `--init` it prints the resolved config source, keystore, alias and detected tools.

## Signing config

Resolution order (first hit wins):

1. `--config PATH`
2. `$APKKIT_CONFIG`
3. `./signing_config.json`
4. `<script dir>/signing_config.json`
5. `~/.config/apkkit/signing_config.json`
6. Built-in default: Android debug keystore `~/.android/debug.keystore`
   (alias `androiddebugkey`, password `android` — same as platform debug builds), generated
   on first use via `keytool`, or via `cryptography` when keytool is unavailable.

Every key is optional; `null` means auto:

```json
{
  "keystore": "/path/to/keystore.pkcs12",
  "ks_pass": "android",
  "ks_key_alias": "androiddebugkey",
  "key_pass": "android",
  "ks_type": null,
  "v1_signing": null,
  "v2_signing": null,
  "v3_signing": null,
  "min_sdk": null,
  "max_sdk": null,
  "apksigner": null,
  "apkeditor": null,
  "so_page_align": true
}
```

CLI overrides: `--ks`, `--ks-alias`, `--ks-pass`, `--key-pass`, `--min-sdk`, `--max-sdk`
(accepted by `merge`, `sign`, `replace`). Relative `keystore` paths resolve against the
config file's directory.

## Signer backends

`--signer {auto,apksigner,python}` (default `auto`):

- **apksigner** — found via config → `$APKSIGNER` → `PATH` → SDK build-tools
  (`$ANDROID_HOME`, `$ANDROID_SDK_ROOT`, `~/Library/Android/sdk`, `~/Android/Sdk`; newest
  version wins). Produces v1/v2/v3 signatures per its defaults/config. Requires Java.
- **python** — built-in APK Signature Scheme v2 signer (`cryptography` package, PKCS12
  keystore, RSA/EC keys). v2-only output: installable on Android 7.0+ (minSdk ≥ 24
  recommended). Used automatically when apksigner/Java are unavailable.

## Environment variables

| Variable | Purpose |
|---|---|
| `APKKIT_CONFIG` | Default signing config path |
| `APKSIGNER` | Explicit apksigner binary |
| `APKEDITOR_JAR` | Explicit `APKEditor.jar` |

## Notes

- ZIP64 (>4 GiB), encrypted entries and bzip2/LZMA method APKs are not supported
  (bzip2/LZMA entries are transparently recompressed as deflate).
- `merge`/`sign`/`replace` never touch the input file; outputs are written atomically.
- Exit code 0 on success, 2 on error (`verify` propagates apksigner's exit code).
