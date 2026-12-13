#!/usr/bin/env python3
"""apkkit — .apks -> .apk, signing, and content-replacement toolkit.

Subcommands:
  merge    Merge a .apks (split APK set / APK Set archive) into one installable .apk.
           Uses APKEditor (auto-downloaded on first use); auto-signs the result.
  sign     Zipalign + sign an .apk.
  replace  Add/replace/remove entries inside an .apk, then auto re-sign.
  verify   Verify an .apk signature (apksigner, or a built-in structural check).
  config   Create/show the signing config.

Signing config resolution (first hit wins):
  1. --config PATH
  2. $APKKIT_CONFIG
  3. ./signing_config.json
  4. <script dir>/signing_config.json
  5. ~/.config/apkkit/signing_config.json
  6. Built-in default: the Android debug keystore (~/.android/debug.keystore,
     alias androiddebugkey, password 'android'); generated on first use.

Config file example (every key optional; null = auto):
{
  "keystore": "/path/to/keystore.pkcs12",
  "ks_pass": "android",
  "ks_key_alias": "androiddebugkey",
  "key_pass": "android",
  "ks_type": null,
  "v1_signing": null, "v2_signing": null, "v3_signing": null,
  "min_sdk": null, "max_sdk": null,
  "apksigner": "/path/to/apksigner",
  "apkeditor": "/path/to/APKEditor.jar",
  "so_page_align": true
}

Examples:
  python3 apkkit.py merge app.apks                 # -> app.apk, signed
  python3 apkkit.py sign app.apk                   # -> app-signed.apk
  python3 apkkit.py replace app.apk --file classes.dex=patched.dex \
                   --remove 'assets/old.bin' --file assets/new.txt=new.txt
  python3 apkkit.py replace app.apk --from-dir decoded_apk_dir  # rebuild + sign
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
import zlib
from argparse import BooleanOptionalAction
from pathlib import Path

STORED, DEFLATED = 0, 8
CHUNK = 1024 * 1024
V2_BLOCK_ID = 0x7109871A
V2_MAGIC = b'APK Sig Block 42'
APKEDITOR_URL = 'https://github.com/REAndroid/APKEditor/releases/latest/download/APKEditor.jar'

HOME = Path.home()
SCRIPT = Path(__file__).resolve()
CONFIG_DIR = HOME / '.config' / 'apkkit'
DEFAULT_CONFIG = CONFIG_DIR / 'signing_config.json'
DEBUG_KEYSTORE = HOME / '.android' / 'debug.keystore'
DEBUG_ALIAS = 'androiddebugkey'
DEBUG_PASS = 'android'


def eprint(*a):
    print(*a, file=sys.stderr)


def die(msg, code=2):
    eprint(f'error: {msg}')
    sys.exit(code)


def note(*a):
    eprint('[apkkit]', *a)


def run(cmd, check=False):
    proc = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if check and proc.returncode:
        die(f'command failed ({proc.returncode}): {" ".join(str(c) for c in cmd)}\n'
            f'{(proc.stderr or proc.stdout).strip()}')
    return proc


# ---------------------------------------------------------------- tool lookup

def sdk_roots():
    roots = [os.environ.get('ANDROID_HOME'), os.environ.get('ANDROID_SDK_ROOT'),
             str(HOME / 'Library' / 'Android' / 'sdk'), str(HOME / 'Android' / 'Sdk')]
    seen, out = set(), []
    for r in roots:
        if r and r not in seen:
            seen.add(r)
            out.append(Path(r))
    return out


def find_build_tool(name):
    p = shutil.which(name)
    if p:
        return Path(p)
    for root in sdk_roots():
        bt = root / 'build-tools'
        if bt.is_dir():
            for d in sorted(bt.iterdir(), key=lambda p: float(p.name) if p.name.replace('.', '').isdigit() else 0.0,
                            reverse=True):
                cand = d / name
                if cand.exists():
                    return cand
    return None


def find_apksigner(cfg=None):
    for cand in (cfg.get('apksigner') if cfg else None, os.environ.get('APKSIGNER')):
        if cand and Path(cand).expanduser().is_file():
            return Path(cand).expanduser()
    return find_build_tool('apksigner')


def find_java():
    return shutil.which('java')


# ---------------------------------------------------------------- config

def resolve_config(explicit=None):
    """Return (config_path_or_None, cfg_dict, description)."""
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            die(f'config not found: {path}')
        return path, _load_json(path), f'config file {path}'
    for p in (os.environ.get('APKKIT_CONFIG'), './signing_config.json',
              str(SCRIPT.parent / 'signing_config.json'), str(DEFAULT_CONFIG)):
        if p and Path(p).is_file():
            return Path(p), _load_json(p), f'config file {p}'
    ensure_debug_keystore()
    return None, {'keystore': str(DEBUG_KEYSTORE), 'ks_pass': DEBUG_PASS,
                  'ks_key_alias': DEBUG_ALIAS, 'key_pass': DEBUG_PASS}, \
        f'built-in default ({DEBUG_KEYSTORE})'


def _load_json(path):
    try:
        data = json.loads(Path(path).read_text())
        if not isinstance(data, dict):
            raise ValueError('not a JSON object')
        return data
    except Exception as e:
        die(f'cannot read config {path}: {e}')


def apply_overrides(cfg, args):
    cfg = dict(cfg)
    for key, val in (('keystore', args.ks), ('ks_key_alias', args.ks_alias),
                     ('ks_pass', args.ks_pass), ('key_pass', args.key_pass),
                     ('min_sdk', args.min_sdk), ('max_sdk', args.max_sdk)):
        if val is not None:
            cfg[key] = val
    if not cfg.get('keystore'):
        die('signing config has no "keystore"')
    ks = Path(cfg['keystore']).expanduser()
    if not ks.is_file():
        if Path(cfg['keystore']) == DEBUG_KEYSTORE:
            ensure_debug_keystore()
        else:
            die(f'keystore not found: {ks}')
    cfg['keystore'] = str(ks)
    if not cfg.get('ks_pass'):
        die('signing config has no "ks_pass"')
    cfg.setdefault('key_pass', cfg['ks_pass'])
    return cfg


def ensure_debug_keystore():
    ks = DEBUG_KEYSTORE
    if ks.is_file():
        return
    ks.parent.mkdir(parents=True, exist_ok=True)
    keytool = shutil.which('keytool')
    if keytool:
        note(f'generating debug keystore: {ks}')
        run([keytool, '-genkeypair', '-keystore', ks, '-alias', DEBUG_ALIAS,
             '-storepass', DEBUG_PASS, '-keypass', DEBUG_PASS, '-keyalg', 'RSA',
             '-keysize', '2048', '-validity', '10950',
             '-dname', 'CN=Android Debug,O=Android,C=US', '-storetype', 'PKCS12'], check=True)
        return
    try:
        _crypto_generate_keystore(ks)
    except ImportError:
        die(f'no keystore at {ks}; install Java (keytool) or run: pip install cryptography')


def _crypto_generate_keystore(ks):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, 'Android Debug'),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Android'),
        x509.NameAttribute(NameOID.COUNTRY_NAME, 'US'),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=10950))
            .sign(key, hashes.SHA256()))
    data = pkcs12.serialize_key_and_certificates(
        DEBUG_ALIAS.encode(), key, cert, None,
        serialization.BestAvailableEncryption(DEBUG_PASS.encode()))
    Path(ks).write_bytes(data)


def resolve_signer(cfg, mode):
    """Return 'apksigner' path or the string 'python'."""
    if mode == 'python':
        return 'python'
    apksigner = find_apksigner(cfg)
    if mode == 'apksigner':
        if not apksigner:
            die('apksigner not found (set "apksigner" in the config, $APKSIGNER, or install build-tools)')
        if not find_java():
            die('apksigner requires Java (java not found)')
        return apksigner
    if apksigner and find_java():
        return apksigner
    try:
        import cryptography  # noqa: F401
        note('apksigner/Java unavailable; using built-in python v2 signer '
             '(PKCS12 keystore, RSA/EC keys, v2-only signature)')
        return 'python'
    except ImportError:
        die('no usable signer: install Android build-tools (apksigner) + Java, '
            'or run: pip install cryptography')


# ---------------------------------------------------------------- zip helpers

class LimitedReader:
    def __init__(self, fh, n):
        self.fh = fh
        self.left = n

    def read(self, n=-1):
        if self.left <= 0:
            return b''
        n = self.left if n < 0 else min(n, self.left)
        data = self.fh.read(n)
        self.left -= len(data)
        return data


def is_signature_file(name):
    n = name.upper()
    if not n.startswith('META-INF/'):
        return False
    base = n.rsplit('/', 1)[1]
    return base == 'MANIFEST.MF' or base.endswith(('.SF', '.RSA', '.DSA', '.EC'))


def elf_page_size(head):
    """Max PT_LOAD p_align of a little-endian ELF (zipalign -p behaviour)."""
    if len(head) < 52 or head[:4] != b'\x7fELF' or head[5] != 1:
        return 4096
    if head[4] == 2:
        (phoff,) = struct.unpack_from('<Q', head, 0x20)
        phentsize, phnum = struct.unpack_from('<HH', head, 0x36)
        aoff, aw = 48, '<Q'
    elif head[4] == 1:
        (phoff,) = struct.unpack_from('<I', head, 0x1c)
        phentsize, phnum = struct.unpack_from('<HH', head, 0x2a)
        aoff, aw = 28, '<I'
    else:
        return 4096
    if phentsize == 0 or phnum == 0 or len(head) < phoff + phnum * phentsize:
        return 4096
    best = 0
    for i in range(phnum):
        off = phoff + i * phentsize
        (p_type,) = struct.unpack_from('<I', head, off)
        if p_type == 1:  # PT_LOAD
            (align,) = struct.unpack_from(aw, head, off + aoff)
            best = max(best, align)
    if best >= 4096 and best & (best - 1) == 0:
        return best
    return 4096


def dos_dt(dt):
    y = max(1980, min(2107, dt[0]))
    date = ((y - 1980) << 9) | (dt[1] << 5) | dt[2]
    tm = (dt[3] << 11) | (dt[4] << 5) | (dt[5] // 2)
    return tm, date


def align_extra(pad):
    if pad <= 0:
        return b''
    elen = pad if pad >= 4 else pad + 4
    return struct.pack('<HH', 0xD935, elen - 4) + b'\x00' * (elen - 4)


class Entry:
    __slots__ = ('name', 'method', 'crc', 'csize', 'usize', 'align', 'time', 'date',
                 'flags', 'ev', 'cv', 'cs', 'ia', 'ea', 'comment', 'kind', 'payload', 'zi')

    def __init__(self, name):
        self.name = name
        self.align = 4
        self.comment = b''
        self.ia = 0
        self.ea = 0
        self.payload = None
        self.zi = None
        self.kind = None


def _spool(stream, method):
    """Materialise a transformed payload into a temp file; return (path, crc, usize, csize)."""
    crc, usize = 0, 0
    tmp = tempfile.NamedTemporaryFile(prefix='apkkit-', suffix='.spool', delete=False)
    try:
        if method == DEFLATED:
            # raw deflate stream (no zlib wrapper) — required for zip entries
            co = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
            while chunk := stream.read(CHUNK):
                crc = zlib.crc32(chunk, crc)
                usize += len(chunk)
                tmp.write(co.compress(chunk))
            tmp.write(co.flush())
        else:
            while chunk := stream.read(CHUNK):
                crc = zlib.crc32(chunk, crc)
                usize += len(chunk)
                tmp.write(chunk)
        csize = tmp.tell()
        tmp.close()
        return Path(tmp.name), crc, usize, csize
    except BaseException:
        tmp.close()
        os.unlink(tmp.name)
        raise


def build_plan(source_path, *, file_ops=None, removes=(), from_dir=None,
               keep_signature=False, page_align_so=True):
    """Build the entry list for rewrite_apk. Returns (plan, stats)."""
    plan, seen = [], set()
    stats = {'replaced': 0, 'added': 0, 'removed': 0, 'stripped': 0}
    file_ops = dict(file_ops or {})
    now = time.localtime()
    now_dt = (now.tm_year, now.tm_mon, now.tm_mday, now.tm_hour, now.tm_min, now.tm_sec)

    def add(name, *, zi=None, blob_path=None, blob_method=None, align=4):
        if name in seen:
            die(f'duplicate entry: {name}')
        seen.add(name)
        e = Entry(name)
        e.align = align
        if zi is not None:
            e.kind = 'raw'
            e.method = zi.compress_type
            e.crc, e.csize, e.usize = zi.CRC, zi.compress_size, zi.file_size
            e.time, e.date = dos_dt(zi.date_time)
            e.flags = zi.flag_bits & ~0x08 & 0xFFFF
            e.ev = max(20, min(zi.extract_version or 20, 45))
            e.cv, e.cs = zi.create_version or 20, zi.create_system or 3
            e.ia, e.ea = zi.internal_attr, zi.external_attr
            e.comment = zi.comment.encode('utf-8', 'replace') if zi.comment else b''
            e.zi = zi
        else:
            e.kind = 'blob'
            e.method = blob_method
            e.payload = blob_path
            e.time, e.date = dos_dt(now_dt)
            e.flags = 0x800 if not name.isascii() else 0
            e.ev, e.cv, e.cs = 20, 20, 3
            e.ea = 0o100644 << 16
        e.flags |= 0x800 if not name.isascii() else 0
        if e.kind == 'raw' and max(e.csize, e.usize) >= 0xFFFFFFFF:
            die(f'zip64 entry not supported: {name}')
        plan.append(e)
        return e

    def method_for(name, zi=None, src_path=None):
        """Compression + alignment rule for new/replaced content."""
        if name == 'resources.arsc':
            return STORED, 4
        if name.startswith('lib/') and name.endswith('.so'):
            head = b''
            if src_path is not None:
                with open(src_path, 'rb') as f:
                    head = f.read(4096)
            elif zi is not None and zi.compress_type == STORED:
                head = zf.open(name).read(4096)
            page = elf_page_size(head) if head else 4096
            return STORED, page if page_align_so else 4
        if zi is not None and zi.compress_type in (STORED, DEFLATED):
            return zi.compress_type, 4
        return DEFLATED, 4

    def add_blob(name, *, src=None, stream=None, method=None, align=None, zi=None):
        if method is None:
            method, align = method_for(name, zi=zi, src_path=src)
        else:
            align = 4 if align is None else align
        if src is not None and method == DEFLATED:
            with open(src, 'rb') as f:
                path, crc, usize, csize = _spool(f, DEFLATED)
        elif src is not None:
            crc, usize, path = 0, os.path.getsize(src), Path(src)
            with open(src, 'rb') as f:
                while chunk := f.read(CHUNK):
                    crc = zlib.crc32(chunk, crc)
            csize = usize
        else:
            path, crc, usize, csize = _spool(stream, method)
        if max(csize, usize) >= 0xFFFFFFFF:
            die(f'zip64 entry not supported: {name}')
        e = add(name, blob_path=path, blob_method=method, align=align)
        e.crc, e.csize, e.usize = crc, csize, usize
        return e

    if from_dir:
        root = Path(from_dir).expanduser()
        if not root.is_dir():
            die(f'--from-dir is not a directory: {root}')
        for p in sorted(root.rglob('*')):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            if rel == 'apktool.yml' or rel == '.DS_Store' or rel.endswith('/.DS_Store'):
                continue
            if rel.startswith('original/'):
                continue
            if any(fnmatch.fnmatch(rel, pat) for pat in removes):
                stats['removed'] += 1
                note(f'removed: {rel}')
                continue
            if not keep_signature and is_signature_file(rel):
                continue
            add_blob(rel, src=p)
            stats['added'] += 1
        if 'AndroidManifest.xml' not in seen:
            die(f'--from-dir {root} contains no AndroidManifest.xml')
        return plan, stats

    zf = zipfile.ZipFile(source_path)
    try:
        for zi in zf.infolist():
            name = zi.filename
            if any(fnmatch.fnmatch(name, pat) for pat in removes):
                stats['removed'] += 1
                note(f'removed: {name}')
                continue
            if not keep_signature and is_signature_file(name) and name not in file_ops:
                stats['stripped'] += 1
                continue
            if zi.flag_bits & 0x01:
                die(f'encrypted entry not supported: {name}')
            if name in file_ops:
                src = file_ops.pop(name)
                add_blob(name, src=src, zi=zi)
                stats['replaced'] += 1
                note(f'replaced: {name}')
                continue
            if zi.compress_type == STORED:
                align = 4
                if page_align_so and name.startswith('lib/') and name.endswith('.so'):
                    head = zf.open(name).read(4096)
                    align = elf_page_size(head)
                add(name, zi=zi, align=align)
            elif zi.compress_type == DEFLATED:
                if name == 'resources.arsc':
                    add_blob(name, stream=zf.open(name), method=STORED, align=4)
                    note('resources.arsc recompressed as stored (Android 11+ requirement)')
                else:
                    add(name, zi=zi)
            else:
                note(f'entry {name}: unsupported method {zi.compress_type}; recompressing as deflate')
                add_blob(name, stream=zf.open(name), method=DEFLATED)
    finally:
        zf.close()

    for name, src in file_ops.items():
        add_blob(name, src=src)
        stats['added'] += 1
        note(f'added: {name}')
    return plan, stats


def _raw_payload(src_fh, zi):
    src_fh.seek(zi.header_offset)
    lh = src_fh.read(30)
    if lh[:4] != b'PK\x03\x04':
        die(f'corrupt local header for {zi.filename}')
    nlen, elen = struct.unpack_from('<HH', lh, 26)
    src_fh.seek(nlen + elen, 1)
    return LimitedReader(src_fh, zi.compress_size)


def rewrite_apk(source_path, plan, out_path):
    """Stream-rebuild the archive: aligned stored entries, no data descriptors, fresh CD."""
    if len(plan) > 0xFFFF:
        die(f'too many entries ({len(plan)}); zip64 unsupported')
    has_raw = any(e.kind == 'raw' for e in plan)
    src_fh = open(source_path, 'rb') if has_raw else None
    try:
        with open(out_path, 'wb') as out:
            cd = []
            for e in plan:
                name = e.name.encode('utf-8')
                pos = out.tell()
                if pos + e.csize >= 0xFFFFFFFF:
                    die(f'archive exceeds 4 GiB at {e.name}; zip64 unsupported')
                extra = b''
                if e.method == STORED:
                    pad = (-(pos + 30 + len(name))) % (e.align or 4)
                    extra = align_extra(pad)
                out.write(struct.pack('<IHHHHHIIIHH', 0x04034B50, e.ev, e.flags, e.method,
                                      e.time, e.date, e.crc, e.csize, e.usize,
                                      len(name), len(extra)))
                out.write(name + extra)
                if e.kind == 'raw':
                    shutil.copyfileobj(_raw_payload(src_fh, e.zi), out, CHUNK)
                else:
                    with open(e.payload, 'rb') as f:
                        shutil.copyfileobj(f, out, CHUNK)
                cd.append((e, pos, name, extra))
            cd_off = out.tell()
            for e, pos, name, extra in cd:
                out.write(struct.pack('<IHHHHHHIIIHHHHHII', 0x02014B50, e.cv, e.ev, e.flags,
                                      e.method, e.time, e.date, e.crc, e.csize, e.usize,
                                      len(name), len(extra), len(e.comment), 0,
                                      e.ia, e.ea, pos))
                out.write(name + extra + e.comment)
            cd_size = out.tell() - cd_off
            n = len(cd)
            out.write(struct.pack('<IHHHHIIH', 0x06054B50, 0, 0, n, n, cd_size, cd_off, 0))
    finally:
        if src_fh:
            src_fh.close()


# ---------------------------------------------------------------- signing (apksigner)

def _pw(v):
    v = str(v)
    return v[5:] if v.startswith('pass:') else v


def scheme_flags(cfg):
    args = []
    for key, opt in (('v1_signing', '--v1-signing-enabled'),
                     ('v2_signing', '--v2-signing-enabled'),
                     ('v3_signing', '--v3-signing-enabled')):
        if cfg.get(key) is not None:
            args += [opt, 'true' if cfg[key] else 'false']
    if cfg.get('ks_type'):
        args += ['--ks-type', cfg['ks_type']]
    if cfg.get('min_sdk'):
        args += ['--min-sdk-version', str(cfg['min_sdk'])]
    if cfg.get('max_sdk'):
        args += ['--max-sdk-version', str(cfg['max_sdk'])]
    return args


def sign_with_apksigner(apksigner, src, dst, cfg):
    cmd = [apksigner, 'sign',
           '--ks', cfg['keystore'],
           '--ks-key-alias', cfg.get('ks_key_alias', DEBUG_ALIAS),
           '--ks-pass', 'pass:' + _pw(cfg['ks_pass']),
           '--key-pass', 'pass:' + _pw(cfg['key_pass'])]
    cmd += scheme_flags(cfg) + ['--out', str(dst), str(src)]
    run(cmd, check=True)


# ---------------------------------------------------------------- signing (python v2)

def lp(b):
    return struct.pack('<I', len(b)) + b


def _read_eocd(fh, size):
    tail_n = min(size, 65557)
    fh.seek(size - tail_n)
    tail = fh.read(tail_n)
    idx = tail.rfind(b'PK\x05\x06')
    while idx != -1:
        if idx + 22 <= len(tail):
            (clen,) = struct.unpack_from('<H', tail, idx + 20)
            if idx + 22 + clen == len(tail):
                return tail[idx:]
        idx = tail.rfind(b'PK\x05\x06', 0, idx)
    die('EOCD not found (not a zip file?)')


def apk_content_digest(fh, cd_off, cd_size, eocd, hname):
    digs = []

    def add_chunk(chunk):
        d = hashlib.new(hname)
        d.update(b'\xa5' + struct.pack('<I', len(chunk)) + chunk)
        digs.append(d.digest())

    fh.seek(0)
    left = cd_off
    while left > 0:
        n = min(CHUNK, left)
        add_chunk(fh.read(n))
        left -= n
    cd = fh.read(cd_size)
    for i in range(0, len(cd), CHUNK):
        add_chunk(cd[i:i + CHUNK])
    for i in range(0, len(eocd), CHUNK):
        add_chunk(eocd[i:i + CHUNK])
    top = hashlib.new(hname)
    # apksig format: {0x5a, u32 chunk count, concatenation of chunk digests}
    top.update(b'\x5a' + struct.pack('<I', len(digs)) + b''.join(digs))
    return top.digest()


def _v2_signed_data(algo, digest, certs):
    # length-prefixed sequence of length-prefixed digest records + certs + empty attrs
    digests = lp(lp(struct.pack('<I', algo) + lp(digest)))
    return digests + lp(b''.join(lp(c) for c in certs)) + lp(b'')


def _v2_value(algo, digest, certs, sig, spki):
    signed_data = _v2_signed_data(algo, digest, certs)
    signatures = lp(lp(struct.pack('<I', algo) + lp(sig)))
    signer = lp(signed_data) + signatures + lp(spki)
    return lp(lp(signer))


def _v2_block(value):
    pair = struct.pack('<Q', 4 + len(value)) + struct.pack('<I', V2_BLOCK_ID) + value
    size = len(pair) + 8 + 16
    # total bytes occupied by the block (incl. the leading size field itself)
    return struct.pack('<Q', size) + pair + struct.pack('<Q', size) + V2_MAGIC, size + 8


def sign_with_python(src, dst, cfg):
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.serialization import (Encoding, PublicFormat,
                                                                  pkcs12)
    except ImportError:
        die('built-in python signer needs the `cryptography` package '
            '(pip install cryptography) — or install Android build-tools for apksigner')
    ks = Path(cfg['keystore']).expanduser()
    try:
        key, cert, chain = pkcs12.load_key_and_certificates(ks.read_bytes(), _pw(cfg['ks_pass']).encode())
    except Exception as e:
        die(f'cannot load keystore {ks} (PKCS12 only for the python signer): {e}')
    if key is None or cert is None:
        die(f'keystore {ks} has no private key/certificate (PKCS12 only for the python signer)')

    if isinstance(key, rsa.RSAPrivateKey):
        algo, hname, sig_len = 0x0103, 'sha256', (key.key_size + 7) // 8
        pad = padding.PKCS1v15()

        def sign_digest(d):
            return key.sign(d, pad, hashes.SHA256())
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        bits = key.curve.key_size
        algo, hname = (0x0201, 'sha256') if bits <= 256 else (0x0202, 'sha512')
        sig_len = 72 if bits <= 256 else 140

        def sign_digest(d):
            return key.sign(d, ec.ECDSA(hashes.SHA256() if hname == 'sha256' else hashes.SHA512()))
    else:
        die('python signer supports RSA and EC keys only (use apksigner for others)')

    size = os.path.getsize(src)
    with open(src, 'rb') as fh:
        eocd = _read_eocd(fh, size)
        cd_size, cd_off = struct.unpack_from('<II', eocd, 12)
        spki = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        certs = [cert.public_bytes(Encoding.DER)]
        certs += [c.public_bytes(Encoding.DER) for c in (chain or [])]

        # fixed-point on signature length: block size -> EOCD CD-offset -> content digest
        # -> signed_data -> signature. The signature covers signed_data itself (spec).
        for _ in range(4):
            _, block_size = _v2_block(_v2_value(
                algo, b'\x00' * hashlib.new(hname).digest_size, certs, b'\x00' * sig_len, spki))
            # The digested EOCD is the source EOCD unmodified: apksig digests the EOCD
            # "as though its Central Directory offset points to the start of the signing
            # block" (verifyIntegrity) — for a not-yet-signed archive that is exactly
            # the source EOCD. The final file's EOCD is patched separately below.
            digest = apk_content_digest(fh, cd_off, cd_size, eocd, hname)
            signed_data = _v2_signed_data(algo, digest, certs)
            sig = sign_digest(signed_data)
            if len(sig) == sig_len:
                break
            sig_len = len(sig)
        else:
            die('signature length did not converge (ECDSA?)')

    signatures = lp(lp(struct.pack('<I', algo) + lp(sig)))
    signer = lp(signed_data) + signatures + lp(spki)
    value = lp(lp(signer))
    block, block_size = _v2_block(value)
    with open(src, 'rb') as fh, open(dst, 'wb') as out:
        left = cd_off
        while left > 0:
            chunk = fh.read(min(CHUNK, left))
            out.write(chunk)
            left -= len(chunk)
        out.write(block)
        left = cd_size
        while left > 0:
            chunk = fh.read(min(CHUNK, left))
            out.write(chunk)
            left -= len(chunk)
        out.write(eocd[:16] + struct.pack('<I', cd_off + block_size) + eocd[20:])


# ---------------------------------------------------------------- signing driver

def sign_apk_file(src, dst, cfg, signer):
    if signer == 'python':
        sign_with_python(src, dst, cfg)
    else:
        sign_with_apksigner(signer, src, dst, cfg)


def align_and_sign(src, dst, cfg, signer, keep_signature=False):
    tmp = Path(tempfile.NamedTemporaryFile(prefix=dst.name + '.', suffix='.part',
                                           dir=dst.parent or '.', delete=False).name)
    try:
        plan, _ = build_plan(src, keep_signature=keep_signature,
                             page_align_so=cfg.get('so_page_align', True))
        rewrite_apk(src, plan, tmp)
        sign_apk_file(tmp, dst, cfg, signer)
    finally:
        if tmp.exists():
            os.unlink(tmp)


# ---------------------------------------------------------------- merge

def find_apkeditor(explicit=None, no_download=False):
    cands = [explicit, os.environ.get('APKEDITOR_JAR'), './APKEditor.jar',
             str(SCRIPT.parent / 'APKEditor.jar'), str(CONFIG_DIR / 'APKEditor.jar')]
    for c in cands:
        if c and Path(c).expanduser().is_file():
            return Path(c).expanduser()
    if no_download:
        return None
    dest = CONFIG_DIR / 'APKEditor.jar'
    if _download_apkeditor(dest):
        return dest
    return None


def _download_apkeditor(dest):
    urls = []
    try:
        req = urllib.request.Request('https://api.github.com/repos/REAndroid/APKEditor/releases/latest',
                                     headers={'Accept': 'application/vnd.github+json'})
        with urllib.request.urlopen(req, timeout=30) as r:
            rel = json.loads(r.read())
        urls += [a['browser_download_url'] for a in rel.get('assets', [])
                 if a.get('name', '').startswith('APKEditor') and a['name'].endswith('.jar')]
    except Exception as e:
        note(f'could not query GitHub releases: {e}')
    urls.append(APKEDITOR_URL)
    for url in urls:
        try:
            note(f'downloading {url}')
            with urllib.request.urlopen(url, timeout=300) as r:
                data = r.read()
            if data[:4] != b'PK\x03\x04':
                raise ValueError('downloaded file is not a jar')
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            note(f'saved: {dest} ({len(data) // 1024} KiB)')
            return True
        except Exception as e:
            note(f'download failed: {e}')
    return False


def extract_base_apk(inp, out):
    with zipfile.ZipFile(inp) as z:
        names = z.namelist()
        base = None
        for cand in ('base.apk', 'splits/base-master.apk', 'splits/base.apk'):
            if cand in names:
                base = cand
                break
        if base is None:
            apks = [n for n in names if n.lower().endswith('.apk')]
            if len(apks) == 1:
                base = apks[0]
            else:
                die('cannot identify the base APK inside the archive; '
                    'install APKEditor/Java so splits can be merged properly')
        note(f'extracting base only (split content dropped): {base}')
        with z.open(base) as s, open(out, 'wb') as d:
            shutil.copyfileobj(s, d, CHUNK)


def cmd_merge(args):
    inp = Path(args.input)
    if not inp.is_file():
        die(f'no such file: {inp}')
    out = Path(args.output).expanduser() if args.output else inp.with_suffix('.apk')
    jar = find_apkeditor(args.apkeditor, args.no_download)
    java = find_java()
    if jar and java:
        note(f'merging {inp.name} with APKEditor -> {out}')
        if out.exists():
            out.unlink()
        proc = run([java, '-jar', jar, 'm', '-i', inp, '-o', out])
        if proc.returncode or not out.is_file():
            die(f'APKEditor merge failed:\n{(proc.stderr or proc.stdout).strip()}')
    elif args.allow_base_only:
        extract_base_apk(inp, out)
    else:
        die('merging splits needs Java + APKEditor (auto-download failed?). '
            'Install Java, place APKEditor.jar next to apkkit.py, or rerun with '
            '--allow-base-only to keep just the base APK.')
    if args.sign:
        path, cfg, desc = resolve_config(args.config)
        cfg = apply_overrides(cfg, args)
        signer = resolve_signer(cfg, args.signer)
        note(f'signing {out.name} using {desc}')
        signed = out.with_name(out.stem + '.signed.part.apk')
        try:
            align_and_sign(out, signed, cfg, signer)
            os.replace(signed, out)
        finally:
            if signed.exists():
                os.unlink(signed)
        note(f'signed: {out}')
    note(f'done: {out}')


# ---------------------------------------------------------------- sign / replace / verify

def cmd_sign(args):
    inp = Path(args.input).expanduser()
    if not inp.is_file():
        die(f'no such file: {inp}')
    if inp.suffix == '.apks':
        die(f'{inp.name} is an .apks; run `merge` first')
    out = Path(args.output).expanduser() if args.output else inp.with_name(inp.stem + '-signed.apk')
    path, cfg, desc = resolve_config(args.config)
    cfg = apply_overrides(cfg, args)
    signer = resolve_signer(cfg, args.signer)
    note(f'signing using {desc}')
    if args.align:
        align_and_sign(inp, out, cfg, signer, keep_signature=args.keep_signature)
    else:
        sign_apk_file(inp, out, cfg, signer)
    note(f'done: {out}')


def cmd_replace(args):
    inp = Path(args.input).expanduser()
    if not inp.is_file():
        die(f'no such file: {inp}')
    out = Path(args.output).expanduser() if args.output else inp.with_name(inp.stem + '-patched.apk')
    file_ops = {}
    for spec in args.file or ():
        dst, sep, src = spec.partition('=')
        if not sep or not dst or not src:
            die(f'--file expects dst=src, got: {spec}')
        if '\\' in dst:
            die(f'entry names use "/" not "\\": {dst}')
        src = Path(src).expanduser()
        if not src.is_file():
            die(f'--file source not found: {src}')
        file_ops[dst] = src
    if not file_ops and not args.remove and not args.from_dir:
        die('nothing to do: pass --file dst=src, --remove PATTERN or --from-dir DIR')
    plan, stats = build_plan(inp, file_ops=file_ops, removes=args.remove or (),
                             from_dir=args.from_dir, keep_signature=args.keep_signature,
                             page_align_so=args.page_align_so)
    note(f"plan: {stats['replaced']} replaced, {stats['added']} added, "
         f"{stats['removed']} removed, {stats['stripped']} stale-signature entries stripped")
    tmp = Path(tempfile.NamedTemporaryFile(prefix=out.name + '.', suffix='.part',
                                           dir=out.parent or '.', delete=False).name)
    try:
        rewrite_apk(inp, plan, tmp)
        if args.sign:
            path, cfg, desc = resolve_config(args.config)
            cfg = apply_overrides(cfg, args)
            signer = resolve_signer(cfg, args.signer)
            note(f'auto-signing using {desc}')
            sign_apk_file(tmp, out, cfg, signer)
        else:
            os.replace(tmp, out)
            tmp = None
    finally:
        if tmp and tmp.exists():
            os.unlink(tmp)
    note(f'done: {out}' + ('' if args.sign else ' (unsigned)'))


def cmd_verify(args):
    f = Path(args.file).expanduser()
    if not f.is_file():
        die(f'no such file: {f}')
    apksigner = find_apksigner(None)
    if apksigner and find_java():
        proc = run([apksigner, 'verify', '--print-certs', '-v', f])
        sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        sys.exit(proc.returncode)
    # structural fallback: check for a v2 signing block
    with open(f, 'rb') as fh:
        size = os.path.getsize(f)
        eocd = _read_eocd(fh, size)
        cd_size, cd_off = struct.unpack_from('<II', eocd, 12)
        fh.seek(cd_off - 16)
        magic = fh.read(16)
        has_v2 = magic == V2_MAGIC
    print(f'apksigner not available — structural check only')
    print(f'APK Signature Scheme v2 block: {"present" if has_v2 else "NOT FOUND"}')
    sys.exit(0 if has_v2 else 1)


# ---------------------------------------------------------------- config

def cmd_config(args):
    if args.init:
        path = Path(args.file).expanduser() if args.file else DEFAULT_CONFIG
        if path.exists() and not args.force:
            die(f'{path} already exists (use --force to overwrite)')
        ensure_debug_keystore()
        path.parent.mkdir(parents=True, exist_ok=True)
        scaffold = {
            'keystore': str(DEBUG_KEYSTORE),
            'ks_pass': DEBUG_PASS,
            'ks_key_alias': DEBUG_ALIAS,
            'key_pass': DEBUG_PASS,
            'ks_type': None,
            'v1_signing': None,
            'v2_signing': None,
            'v3_signing': None,
            'min_sdk': None,
            'max_sdk': None,
            'apksigner': None,
            'apkeditor': None,
            'so_page_align': True,
        }
        path.write_text(json.dumps(scaffold, indent=2) + '\n')
        print(f'wrote config: {path}')
        print(f'keystore:     {DEBUG_KEYSTORE}')
        return
    path, cfg, desc = resolve_config(args.config)
    print(f'source:   {desc}')
    print(f'keystore: {cfg.get("keystore")}')
    print(f'alias:    {cfg.get("ks_key_alias")}')
    print(f'apksigner: {find_apksigner(cfg) or "not found"}')
    print(f'APKEditor: {find_apkeditor(getattr(args, "apkeditor", None), True) or "not found"}')


# ---------------------------------------------------------------- CLI

def add_sign_opts(sp):
    sp.add_argument('--config', help='signing config JSON (default: auto-resolved)')
    sp.add_argument('--ks', help='keystore path (overrides config)')
    sp.add_argument('--ks-alias', help='keystore alias (overrides config)')
    sp.add_argument('--ks-pass', help='keystore password (overrides config)')
    sp.add_argument('--key-pass', help='key password (overrides config)')
    sp.add_argument('--min-sdk', type=int, help='--min-sdk-version for apksigner')
    sp.add_argument('--max-sdk', type=int, help='--max-sdk-version for apksigner')
    sp.add_argument('--signer', choices=('auto', 'apksigner', 'python'), default='auto',
                    help="signer backend (python = built-in v2-only signer, needs 'cryptography')")


def main(argv=None):
    p = argparse.ArgumentParser(prog='apkkit', description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='cmd', required=True)

    sp = sub.add_parser('merge', help='merge .apks (split APK set) into one .apk and sign it')
    sp.add_argument('input')
    sp.add_argument('-o', '--output')
    sp.add_argument('--apkeditor', help='path to APKEditor.jar')
    sp.add_argument('--no-download', action='store_true', help='never download APKEditor.jar')
    sp.add_argument('--allow-base-only', action='store_true',
                    help='without APKEditor: extract base.apk only (splits dropped)')
    sp.add_argument('--sign', action=BooleanOptionalAction, default=True,
                    help='sign the merged apk (default: yes)')
    add_sign_opts(sp)
    sp.set_defaults(func=cmd_merge)

    sp = sub.add_parser('sign', help='zipalign + sign an .apk')
    sp.add_argument('input')
    sp.add_argument('-o', '--output')
    sp.add_argument('--align', action=BooleanOptionalAction, default=True,
                    help='rewrite + zipalign before signing (default: yes)')
    sp.add_argument('--keep-signature', action=BooleanOptionalAction, default=False,
                    help='keep existing META-INF signature entries')
    sp.add_argument('--page-align-so', action=BooleanOptionalAction, default=True,
                    help='page-align uncompressed lib/*.so per ELF alignment (default: yes)')
    add_sign_opts(sp)
    sp.set_defaults(func=cmd_sign)

    sp = sub.add_parser('replace', help='patch entries in an .apk and auto re-sign')
    sp.add_argument('input')
    sp.add_argument('-o', '--output')
    sp.add_argument('--file', action='append', metavar='DST=SRC',
                    help='add/replace entry DST with file SRC (repeatable)')
    sp.add_argument('--remove', action='append', metavar='PATTERN',
                    help='remove entries matching glob PATTERN (repeatable)')
    sp.add_argument('--from-dir', metavar='DIR',
                    help='rebuild the whole apk from DIR (apktool build output etc.)')
    sp.add_argument('--keep-signature', action=BooleanOptionalAction, default=False)
    sp.add_argument('--page-align-so', action=BooleanOptionalAction, default=True)
    sp.add_argument('--sign', action=BooleanOptionalAction, default=True,
                    help='auto-sign after patching (default: yes)')
    add_sign_opts(sp)
    sp.set_defaults(func=cmd_replace)

    sp = sub.add_parser('verify', help='verify an .apk signature')
    sp.add_argument('file')
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser('config', help='create/show the signing config')
    sp.add_argument('--init', action='store_true', help='write a default config + debug keystore')
    sp.add_argument('--file', help='config path for --init (default: ~/.config/apkkit/signing_config.json)')
    sp.add_argument('--force', action='store_true')
    sp.set_defaults(func=cmd_config)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == '__main__':
    main()
