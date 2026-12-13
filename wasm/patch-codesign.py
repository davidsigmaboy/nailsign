#!/usr/bin/env python3
"""Патч apple-codesign-quick 0.1.0 для браузера (wasm32-unknown-unknown).

Библиотека подписывает бандл через std::fs, memmap2 и std::time::SystemTime::now(),
а в браузере всего этого нет. Здесь мы:
  * переводим файловые операции на isideload_vfs::fs (виртуальная ФС в памяти),
  * заменяем mmap чтением в память,
  * берём текущее время из JS (web-time), а не из std.
Исходник скачивается с crates.io при сборке и в репозиторий не кладётся.
"""
import io, os, re, sys, tarfile, urllib.request

DEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "patched", "apple-codesign-quick")
URL = "https://static.crates.io/crates/apple-codesign-quick/apple-codesign-quick-0.1.0.crate"

if os.path.isdir(DEST):
    import shutil; shutil.rmtree(DEST)
os.makedirs(os.path.dirname(DEST), exist_ok=True)
data = urllib.request.urlopen(URL, timeout=60).read()
with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
    t.extractall(os.path.dirname(DEST))
os.rename(os.path.join(os.path.dirname(DEST), "apple-codesign-quick-0.1.0"), DEST)

src = os.path.join(DEST, "src")

def rd(p): return open(os.path.join(src, p), encoding="utf8").read()
def wr(p, s): open(os.path.join(src, p), "w", encoding="utf8").write(s)

# --- Cargo.toml: зависимости на VFS и web-time ---
cp = os.path.join(DEST, "Cargo.toml")
c = open(cp, encoding="utf8").read()
c += '\n[dependencies.isideload-vfs]\nversion = "0.0.1"\n\n[dependencies.web-time]\nversion = "1"\n'
open(cp, "w", encoding="utf8").write(c)

# --- file_bytes.rs: без mmap ---
wr("file_bytes.rs", '''use crate::error::{CodeSignError, Result};
use std::path::Path;

pub(crate) enum FileBytes {
    Owned(Vec<u8>),
}

impl FileBytes {
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
        }
    }
}

pub(crate) fn read_file_bytes(path: &Path) -> Result<FileBytes> {
    isideload_vfs::fs::read(path)
        .map(FileBytes::Owned)
        .map_err(|source| CodeSignError::io(path, source))
}
''')

# --- lib.rs: проверка существования через VFS ---
lib = rd("lib.rs")
lib += '''
pub(crate) trait VfsExists {
    fn vfs_exists(&self) -> bool;
}
impl VfsExists for std::path::Path {
    fn vfs_exists(&self) -> bool {
        isideload_vfs::fs::metadata(self).is_ok()
    }
}
'''
wr("lib.rs", lib)

for name in os.listdir(src):
    if not name.endswith(".rs") or name in ("file_bytes.rs", "main.rs"):
        continue
    s = rd(name)
    o = s
    s = s.replace("use std::fs;", "use isideload_vfs::fs;")
    # Info.plist читаем целиком, без File
    s = re.sub(
        r"let file =\s*fs::File::open\(&info_path\)\.map_err\(\|source\| CodeSignError::io\(&info_path, source\)\)\?;",
        "let file = std::io::Cursor::new(fs::read(&info_path).map_err(|source| CodeSignError::io(&info_path, source))?);",
        s,
    )
    if ".exists()" in s:
        s = s.replace(".exists()", ".vfs_exists()")
        s = "use crate::VfsExists as _;\n" + s
    if name == "rustcrypto_cms.rs":
        s = s.replace("signing_time: Some(SystemTime::now()),", "signing_time: Some(wasm_now()),")
        s += '''
fn wasm_now() -> SystemTime {
    let d = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default();
    SystemTime::UNIX_EPOCH + d
}
'''
    if s != o:
        wr(name, s)
        print("patched", name)

left = []
for name in os.listdir(src):
    if name.endswith(".rs") and name != "main.rs":
        for i, l in enumerate(rd(name).split("\n"), 1):
            if re.search(r"std::fs|File::open|SystemTime::now|memmap|\.is_dir\(\)|\.is_file\(\)|canonicalize|symlink_metadata", l) and "#[test]" not in l:
                left.append(f"{name}:{i}: {l.strip()}")
print("--- remaining suspicious lines ---")
print("\n".join(left[:60]))
