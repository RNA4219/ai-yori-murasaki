use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf, Prefix};

use pyo3::prelude::*;

#[link(name = "kernel32")]
extern "system" {
    fn GetFileAttributesW(path: *const u16) -> u32;
}

/// 通常のドライブ上で全階層を毎回検査する。判定不能なら呼び出し元の lstat へ戻す。
#[pyfunction]
pub(super) fn reparse_status(py: Python<'_>, path: PathBuf) -> Option<bool> {
    py.detach(move || inspect_ancestors(&path))
}

fn inspect_ancestors(path: &Path) -> Option<bool> {
    let mut parts = path.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return None;
    };
    if !matches!(prefix.kind(), Prefix::Disk(_))
        || parts.next() != Some(Component::RootDir)
        || !parts.all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let ancestors: Vec<_> = path.ancestors().collect();
    let mut wide = Vec::new();
    for ancestor in ancestors.into_iter().rev() {
        wide.clear();
        wide.extend(ancestor.as_os_str().encode_wide());
        if wide.contains(&0) {
            return None;
        }
        wide.push(0);
        // SAFETY: wide はこの呼び出し中に有効な NUL 終端の UTF-16 バッファ。
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == u32::MAX {
            return None;
        }
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Some(true);
        }
    }
    Some(false)
}
