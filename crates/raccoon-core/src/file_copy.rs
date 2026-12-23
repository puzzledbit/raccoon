//! Descriptor-based file copying and bounded metadata verification.
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{File, FileTimes},
    io,
    os::unix::ffi::OsStrExt,
};

const METADATA_LIMIT: usize = 16 * 1024 * 1024;

fn attributes(file: &File) -> io::Result<BTreeMap<OsString, Vec<u8>>> {
    use rustix::fs::{fgetxattr, fgetxattr_query, flistxattr, flistxattr_query};
    let size = match flistxattr_query(file) {
        Ok(size) => size,
        Err(rustix::io::Errno::NOTSUP) => return Ok(BTreeMap::new()),
        Err(error) => return Err(error.into()),
    };
    if size > 65536 {
        return Err(io::Error::other(
            "Too many extended attributes to verify safely",
        ));
    }
    let mut names = vec![0; size.max(1)];
    let count = flistxattr(file, names.as_mut_slice())?;
    let mut result = BTreeMap::new();
    let mut total = 0usize;
    for name in names[..count].split(|b| *b == 0).filter(|s| !s.is_empty()) {
        let name = std::ffi::OsStr::from_bytes(name);
        let size = fgetxattr_query(file, name)?;
        total = total
            .checked_add(size)
            .ok_or_else(|| io::Error::other("Metadata size overflow"))?;
        if total > METADATA_LIMIT {
            return Err(io::Error::other(
                "Extended metadata exceeds the 16 MiB verification limit; keep the original and use your file manager to archive it",
            ));
        }
        let mut value = vec![0; size.max(1)];
        let count = fgetxattr(file, name, value.as_mut_slice())?;
        value.truncate(count);
        result.insert(name.to_owned(), value);
    }
    Ok(result)
}

pub(crate) fn verify_metadata(source: &File, copy: &File) -> io::Result<()> {
    if attributes(source)? != attributes(copy)? {
        return Err(io::Error::other(
            "Extended metadata differs between the original and its copy; the original was kept",
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn native_copy(source: &File, copy: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: both descriptors belong to live File values for regular files.
    // fcopyfile accepts a null optional state and does not retain these fds.
    let status = unsafe {
        libc::fcopyfile(
            source.as_raw_fd(),
            copy.as_raw_fd(),
            std::ptr::null_mut(),
            libc::COPYFILE_METADATA | libc::COPYFILE_DATA,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(crate) fn copy(source: &mut File, destination: &mut File) -> io::Result<()> {
    let metadata = source.metadata()?;
    #[cfg(target_os = "macos")]
    native_copy(source, destination)?;
    #[cfg(not(target_os = "macos"))]
    {
        io::copy(source, destination)?;
        for (name, value) in attributes(source)? {
            rustix::fs::fsetxattr(
                &*destination,
                name.as_os_str(),
                &value,
                rustix::fs::XattrFlags::empty(),
            )?;
        }
        destination.set_permissions(metadata.permissions())?;
    }
    destination.set_times(FileTimes::new().set_modified(metadata.modified()?))?;
    verify_metadata(source, destination)
}
