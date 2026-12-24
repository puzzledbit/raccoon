//! Descriptor-based file copying and bounded metadata verification.
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{File, FileTimes},
    io,
    os::unix::ffi::OsStrExt,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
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
mod native {
    use super::{AtomicBool, AtomicU64, File, Ordering, io};
    use std::{
        ffi::{c_char, c_int, c_void},
        os::fd::AsRawFd,
        sync::atomic::AtomicI32,
    };
    struct State(libc::copyfile_state_t);
    impl Drop for State {
        fn drop(&mut self) {
            // SAFETY: this state came from copyfile_state_alloc and has one owner.
            if !self.0.is_null() {
                unsafe {
                    libc::copyfile_state_free(self.0);
                }
            }
        }
    }
    struct Context<'a> {
        cancel: &'a AtomicBool,
        progress: &'a AtomicU64,
        base: u64,
        error: AtomicI32,
    }
    unsafe extern "C" fn callback(
        what: c_int,
        event: c_int,
        state: libc::copyfile_state_t,
        _source: *const c_char,
        _destination: *const c_char,
        context: *mut c_void,
    ) -> c_int {
        if context.is_null() {
            return libc::COPYFILE_QUIT;
        }
        // SAFETY: copy() supplies this live Context for the synchronous native
        // call. The callback neither retains pointers nor performs unwinding work.
        let context = unsafe { &*context.cast::<Context<'_>>() };
        if event == libc::COPYFILE_ERR {
            // Returning CONTINUE would retry indefinitely on a full or detached
            // destination. Preserve errno before the native API returns QUIT.
            context.error.store(
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO),
                Ordering::Relaxed,
            );
            return libc::COPYFILE_QUIT;
        }
        if context.cancel.load(Ordering::Relaxed) {
            return libc::COPYFILE_QUIT;
        }
        if what == libc::COPYFILE_COPY_DATA && event == libc::COPYFILE_PROGRESS {
            let mut copied: libc::off_t = 0;
            // SAFETY: COPIED writes one off_t into the provided live variable.
            if unsafe {
                libc::copyfile_state_get(
                    state,
                    libc::COPYFILE_STATE_COPIED.unsigned_abs(),
                    (&raw mut copied).cast(),
                )
            } == 0
            {
                context.progress.fetch_max(
                    context
                        .base
                        .saturating_add(u64::try_from(copied).unwrap_or_default()),
                    Ordering::Relaxed,
                );
            }
        }
        libc::COPYFILE_CONTINUE
    }
    pub(super) fn copy(
        source: &File,
        destination: &File,
        cancel: &AtomicBool,
        progress: &AtomicU64,
    ) -> io::Result<()> {
        // SAFETY: allocation takes no arguments; a null result is handled.
        let state = State(unsafe { libc::copyfile_state_alloc() });
        if state.0.is_null() {
            return Err(io::Error::other("Could not allocate file-copy state"));
        }
        let context = Context {
            cancel,
            progress,
            base: progress.load(Ordering::Relaxed),
            error: AtomicI32::new(0),
        };
        // SAFETY: both settings use the documented callback ABI. Context and
        // both regular-file descriptors remain live until fcopyfile returns.
        let status = unsafe {
            if libc::copyfile_state_set(
                state.0,
                libc::COPYFILE_STATE_STATUS_CB.unsigned_abs(),
                callback as *const c_void,
            ) != 0
                || libc::copyfile_state_set(
                    state.0,
                    libc::COPYFILE_STATE_STATUS_CTX.unsigned_abs(),
                    (&raw const context).cast(),
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            libc::fcopyfile(
                source.as_raw_fd(),
                destination.as_raw_fd(),
                state.0,
                libc::COPYFILE_METADATA | libc::COPYFILE_DATA,
            )
        };
        crate::transfer::check_cancelled(cancel)?;
        let error = context.error.load(Ordering::Relaxed);
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        progress.fetch_max(
            context.base.saturating_add(source.metadata()?.len()),
            Ordering::Relaxed,
        );
        Ok(())
    }
}

pub(crate) fn copy(
    source: &mut File,
    destination: &mut File,
    cancel: &AtomicBool,
    progress: &AtomicU64,
) -> io::Result<()> {
    crate::transfer::check_cancelled(cancel)?;
    let metadata = source.metadata()?;
    #[cfg(target_os = "macos")]
    native::copy(source, destination, cancel, progress)?;
    #[cfg(not(target_os = "macos"))]
    {
        use std::io::{Read, Write};
        let mut buffer = vec![0; 64 * 1024];
        loop {
            crate::transfer::check_cancelled(cancel)?;
            let count = source.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            destination.write_all(&buffer[..count])?;
            progress.fetch_add(count as u64, Ordering::Relaxed);
        }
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
    crate::transfer::check_cancelled(cancel)?;
    verify_metadata(source, destination)
}
