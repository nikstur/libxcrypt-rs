//! Bindings for libxcrypt.
//!
//! # Examples
//!
//! Hash a phrase with the best available hashing method and default parameters:
//!
//! ```
//! use xcrypt::{crypt, crypt_gensalt};
//!
//! let setting = crypt_gensalt(None, 0, None).unwrap();
//! crypt("hello", &setting);
//! ```
//!
//! You can also explicitly request a specific hashing method:
//!
//! ```
//! use xcrypt::{crypt, crypt_gensalt};
//!
//! let setting = crypt_gensalt(Some("$6$"), 0, None).unwrap();
//! crypt("hello", &setting);
//! ```

/// Maximum number of bytes of a passphrase.
const MAX_PASSPHRASE_SIZE: usize = xcrypt_sys::CRYPT_MAX_PASSPHRASE_SIZE as usize;

use std::{
    alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error},
    ffi::{CStr, CString, c_char, c_ulong, c_void},
    fmt, io,
};

#[derive(Debug)]
pub enum Error {
    /// And invalid argument was provided.
    InvalidArgument(String),
    /// Input phrase is too long for specified hashing method.
    PhraseTooLong,
    /// No random number generator is available on the platform.
    RngNotAvailable,
    /// An unknown IO error occurred.
    IoError(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::InvalidArgument(ref msg) => write!(f, "{msg}"),
            Self::PhraseTooLong => {
                write!(f, "Input phrase is too long for specified hashing method")
            }
            Self::RngNotAvailable => {
                write!(f, "No random number generator is available on the platform")
            }
            Self::IoError(..) => {
                write!(f, "An unknown IO error occured")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match *self {
            Self::IoError(ref e) => Some(e),
            _ => None,
        }
    }
}

impl Error {
    fn invalid_argument(msg: &str) -> Error {
        Self::InvalidArgument(msg.into())
    }
}

/// Compile a string for use as the setting argument to crypt.
///
/// Internally, this calls `crypt_gensalt_rn` so that this function can be called from multiple
/// threads at the same time.
pub fn crypt_gensalt(
    prefix: Option<&str>,
    count: c_ulong,
    random_bytes: Option<&[u8]>,
) -> Result<String, Error> {
    let c_prefix = prefix
        .map(|s| CString::new(s).map_err(|_| Error::invalid_argument("Prefix contains NULL byte")))
        .transpose()?;
    let c_prefix_ptr = match &c_prefix {
        Some(cs) => cs.as_ptr(),
        None => std::ptr::null(),
    };

    if random_bytes.is_some_and(<[u8]>::is_empty) {
        return Err(Error::invalid_argument(
            "Random bytes cannot be an empty slice",
        ));
    }

    let rbytes_ptr = match &random_bytes {
        Some(rb) => rb.as_ptr().cast::<c_char>(),
        None => std::ptr::null(),
    };
    let nrbytes = random_bytes
        .as_ref()
        .map_or(0, |rb| rb.len())
        .try_into()
        .map_err(|_| Error::invalid_argument("Too many random bytes"))?;

    let mut output = [0; xcrypt_sys::CRYPT_GENSALT_OUTPUT_SIZE as usize];
    let output_len = output.len().try_into().map_err(|_| {
        Error::invalid_argument(
            "Output buffer is too big. This is an internal error and should never occur",
        )
    })?;

    let c_settings = unsafe {
        let settings_ptr = xcrypt_sys::crypt_gensalt_rn(
            c_prefix_ptr,
            count,
            rbytes_ptr,
            nrbytes,
            output.as_mut_ptr(),
            output_len,
        );

        // Since a null pointer is always an error, always return an error.
        if settings_ptr.is_null() {
            let last_os_error = io::Error::last_os_error();
            let error = match last_os_error.raw_os_error() {
                Some(libc::EINVAL | libc::ERANGE) => {
                    Error::invalid_argument("Invalid prefix, count, or random_bytes")
                }
                Some(libc::ENOSYS | libc::EACCES | libc::EIO) => Error::RngNotAvailable,
                _ => Error::IoError(last_os_error),
            };
            return Err(error);
        }

        CStr::from_ptr(settings_ptr)
    };

    Ok(c_settings.to_string_lossy().to_string())
}

/// The `crypt_data` for `crypt_rn()`.
///
/// Allocates memory on the heap as `crypt_data` is quite large at 32KiB.
///
/// Zeroes the memory as per the instructions from `crypt(3)`.
struct CryptData {
    ptr: *mut u8,
    layout: Layout,
}

impl CryptData {
    fn new() -> Self {
        unsafe {
            let layout = Layout::new::<xcrypt_sys::crypt_data>();
            let ptr = alloc_zeroed(layout);
            if ptr.is_null() {
                handle_alloc_error(layout);
            }
            Self { ptr, layout }
        }
    }

    fn as_ptr(&self) -> *mut xcrypt_sys::crypt_data {
        self.ptr.cast::<xcrypt_sys::crypt_data>()
    }

    fn size(&self) -> usize {
        self.layout.size()
    }
}

impl Drop for CryptData {
    fn drop(&mut self) {
        unsafe {
            dealloc(self.ptr, self.layout);
        }
    }
}

/// Irreversibly hash `phrase` for storage in the system password database (shadow(5)) using a
/// cryptographic hashing method.
///
/// Internally, this calls `crypt_rn` so that this function can be safely called from multiple
/// threads at the same time and errors are caught consistently.
pub fn crypt(phrase: &str, setting: &str) -> Result<String, Error> {
    let c_phrase =
        CString::new(phrase).map_err(|_| Error::invalid_argument("Phrase contains NULL byte"))?;
    let c_setting =
        CString::new(setting).map_err(|_| Error::invalid_argument("Setting contains NULL byte"))?;

    let hashed_phrase = unsafe {
        // This is dropped when the unsafe block is exited
        let crypt_data = CryptData::new();

        let c_size = crypt_data.size().try_into().map_err(|_| {
            Error::invalid_argument(
                "crypt_data is too big. This is an interal error that should never occur",
            )
        })?;

        // `crypt_rn` is more robust than `crypt_r` because it always returns a null pointer on
        // failure regardless on how libxcrypt was built. `crypt_r` returns the string "*0" or "*1"
        // if libxcrypt wasn't built with `--disable-failure-tokens`
        let hashed_phrase_ptr = xcrypt_sys::crypt_rn(
            c_phrase.as_ptr(),
            c_setting.as_ptr(),
            crypt_data.as_ptr().cast::<c_void>(),
            c_size,
        );

        // Since a null pointer is alwasy an error, always return an error.
        if hashed_phrase_ptr.is_null() {
            let last_os_error = io::Error::last_os_error();
            let error = match last_os_error.raw_os_error() {
                Some(libc::ERANGE) if phrase.len() >= MAX_PASSPHRASE_SIZE => Error::PhraseTooLong,
                Some(libc::EINVAL | libc::ERANGE) => Error::invalid_argument("Invalid setting"),
                _ => Error::IoError(last_os_error),
            };
            return Err(error);
        }

        let hashed_phrase = CStr::from_ptr(hashed_phrase_ptr).to_string_lossy();

        // A hash never starts with '*', only a failure token does. Never return one as a hash.
        if hashed_phrase.starts_with('*') {
            return Err(Error::invalid_argument("Invalid setting"));
        }

        hashed_phrase.to_string()
    };
    Ok(hashed_phrase)
}
