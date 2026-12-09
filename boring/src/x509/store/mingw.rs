use foreign_types::ForeignTypeRef;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;

#[allow(dead_code)]
mod bindings;

use super::X509StoreBuilderRef;
use crate::cvt_p;
use crate::error::ErrorStack;
use crate::ffi;
use bindings::GetEnvironmentVariableA;

impl X509StoreBuilderRef {
    pub(super) fn set_default_paths_mingw(&mut self) -> Result<(), ErrorStack> {
        let file = default_path(c"SSL_CERT_FILE", unsafe {
            ffi::X509_get_default_cert_file()
        })?;
        let dir = default_path(c"SSL_CERT_DIR", unsafe { ffi::X509_get_default_cert_dir() })?;

        unsafe {
            let lookup = cvt_p(ffi::X509_STORE_add_lookup(
                self.as_ptr(),
                ffi::X509_LOOKUP_file(),
            ))?;
            ffi::X509_LOOKUP_load_file(lookup, file.as_ptr(), ffi::X509_FILETYPE_PEM);

            let lookup = cvt_p(ffi::X509_STORE_add_lookup(
                self.as_ptr(),
                ffi::X509_LOOKUP_hash_dir(),
            ))?;
            ffi::X509_LOOKUP_add_dir(lookup, dir.as_ptr(), ffi::X509_FILETYPE_PEM);
        }

        ErrorStack::clear();
        Ok(())
    }
}

fn default_path(variable: &CStr, default: *const c_char) -> Result<CString, ErrorStack> {
    debug_assert!(!default.is_null());
    match environment_variable(variable)? {
        Some(path) => Ok(path),
        None => Ok(unsafe { CStr::from_ptr(default) }.to_owned()),
    }
}

fn environment_variable(variable: &CStr) -> Result<Option<CString>, ErrorStack> {
    let mut buffer = Vec::new();

    loop {
        let output = if buffer.is_empty() {
            ptr::null_mut()
        } else {
            buffer.as_mut_ptr()
        };
        let length = unsafe {
            GetEnvironmentVariableA(variable.as_ptr().cast(), output, buffer.len() as u32)
        };
        if length == 0 {
            return Ok(None);
        }
        if length < buffer.len() as u32 {
            buffer.truncate(length as usize + 1);
            return CString::from_vec_with_nul(buffer)
                .map(Some)
                .map_err(ErrorStack::internal_error);
        }
        buffer.resize(length as usize, 0);
    }
}
