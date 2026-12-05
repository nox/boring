//! Describe a context in which to verify an `X509` certificate.
//!
//! The `X509` certificate store holds trusted CA certificates used to verify
//! peer certificates.
//!
//! # Example
//!
//! ```rust
//! use boring::x509::store::{X509StoreBuilder, X509Store};
//! use boring::x509::{X509, X509Name};
//! use boring::asn1::Asn1Time;
//! use boring::pkey::PKey;
//! use boring::hash::MessageDigest;
//! use boring::rsa::Rsa;
//! use boring::nid::Nid;
//!
//! let rsa = Rsa::generate(2048).unwrap();
//! let pkey = PKey::from_rsa(rsa).unwrap();
//! let mut name = X509Name::builder().unwrap();
//!
//! name.append_entry_by_nid(Nid::COMMONNAME, "foobar.com").unwrap();
//!
//! let name = name.build();
//! let mut builder = X509::builder().unwrap();
//!
//! // Sep 27th, 2016
//! let sample_time = Asn1Time::from_unix(1474934400).unwrap();
//!
//! builder.set_version(2).unwrap();
//! builder.set_subject_name(&name).unwrap();
//! builder.set_issuer_name(&name).unwrap();
//! builder.set_pubkey(&pkey).unwrap();
//! builder.set_not_before(&sample_time);
//! builder.set_not_after(&sample_time);
//! builder.sign(&pkey, MessageDigest::sha256()).unwrap();
//!
//! let certificate: X509 = builder.build();
//! let mut builder = X509StoreBuilder::new().unwrap();
//! let _ = builder.add_cert(&certificate);
//! let store: X509Store = builder.build();
//! ```

use crate::bio::{Bio, Gets};
use crate::error::ErrorStack;
use crate::ffi;
use crate::stack::StackRef;
use crate::x509::crl::X509CrlRef;
use crate::x509::info::X509Info;
use crate::x509::lookup::X509LookupMethodRef;
use crate::x509::verify::{X509VerifyFlags, X509VerifyParamRef};
use crate::x509::{X509Object, X509Ref, X509};
use crate::{cvt, cvt_p};
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl_macros::corresponds;
use std::env;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, BufReader};
use std::mem::ManuallyDrop;
use std::os::raw::c_int;
use std::path::{Path, PathBuf};
use std::ptr;

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_STORE;
    fn drop = ffi::X509_STORE_free;

    /// A builder type used to construct an `X509Store`.
    pub struct X509StoreBuilder;
}

impl X509StoreBuilder {
    /// Returns a builder for a certificate store.
    ///
    /// The store is initially empty.
    pub fn new() -> Result<X509StoreBuilder, ErrorStack> {
        unsafe {
            ffi::init();

            cvt_p(ffi::X509_STORE_new()).map(|p| X509StoreBuilder::from_ptr(p))
        }
    }

    /// Constructs the `X509Store`.
    #[must_use]
    pub fn build(self) -> X509Store {
        X509Store(ManuallyDrop::new(self).0)
    }
}

impl X509StoreBuilderRef {
    /// Adds a certificate to the certificate store.
    #[corresponds(X509_STORE_add_cert)]
    pub fn add_cert(&mut self, cert: impl AsRef<X509Ref>) -> Result<(), ErrorStack> {
        let cert = cert.as_ref();
        unsafe { cvt(ffi::X509_STORE_add_cert(self.as_ptr(), cert.as_ptr())) }
    }

    /// Adds a certificate revocation list to the store.
    #[corresponds(X509_STORE_add_crl)]
    pub fn add_crl(&mut self, crl: impl AsRef<X509CrlRef>) -> Result<(), ErrorStack> {
        self.add_crl_ref(crl.as_ref())
    }

    fn add_crl_ref(&mut self, crl: &X509CrlRef) -> Result<(), ErrorStack> {
        unsafe { cvt(ffi::X509_STORE_add_crl(self.as_ptr(), crl.as_ptr())) }
    }

    /// Load certificates from their default locations.
    ///
    /// These locations are read from the `SSL_CERT_FILE` and `SSL_CERT_DIR`
    /// environment variables if present, or defaults specified at OpenSSL
    /// build time otherwise.
    #[corresponds(X509_STORE_set_default_paths)]
    pub fn set_default_paths(&mut self) -> Result<(), ErrorStack> {
        let file = env::var_os("SSL_CERT_FILE").map(PathBuf::from);
        let file = match &file {
            Some(file) => file.as_path(),
            None => X509::default_cert_file(),
        };
        if let Err(error) = self.load_cert_crl_file(file) {
            error.put();
        }

        let dir = env::var_os("SSL_CERT_DIR").map(PathBuf::from);
        let dir = match &dir {
            Some(dir) => dir.as_path(),
            None => X509::default_cert_dir(),
        };
        let lookup = self.add_lookup(X509LookupMethodRef::hash_dir())?;
        // Match X509_STORE_set_default_paths: failure to load either default
        // location is ignored, while failure to allocate the lookup is not.
        if let Err(error) = lookup.add_dir(dir) {
            error.put();
        }
        ErrorStack::clear();
        Ok(())
    }

    pub(crate) fn load_locations(
        &mut self,
        ca_file: Option<&Path>,
        ca_path: Option<&Path>,
    ) -> Result<(), ErrorStack> {
        if let Some(file) = ca_file {
            self.load_cert_crl_file(file)?;
        }

        if let Some(path) = ca_path {
            self.add_lookup(X509LookupMethodRef::hash_dir())?
                .add_dir(path)?;
        } else if ca_file.is_none() {
            unsafe {
                cvt(ffi::X509_STORE_load_locations(
                    self.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                ))?;
            }
        }

        Ok(())
    }

    fn load_cert_crl_file(&mut self, path: &Path) -> Result<(), ErrorStack> {
        let file = File::open(path).map_err(|error| file_open_error(path, error))?;
        let reader = BufReader::new(file);
        let mut bio = match Bio::from_method(Gets::new(reader)) {
            Ok(bio) => bio,
            Err(error) => return Err(with_x509_error(error, ffi::ERR_LIB_SYS.0 as c_int)),
        };
        let infos = match X509Info::from_pem_bio(&mut bio) {
            Ok(infos) => infos,
            Err(error) => return Err(with_x509_error(error, ffi::ERR_LIB_PEM.0 as c_int)),
        };
        let mut count = 0;

        for info in &infos {
            if let Some(certificate) = info.certificate() {
                if let Err(error) = self.add_cert(certificate) {
                    return insertion_failure(count, error);
                }
                count += 1;
            }
            if let Some(crl) = info.crl() {
                if let Err(error) = self.add_crl_ref(crl) {
                    return insertion_failure(count, error);
                }
                count += 1;
            }
        }

        if count == 0 {
            put_error(ffi::ERR_LIB_X509.0, ffi::X509_R_NO_CERTIFICATE_OR_CRL_FOUND);
            return Err(ErrorStack::get());
        }

        Ok(())
    }

    /// Sets certificate chain validation related flags.
    #[corresponds(X509_STORE_set_flags)]
    pub fn try_set_flags(&mut self, flags: X509VerifyFlags) -> Result<(), ErrorStack> {
        unsafe { cvt(ffi::X509_STORE_set_flags(self.as_ptr(), flags.bits())) }
    }

    /// Sets certificate chain validation related flags.
    #[corresponds(X509_STORE_set_flags)]
    pub fn set_flags(&mut self, flags: X509VerifyFlags) {
        self.try_set_flags(flags).expect("use try_set_flags");
    }

    /// Returns a mutable reference to the X509 verification configuration.
    #[corresponds(X509_STORE_get0_param)]
    pub fn verify_param_mut(&mut self) -> &mut X509VerifyParamRef {
        unsafe { X509VerifyParamRef::from_ptr_mut(ffi::X509_STORE_get0_param(self.as_ptr())) }
    }

    /// See [`Self::verify_param_mut`].
    pub fn param_mut(&mut self) -> &mut X509VerifyParamRef {
        self.verify_param_mut()
    }

    /// Sets certificate chain validation related parameters.
    #[corresponds(X509_STORE_set1_param)]
    pub fn set_param(&mut self, param: &X509VerifyParamRef) -> Result<(), ErrorStack> {
        unsafe { cvt(ffi::X509_STORE_set1_param(self.as_ptr(), param.as_ptr())) }
    }

    /// For testing only
    #[cfg(test)]
    pub fn objects_len(&self) -> usize {
        unsafe {
            StackRef::<X509Object>::from_ptr(ffi::X509_STORE_get0_objects(self.as_ptr())).len()
        }
    }
}

fn file_open_error(path: &Path, error: io::Error) -> ErrorStack {
    let Some(reason) = error.raw_os_error() else {
        return ErrorStack::internal_error(error);
    };

    put_error(ffi::ERR_LIB_SYS.0, reason);
    if let Ok(data) = CString::new(format!("fopen('{}','rb')", path.display())) {
        unsafe { ffi::ERR_add_error_data(1, data.as_ptr().cast_mut()) };
    }
    let reason = if error.kind() == io::ErrorKind::NotFound {
        ffi::BIO_R_NO_SUCH_FILE
    } else {
        ffi::ERR_LIB_SYS.0 as c_int
    };
    put_error(ffi::ERR_LIB_BIO.0, reason);
    put_error(ffi::ERR_LIB_X509.0, ffi::ERR_LIB_SYS.0 as c_int);
    ErrorStack::get()
}

fn insertion_failure(count: usize, error: ErrorStack) -> Result<(), ErrorStack> {
    if count == 0 {
        Err(error)
    } else {
        error.put();
        Ok(())
    }
}

fn with_x509_error(error: ErrorStack, reason: c_int) -> ErrorStack {
    error.put();
    put_error(ffi::ERR_LIB_X509.0, reason);
    ErrorStack::get()
}

fn put_error(library: u32, reason: c_int) {
    unsafe { ffi::ERR_put_error(library as c_int, 0, reason, ptr::null(), 0) }
}

foreign_type_and_impl_send_sync! {
    type CType = ffi::X509_STORE;
    fn drop = ffi::X509_STORE_free;

    /// A certificate store to hold trusted `X509` certificates.
    pub struct X509Store;
}

impl ToOwned for X509StoreRef {
    type Owned = X509Store;

    fn to_owned(&self) -> X509Store {
        unsafe {
            ffi::X509_STORE_up_ref(self.as_ptr());
            X509Store::from_ptr(self.as_ptr())
        }
    }
}

impl Clone for X509Store {
    fn clone(&self) -> X509Store {
        (**self).to_owned()
    }
}

impl X509StoreRef {
    /// Get a reference to the cache of certificates in this store.
    ///
    /// # Safety
    /// No operation that may modify the store's shared cache may occur for the
    /// lifetime of the returned reference. Such operations may use shared
    /// references to the store.
    #[deprecated(
        note = "Direct access to the shared cache is unsafe: https://github.com/sfackler/rust-openssl/issues/2096"
    )]
    #[corresponds(X509_STORE_get0_objects)]
    #[must_use]
    pub unsafe fn objects(&self) -> &StackRef<X509Object> {
        unsafe { StackRef::from_ptr(ffi::X509_STORE_get0_objects(self.as_ptr())) }
    }

    /// For testing only, where it doesn't have to expose an unsafe pointer
    #[cfg(test)]
    #[allow(deprecated)]
    #[must_use]
    pub fn objects_len(&self) -> usize {
        unsafe { self.objects().len() }
    }
}

#[test]
#[allow(clippy::redundant_clone)]
#[should_panic = "Shared X509Store can't be mutated"]
fn set_cert_store_pevents_mutability() {
    use crate::ssl::*;

    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();
    let store = X509StoreBuilder::new().unwrap().build();

    ctx.set_cert_store(store.clone());

    // This is bad.
    let _aliased_store = ctx.cert_store_mut();
}

#[test]
fn load_locations_reads_certificate_file() {
    let mut store = X509StoreBuilder::new().unwrap();
    let certificate = Path::new(env!("CARGO_MANIFEST_DIR")).join("test/root-ca.pem");

    store.load_locations(Some(&certificate), None).unwrap();

    assert_eq!(store.objects_len(), 1);
}

#[test]
fn load_locations_matches_boringssl_file_errors() {
    let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("test/no-such-certificate.pem");

    assert_load_error_matches_boringssl(&missing);
}

#[test]
fn load_locations_matches_boringssl_no_certificate_errors() {
    let private_key = Path::new(env!("CARGO_MANIFEST_DIR")).join("test/key.pem");

    assert_load_error_matches_boringssl(&private_key);
}

#[test]
fn load_locations_matches_boringssl_directory_errors() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("test");

    assert_load_error_matches_boringssl(&directory);
}

#[test]
fn load_locations_matches_boringssl_pem_errors() {
    let malformed = Path::new(env!("CARGO_MANIFEST_DIR")).join("test/malformed-cert.pem");

    assert_load_error_matches_boringssl(&malformed);
}

#[test]
fn x509_system_error_wrapper_matches_boringssl() {
    let missing = Path::new(env!("CARGO_MANIFEST_DIR")).join("test/no-such-certificate.pem");
    let path = test_path_to_cstring(&missing);

    ErrorStack::clear();
    let bio = unsafe { ffi::BIO_new_file(path.as_ptr(), c"rb".as_ptr()) };
    assert!(bio.is_null());
    let inner = ErrorStack::get();

    let rust_error = with_x509_error(inner, ffi::ERR_LIB_SYS.0 as c_int);
    let ffi_error = boringssl_load_error(&missing);
    assert_error_stack_matches(&rust_error, &ffi_error);
}

#[test]
fn x509_pem_error_wrapper_matches_boringssl() {
    let malformed = Path::new(env!("CARGO_MANIFEST_DIR")).join("test/malformed-cert.pem");
    let path = test_path_to_cstring(&malformed);

    ErrorStack::clear();
    let bio = unsafe { ffi::BIO_new_file(path.as_ptr(), c"rb".as_ptr()) };
    assert!(!bio.is_null());
    let infos = unsafe {
        let infos = ffi::PEM_X509_INFO_read_bio(bio, ptr::null_mut(), None, ptr::null_mut());
        ffi::BIO_free(bio);
        infos
    };
    assert!(infos.is_null());
    let inner = ErrorStack::get();

    let rust_error = with_x509_error(inner, ffi::ERR_LIB_PEM.0 as c_int);
    let ffi_error = boringssl_load_error(&malformed);
    assert_error_stack_matches(&rust_error, &ffi_error);
}

#[cfg(test)]
fn assert_load_error_matches_boringssl(path: &Path) {
    let mut rust_store = X509StoreBuilder::new().unwrap();
    ErrorStack::clear();
    let rust_error = rust_store.load_locations(Some(path), None).unwrap_err();

    let ffi_error = boringssl_load_error(path);
    assert_error_stack_matches(&rust_error, &ffi_error);
}

#[cfg(test)]
fn boringssl_load_error(path: &Path) -> ErrorStack {
    let ffi_store = X509StoreBuilder::new().unwrap();
    let path = test_path_to_cstring(path);
    ErrorStack::clear();
    unsafe {
        cvt(ffi::X509_STORE_load_locations(
            ffi_store.as_ptr(),
            path.as_ptr(),
            ptr::null(),
        ))
        .unwrap_err()
    }
}

#[cfg(test)]
fn assert_error_stack_matches(rust_error: &ErrorStack, ffi_error: &ErrorStack) {
    assert_eq!(rust_error.errors().len(), ffi_error.errors().len());
    for (rust_error, ffi_error) in rust_error.errors().iter().zip(ffi_error.errors()) {
        assert_eq!(rust_error.library_code(), ffi_error.library_code());
        assert_eq!(rust_error.reason_code(), ffi_error.reason_code());
        assert_eq!(rust_error.data(), ffi_error.data());
    }
}

#[cfg(test)]
fn test_path_to_cstring(path: &Path) -> CString {
    CString::new(path.as_os_str().as_encoded_bytes()).unwrap()
}
