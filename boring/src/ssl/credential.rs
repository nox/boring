use crate::crypto_buffer::CryptoBuffer;
use crate::error::ErrorStack;
use crate::ex_data::Index;
use crate::pkey::{PKeyRef, Private};
use crate::ssl::callbacks;
use crate::ssl::{
    PrivateKeyMethod, SslRef, SslSignatureAlgorithm, TrustAnchorGroup, TrustAnchorId,
};
use crate::{cvt, cvt_0i, cvt_n, cvt_p};
use crate::{ffi, free_data_box};
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl_macros::corresponds;
use std::any::TypeId;
use std::collections::HashMap;
use std::ffi::{c_int, c_void};
use std::mem;
use std::ptr;
use std::sync::{LazyLock, Mutex};

static SSL_CREDENTIAL_INDEXES: LazyLock<Mutex<HashMap<TypeId, c_int>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

foreign_type_and_impl_send_sync! {
    type CType = ffi::SSL_CREDENTIAL;
    fn drop = ffi::SSL_CREDENTIAL_free;
    fn clone = clone_ssl_credential;

    /// A credential.
    pub struct SslCredential;
}

unsafe fn clone_ssl_credential(credential: *mut ffi::SSL_CREDENTIAL) -> *mut ffi::SSL_CREDENTIAL {
    unsafe { ffi::SSL_CREDENTIAL_up_ref(credential) };
    credential
}

impl SslCredential {
    /// Creates an empty X.509 credential.
    #[corresponds(SSL_CREDENTIAL_new_x509)]
    pub fn new_x509() -> Result<SslCredentialBuilder, ErrorStack> {
        unsafe {
            Ok(SslCredentialBuilder(Self::from_ptr(cvt_p(
                ffi::SSL_CREDENTIAL_new_x509(),
            )?)))
        }
    }

    /// Create a credential suitable for a handshake using a raw public key.
    #[corresponds(SSL_CREDENTIAL_new_raw_public_key_empty)]
    #[cfg(feature = "rpk")]
    pub fn new_raw_public_key() -> Result<SslCredentialBuilder, ErrorStack> {
        unsafe {
            Ok(SslCredentialBuilder(Self::from_ptr(cvt_p(
                ffi::SSL_CREDENTIAL_new_raw_public_key_empty(),
            )?)))
        }
    }

    /// Returns a new extra data index.
    ///
    /// Each invocation of this function is guaranteed to return a distinct index. These can be used
    /// to store data in the context that can be retrieved later by callbacks, for example.
    #[corresponds(SSL_CREDENTIAL_get_ex_new_index)]
    pub fn new_ex_index<T>() -> Result<Index<Self, T>, ErrorStack>
    where
        T: 'static + Sync + Send,
    {
        unsafe {
            ffi::init();
            let idx = cvt_n(get_new_ssl_credential_idx(Some(free_data_box::<T>)))?;
            Ok(Index::from_raw(idx))
        }
    }

    // FIXME should return a result?
    pub(crate) fn cached_ex_index<T>() -> Index<Self, T>
    where
        T: 'static + Sync + Send,
    {
        unsafe {
            let idx = *SSL_CREDENTIAL_INDEXES
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(TypeId::of::<T>())
                .or_insert_with(|| Self::new_ex_index::<T>().unwrap().as_raw());
            Index::from_raw(idx)
        }
    }
}

impl SslCredentialRef {
    /// Returns `true` if the credential has all required properties configured.
    #[corresponds(SSL_CREDENTIAL_is_complete)]
    #[must_use]
    pub fn is_complete(&self) -> bool {
        unsafe { ffi::SSL_CREDENTIAL_is_complete(self.as_ptr()) != 0 }
    }

    /// Returns a reference to the extra data at the specified index.
    #[corresponds(SSL_CREDENTIAL_get_ex_data)]
    #[must_use]
    pub fn ex_data<T>(&self, index: Index<SslCredential, T>) -> Option<&T> {
        unsafe {
            let data = ffi::SSL_CREDENTIAL_get_ex_data(self.as_ptr(), index.as_raw());
            if data.is_null() {
                None
            } else {
                Some(&*(data as *const T))
            }
        }
    }

    // Unsafe because SSL contexts are not guaranteed to be unique, we call
    // this only from SslCredentialBuilder.
    #[corresponds(SSL_CREDENTIAL_get_ex_data)]
    pub(crate) unsafe fn ex_data_mut<T>(
        &mut self,
        index: Index<SslCredential, T>,
    ) -> Option<&mut T> {
        let data = ffi::SSL_CREDENTIAL_get_ex_data(self.as_ptr(), index.as_raw());
        if data.is_null() {
            None
        } else {
            Some(&mut *data.cast::<T>())
        }
    }

    // Unsafe because SSL contexts are not guaranteed to be unique, we call
    // this only from SslCredentialBuilder.
    #[corresponds(SSL_CREDENTIAL_set_ex_data)]
    pub(crate) unsafe fn replace_ex_data<T>(
        &mut self,
        index: Index<SslCredential, T>,
        data: T,
    ) -> Option<T> {
        if let Some(old) = self.ex_data_mut(index) {
            return Some(mem::replace(old, data));
        }

        unsafe {
            let data = Box::into_raw(Box::new(data)).cast::<c_void>();
            ffi::SSL_CREDENTIAL_set_ex_data(self.as_ptr(), index.as_raw(), data);
        }

        None
    }
}

/// A builder for [`SslCredential`]
pub struct SslCredentialBuilder(SslCredential);

impl SslCredentialBuilder {
    pub(crate) fn as_ptr(&self) -> *mut ffi::SSL_CREDENTIAL {
        self.0.as_ptr()
    }

    /// Returns `true` if the credential has all required properties configured.
    #[corresponds(SSL_CREDENTIAL_is_complete)]
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.0.is_complete()
    }

    /// Sets or overwrites the extra data at the specified index.
    ///
    /// This can be used to provide data to callbacks registered with the context. Use the
    /// `SslCredential::new_ex_index` method to create an `Index`.
    ///
    /// Any previous value will be returned and replaced by the new one.
    #[corresponds(SSL_CREDENTIAL_set_ex_data)]
    pub fn replace_ex_data<T>(&mut self, index: Index<SslCredential, T>, data: T) -> Option<T> {
        unsafe { self.0.replace_ex_data(index, data) }
    }

    /// Sets the DER-encoded X.509 certificate chain, starting from the leaf certificate.
    #[corresponds(SSL_CREDENTIAL_set1_cert_chain)]
    pub fn set_cert_chain_der<T: AsRef<[u8]>>(&mut self, certs: &[T]) -> Result<(), ErrorStack> {
        let buffers = certs
            .iter()
            .map(|cert| CryptoBuffer::copy_from_slice(cert.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        let buffer_ptrs = buffers.iter().map(ForeignType::as_ptr).collect::<Vec<_>>();

        unsafe {
            cvt(ffi::SSL_CREDENTIAL_set1_cert_chain(
                self.0.as_ptr(),
                buffer_ptrs.as_ptr(),
                buffer_ptrs.len(),
            ))
        }
    }

    /// Sets or clears the stapled OCSP response for an X.509 credential.
    ///
    /// `None` disables stapling for this credential. `Some(&[])` sets an empty
    /// response. A BoringSSL client that requests stapling rejects that response.
    #[corresponds(SSL_CREDENTIAL_set1_ocsp_response)]
    pub fn set_ocsp_response(&mut self, response: Option<&[u8]>) -> Result<(), ErrorStack> {
        let buffer = response.map(CryptoBuffer::copy_from_slice).transpose()?;
        let response_ptr = buffer.as_ref().map_or(ptr::null_mut(), ForeignType::as_ptr);

        unsafe {
            cvt(ffi::SSL_CREDENTIAL_set1_ocsp_response(
                self.0.as_ptr(),
                response_ptr,
            ))
        }
    }

    /// Configures whether the credential requires a matching issuer from the peer.
    #[corresponds(SSL_CREDENTIAL_set_must_match_issuer)]
    pub fn set_must_match_issuer(&mut self, match_issuer: bool) {
        unsafe {
            ffi::SSL_CREDENTIAL_set_must_match_issuer(self.0.as_ptr(), c_int::from(match_issuer));
        }
    }

    /// Sets the binary trust anchor ID for an X.509 credential.
    #[corresponds(SSL_CREDENTIAL_set1_trust_anchor_id)]
    pub fn set_trust_anchor_id(
        &mut self,
        id: &TrustAnchorId<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        let id = id.as_bytes();
        unsafe {
            cvt(ffi::SSL_CREDENTIAL_set1_trust_anchor_id(
                self.0.as_ptr(),
                id.as_ptr(),
                id.len(),
            ))
        }
    }

    /// Registers a trust anchor group pattern for an X.509 credential.
    #[corresponds(SSL_CREDENTIAL_add1_trust_anchor_group)]
    pub fn add_trust_anchor_group(
        &mut self,
        group: &TrustAnchorGroup<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        let pattern = group.as_bytes();
        unsafe {
            cvt(ffi::SSL_CREDENTIAL_add1_trust_anchor_group(
                self.0.as_ptr(),
                pattern.as_ptr(),
                pattern.len(),
            ))
        }
    }

    /// Parses and applies a serialized `CertificatePropertyList` to an X.509 credential.
    #[corresponds(SSL_CREDENTIAL_set1_certificate_properties)]
    pub fn set_certificate_properties(&mut self, properties: &[u8]) -> Result<(), ErrorStack> {
        let buffer = CryptoBuffer::copy_from_slice(properties)?;

        unsafe {
            cvt(ffi::SSL_CREDENTIAL_set1_certificate_properties(
                self.0.as_ptr(),
                buffer.as_ptr(),
            ))
        }
    }

    /// Sets the session ID context used to partition session resumption for this credential.
    #[corresponds(SSL_CREDENTIAL_set1_session_id_context)]
    pub fn set_session_id_context(&mut self, sid_ctx: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_CREDENTIAL_set1_session_id_context(
                self.0.as_ptr(),
                sid_ctx.as_ptr(),
                sid_ctx.len(),
            ))
        }
    }

    /// Sets the private key of the credential.
    #[corresponds(SSL_CREDENTIAL_set1_private_key)]
    pub fn set_private_key(&mut self, private_key: &PKeyRef<Private>) -> Result<(), ErrorStack> {
        unsafe {
            cvt_0i(ffi::SSL_CREDENTIAL_set1_private_key(
                self.0.as_ptr(),
                private_key.as_ptr(),
            ))
            .map(|_| ())
        }
    }

    /// Sets the signature algorithms used when signing with this credential's private key.
    #[corresponds(SSL_CREDENTIAL_set1_signing_algorithm_prefs)]
    pub fn set_signing_algorithm_prefs(
        &mut self,
        prefs: &[SslSignatureAlgorithm],
    ) -> Result<(), ErrorStack> {
        unsafe {
            cvt_0i(ffi::SSL_CREDENTIAL_set1_signing_algorithm_prefs(
                self.0.as_ptr(),
                prefs.as_ptr().cast(),
                prefs.len(),
            ))
            .map(|_| ())
        }
    }

    /// Configures a custom private key method on the credential.
    ///
    /// See [`PrivateKeyMethod`] for more details.
    #[corresponds(SSL_CREDENTIAL_set_private_key_method)]
    pub fn set_private_key_method<M>(&mut self, method: M) -> Result<(), ErrorStack>
    where
        M: PrivateKeyMethod,
    {
        struct CredentialPrivateKeyMethodSource;

        impl callbacks::PrivateKeyMethodSource for CredentialPrivateKeyMethodSource {
            type Owner = SslCredential;

            fn get_owner(ssl: &SslRef) -> Option<Self::Owner> {
                Some(ssl.selected_credential()?.to_owned())
            }

            fn get_callback<M>(owner: &Self::Owner) -> Option<&M>
            where
                M: PrivateKeyMethod,
            {
                owner.ex_data(SslCredential::cached_ex_index::<M>())
            }
        }

        let table: &'static _ = &ffi::SSL_PRIVATE_KEY_METHOD {
            sign: Some(callbacks::raw_sign::<M, CredentialPrivateKeyMethodSource>),
            decrypt: Some(callbacks::raw_decrypt::<M, CredentialPrivateKeyMethodSource>),
            complete: Some(callbacks::raw_complete::<M, CredentialPrivateKeyMethodSource>),
        };

        unsafe {
            self.replace_ex_data(SslCredential::cached_ex_index::<M>(), method);

            cvt_0i(ffi::SSL_CREDENTIAL_set_private_key_method(
                self.0.as_ptr(),
                table,
            ))
            .map(|_| ())
        }
    }

    /// Sets the SPKI of the raw public key credential.
    ///
    /// If `spki` is `None`, the SPKI is extracted from the credential's private key.
    #[corresponds(SSL_CREDENTIAL_set1_spki)]
    #[cfg(feature = "rpk")]
    pub fn set_spki_bytes(&mut self, spki: Option<&[u8]>) -> Result<(), ErrorStack> {
        let spki = spki.map(CryptoBuffer::copy_from_slice).transpose()?;
        let spki = spki.as_ref().map_or(ptr::null_mut(), ForeignType::as_ptr);

        unsafe { cvt(ffi::SSL_CREDENTIAL_set1_spki(self.0.as_ptr(), spki)) }
    }

    #[must_use]
    pub fn build(self) -> SslCredential {
        self.0
    }
}

unsafe fn get_new_ssl_credential_idx(f: ffi::CRYPTO_EX_free) -> c_int {
    ffi::SSL_CREDENTIAL_get_ex_new_index(0, ptr::null_mut(), ptr::null_mut(), None, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bn::BigNum;
    use crate::pkey::PKey;
    use crate::ssl::{BorrowedSctList, BufferedSctList, OwnedTrustAnchorGroup};
    use crate::x509::X509;

    const ECDSA_CERT: &[u8] = include_bytes!("../../test/ecdsa-cert.pem");
    const ECDSA_KEY: &[u8] = include_bytes!("../../test/ecdsa-key.pem");
    const RSA_KEY: &[u8] = include_bytes!("../../test/key.pem");

    fn load_ecdsa_fixture() -> (Vec<u8>, PKey<Private>) {
        (
            X509::from_pem(ECDSA_CERT).unwrap().to_der().unwrap(),
            PKey::private_key_from_pem(ECDSA_KEY).unwrap(),
        )
    }

    fn trust_anchor_group() -> OwnedTrustAnchorGroup {
        let min = BigNum::from_u32(1).unwrap();
        let max = BigNum::from_u32(2).unwrap();
        let mut builder = TrustAnchorGroup::builder();
        builder.push_range(&min, &max).unwrap();
        builder.build().unwrap()
    }

    #[test]
    fn x509_credential_lifecycle() {
        let (leaf_der, key) = load_ecdsa_fixture();

        let mut cred = SslCredential::new_x509().unwrap();
        assert!(!cred.is_complete());

        cred.set_cert_chain_der(&[leaf_der]).unwrap();
        assert!(!cred.is_complete());

        cred.set_private_key(&key).unwrap();
        assert!(cred.is_complete());

        cred.set_signing_algorithm_prefs(&[SslSignatureAlgorithm::ECDSA_SECP256R1_SHA256])
            .unwrap();
        cred.set_ocsp_response(Some(b"ocsp-response")).unwrap();
        cred.set_ocsp_response(Some(&[])).unwrap();
        cred.set_ocsp_response(None).unwrap();

        let scts = BufferedSctList::new(&[vec![1, 2, 3]]).unwrap();
        cred.set_signed_cert_timestamp_list(&scts.as_ref()).unwrap();
        cred.set_buffered_signed_cert_timestamp_list(&scts).unwrap();
        cred.set_must_match_issuer(true);
        let trust_anchor_id = TrustAnchorId::from_bytes(&[1, 2, 3]).unwrap();
        cred.set_trust_anchor_id(&trust_anchor_id).unwrap();
        cred.add_trust_anchor_group(&trust_anchor_group()).unwrap();
        cred.set_certificate_properties(&[0, 0]).unwrap();
        cred.set_session_id_context(b"cred-sid-ctx").unwrap();

        let built = cred.build();
        assert!(built.is_complete());
    }

    #[test]
    fn x509_credential_validation_errors() {
        let (leaf_der, _) = load_ecdsa_fixture();
        let other_key = PKey::private_key_from_pem(RSA_KEY).unwrap();

        let mut cred = SslCredential::new_x509().unwrap();
        let empty_chain: [&[u8]; 0] = [];
        assert!(cred.set_cert_chain_der(&empty_chain).is_err());
        assert!(cred
            .set_cert_chain_der(&[b"not-a-cert".as_slice()])
            .is_err());
        let malformed_scts = BorrowedSctList::from_bytes_unchecked(&[0, 0]);
        assert!(cred
            .set_signed_cert_timestamp_list(&malformed_scts)
            .is_err());
        assert!(TrustAnchorId::from_bytes(&[0x80]).is_err());
        assert!(cred.set_certificate_properties(&[0]).is_err());
        assert!(cred.set_session_id_context(&[0u8; 64]).is_err());

        cred.set_cert_chain_der(&[leaf_der]).unwrap();
        assert!(cred.set_private_key(&other_key).is_err());
    }

    #[cfg(feature = "rpk")]
    mod rpk_tests {
        use super::*;

        fn spki_from_pkey(pkey: &PKey<Private>) -> Vec<u8> {
            pkey.public_key_to_der().unwrap()
        }

        #[test]
        fn set_spki_bytes_none_derives_from_private_key() {
            let (_, key) = load_ecdsa_fixture();

            let mut cred = SslCredential::new_raw_public_key().unwrap();
            cred.set_private_key(&key).unwrap();
            cred.set_spki_bytes(None).unwrap();
        }

        #[test]
        fn set_signing_algorithm_prefs() {
            let (_, key) = load_ecdsa_fixture();
            let mut cred = SslCredential::new_raw_public_key().unwrap();
            cred.set_private_key(&key).unwrap();
            cred.set_signing_algorithm_prefs(&[SslSignatureAlgorithm::ECDSA_SECP256R1_SHA256])
                .unwrap();
        }

        #[test]
        fn set_spki_bytes_none_without_private_key_fails() {
            let mut cred = SslCredential::new_raw_public_key().unwrap();
            let err = cred.set_spki_bytes(None).unwrap_err();
            assert!(!err.errors().is_empty());
        }

        #[test]
        fn set_spki_bytes_some_matching_private_key_succeeds() {
            let (_, key) = load_ecdsa_fixture();
            let spki = spki_from_pkey(&key);

            let mut cred = SslCredential::new_raw_public_key().unwrap();
            cred.set_private_key(&key).unwrap();
            cred.set_spki_bytes(Some(&spki)).unwrap();
        }

        #[test]
        fn set_spki_bytes_some_mismatched_private_key_fails() {
            let (_, key) = load_ecdsa_fixture();
            let other_key = PKey::private_key_from_pem(RSA_KEY).unwrap();
            let wrong_spki = spki_from_pkey(&other_key);

            let mut cred = SslCredential::new_raw_public_key().unwrap();
            cred.set_private_key(&key).unwrap();
            let err = cred.set_spki_bytes(Some(&wrong_spki)).unwrap_err();
            assert!(!err.errors().is_empty());
        }

        #[test]
        fn x509_setters_fail_on_rpk_credential() {
            let (leaf_der, _) = load_ecdsa_fixture();
            let scts = BufferedSctList::new(&[vec![1, 2]]).unwrap();

            let mut cred = SslCredential::new_raw_public_key().unwrap();
            let trust_anchor_id = TrustAnchorId::from_bytes(&[1, 2, 3]).unwrap();
            assert!(cred.set_cert_chain_der(&[leaf_der]).is_err());
            assert!(cred.set_ocsp_response(Some(b"ocsp")).is_err());
            assert!(cred.set_signed_cert_timestamp_list(&scts).is_err());
            assert!(cred.set_buffered_signed_cert_timestamp_list(&scts).is_err());
            assert!(cred.set_trust_anchor_id(&trust_anchor_id).is_err());
            assert!(cred.add_trust_anchor_group(&trust_anchor_group()).is_err());
            assert!(cred.set_certificate_properties(&[0, 0]).is_err());
        }
    }
}
