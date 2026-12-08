use super::{SslContextBuilder, SslRef};
use crate::bn::BigNumRef;
use crate::cbb::relative_oid_to_text;
use crate::error::ErrorStack;
use crate::util::DebugBytes;
use crate::{cvt, ffi};
use foreign_types::ForeignTypeRef;
use openssl_macros::corresponds;
use std::cell::RefCell;
use std::cmp::Ordering;
use std::fmt;
use std::ptr;
use std::slice;

const MAX_TRUST_ANCHOR_ID_LEN: usize = 32;

/// A trust-anchor ID in binary relative-OID format.
#[derive(Clone)]
pub struct TrustAnchorId<T>(T);

/// An owned trust-anchor ID.
pub type OwnedTrustAnchorId = TrustAnchorId<Box<[u8]>>;

/// A borrowed trust-anchor ID.
pub type BorrowedTrustAnchorId<'a> = TrustAnchorId<&'a [u8]>;

impl TrustAnchorId<Box<[u8]>> {
    /// Copies and validates a trust-anchor ID.
    pub fn new(id: &[u8]) -> Result<Self, TrustAnchorIdError> {
        TrustAnchorId::from_bytes(id).map(|id| id.to_owned())
    }
}

impl<'a> TrustAnchorId<&'a [u8]> {
    /// Borrows a validated trust-anchor ID.
    pub fn from_bytes(id: &'a [u8]) -> Result<Self, TrustAnchorIdError> {
        if id.is_empty() {
            return Err(TrustAnchorIdError(TrustAnchorIdErrorKind::Empty));
        }
        if id.len() > MAX_TRUST_ANCHOR_ID_LEN {
            return Err(TrustAnchorIdError(TrustAnchorIdErrorKind::TooLong {
                len: id.len(),
            }));
        }
        if !is_valid_asn1_relative_oid(id) {
            return Err(TrustAnchorIdError(
                TrustAnchorIdErrorKind::InvalidRelativeOid,
            ));
        }

        Ok(Self(id))
    }

    /// Copies this trust-anchor ID into an owned value.
    #[must_use]
    pub fn to_owned(&self) -> OwnedTrustAnchorId {
        TrustAnchorId(self.0.into())
    }
}

impl<T: AsRef<[u8]>> TrustAnchorId<T> {
    /// Returns the binary relative-OID representation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Borrows this trust-anchor ID.
    #[must_use]
    pub fn as_ref(&self) -> BorrowedTrustAnchorId<'_> {
        TrustAnchorId(self.as_bytes())
    }
}

impl<T: AsRef<[u8]>> fmt::Debug for TrustAnchorId<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TrustAnchorId")
            .field(&DebugRelativeOidBytes(self.as_bytes()))
            .finish()
    }
}

/// An error encountered while constructing a [`TrustAnchorId`].
#[derive(Debug)]
pub struct TrustAnchorIdError(TrustAnchorIdErrorKind);

#[derive(Debug)]
enum TrustAnchorIdErrorKind {
    Empty,
    TooLong { len: usize },
    InvalidRelativeOid,
}

impl fmt::Display for TrustAnchorIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            TrustAnchorIdErrorKind::Empty => f.write_str("trust-anchor ID must not be empty"),
            TrustAnchorIdErrorKind::TooLong { len } => write!(
                f,
                "trust-anchor ID is {len} bytes, exceeding the maximum of {MAX_TRUST_ANCHOR_ID_LEN} bytes"
            ),
            TrustAnchorIdErrorKind::InvalidRelativeOid => {
                f.write_str("trust-anchor ID is not a valid relative OID")
            }
        }
    }
}

impl std::error::Error for TrustAnchorIdError {}

/// A pattern matching a family of trust-anchor group IDs.
#[derive(Clone)]
pub struct TrustAnchorGroup<T>(T);

/// An owned trust-anchor group pattern.
pub type OwnedTrustAnchorGroup = TrustAnchorGroup<Box<[u8]>>;

/// A borrowed trust-anchor group pattern.
pub type BorrowedTrustAnchorGroup<'a> = TrustAnchorGroup<&'a [u8]>;

impl TrustAnchorGroup<Box<[u8]>> {
    /// Creates a builder for a trust-anchor group pattern.
    #[must_use]
    pub fn builder() -> TrustAnchorGroupBuilder {
        TrustAnchorGroupBuilder::new()
    }
}

impl<'a> TrustAnchorGroup<&'a [u8]> {
    /// Borrows a validated trust-anchor group pattern.
    pub fn from_bytes(pattern: &'a [u8]) -> Result<Self, TrustAnchorGroupError> {
        validate_trust_anchor_group(pattern)?;
        Ok(Self(pattern))
    }

    /// Copies this pattern into an owned value.
    #[must_use]
    pub fn to_owned(&self) -> OwnedTrustAnchorGroup {
        TrustAnchorGroup(self.0.into())
    }
}

impl<T: AsRef<[u8]>> TrustAnchorGroup<T> {
    /// Returns the encoded trust-anchor group pattern.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Borrows this trust-anchor group pattern.
    #[must_use]
    pub fn as_ref(&self) -> BorrowedTrustAnchorGroup<'_> {
        TrustAnchorGroup(self.as_bytes())
    }
}

impl<T: AsRef<[u8]>> fmt::Debug for TrustAnchorGroup<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let components = DebugTrustAnchorGroupComponents(RefCell::new(TrustAnchorGroupIter {
            inner: self.as_bytes(),
        }));
        f.debug_struct("TrustAnchorGroup")
            .field("components", &components)
            .finish()
    }
}

/// A builder for a [`TrustAnchorGroup`].
#[derive(Default)]
pub struct TrustAnchorGroupBuilder {
    encoded: Vec<u8>,
}

impl TrustAnchorGroupBuilder {
    /// Creates an empty trust-anchor group builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a component which matches one exact value.
    pub fn push_exact(&mut self, value: &BigNumRef) -> Result<&mut Self, TrustAnchorGroupError> {
        let value = encode_oid_component(value)?;
        self.encoded.extend_from_slice(&value);
        self.encoded.extend_from_slice(&value);
        Ok(self)
    }

    /// Adds a component which matches an inclusive range.
    pub fn push_range(
        &mut self,
        min: &BigNumRef,
        max: &BigNumRef,
    ) -> Result<&mut Self, TrustAnchorGroupError> {
        if min.is_negative() || max.is_negative() {
            return Err(TrustAnchorGroupError(
                TrustAnchorGroupErrorKind::NegativeComponent,
            ));
        }
        if min.ucmp(max) == Ordering::Greater {
            return Err(TrustAnchorGroupError(
                TrustAnchorGroupErrorKind::ReversedRange,
            ));
        }

        self.encoded.extend_from_slice(&encode_oid_component(min)?);
        self.encoded.extend_from_slice(&encode_oid_component(max)?);
        Ok(self)
    }

    /// Adds a component which matches all values at least `min`.
    pub fn push_range_from(&mut self, min: &BigNumRef) -> Result<&mut Self, TrustAnchorGroupError> {
        self.encoded.extend_from_slice(&encode_oid_component(min)?);
        self.encoded.push(0x80);
        Ok(self)
    }

    /// Builds the trust-anchor group pattern.
    pub fn build(self) -> Result<OwnedTrustAnchorGroup, TrustAnchorGroupError> {
        if self.encoded.is_empty() {
            return Err(TrustAnchorGroupError(
                TrustAnchorGroupErrorKind::EmptyPattern,
            ));
        }
        Ok(TrustAnchorGroup(self.encoded.into_boxed_slice()))
    }
}

/// An error encountered while constructing or parsing a [`TrustAnchorGroup`].
#[derive(Debug)]
pub struct TrustAnchorGroupError(TrustAnchorGroupErrorKind);

#[derive(Debug)]
enum TrustAnchorGroupErrorKind {
    EmptyPattern,
    InvalidEncoding,
    NegativeComponent,
    ReversedRange,
}

impl fmt::Display for TrustAnchorGroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            TrustAnchorGroupErrorKind::EmptyPattern => {
                f.write_str("trust-anchor group pattern must not be empty")
            }
            TrustAnchorGroupErrorKind::InvalidEncoding => {
                f.write_str("trust-anchor group pattern has invalid encoding")
            }
            TrustAnchorGroupErrorKind::NegativeComponent => {
                f.write_str("trust-anchor group components must not be negative")
            }
            TrustAnchorGroupErrorKind::ReversedRange => {
                f.write_str("trust-anchor group range minimum exceeds its maximum")
            }
        }
    }
}

impl std::error::Error for TrustAnchorGroupError {}

fn encode_oid_component(value: &BigNumRef) -> Result<Vec<u8>, TrustAnchorGroupError> {
    if value.is_negative() {
        return Err(TrustAnchorGroupError(
            TrustAnchorGroupErrorKind::NegativeComponent,
        ));
    }

    let mut magnitude = value.to_vec();
    if magnitude.is_empty() {
        return Ok(vec![0]);
    }

    let mut digits = Vec::with_capacity((magnitude.len() * 8).div_ceil(7));
    while magnitude.iter().any(|byte| *byte != 0) {
        let mut carry = 0u16;
        for byte in &mut magnitude {
            let value = (carry << 8) | u16::from(*byte);
            *byte = (value / 128) as u8;
            carry = value % 128;
        }
        digits.push(carry as u8);
    }
    digits.reverse();
    let last = digits.len() - 1;
    for digit in &mut digits[..last] {
        *digit |= 0x80;
    }
    Ok(digits)
}

fn take_oid_component<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    if input.is_empty() || input[0] == 0x80 {
        return None;
    }
    let end = input.iter().position(|byte| byte & 0x80 == 0)? + 1;
    let (component, remaining) = input.split_at(end);
    *input = remaining;
    Some(component)
}

fn compare_oid_components(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn validate_trust_anchor_group(pattern: &[u8]) -> Result<(), TrustAnchorGroupError> {
    if pattern.is_empty() {
        return Err(TrustAnchorGroupError(
            TrustAnchorGroupErrorKind::EmptyPattern,
        ));
    }

    let mut iter = TrustAnchorGroupIter { inner: pattern };
    while iter.next().is_some() {}
    if iter.inner.is_empty() {
        Ok(())
    } else {
        Err(TrustAnchorGroupError(
            TrustAnchorGroupErrorKind::InvalidEncoding,
        ))
    }
}

struct TrustAnchorGroupRange<'a> {
    min: &'a [u8],
    max: Option<&'a [u8]>,
}

struct TrustAnchorGroupIter<'a> {
    inner: &'a [u8],
}

impl<'a> Iterator for TrustAnchorGroupIter<'a> {
    type Item = TrustAnchorGroupRange<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.inner.is_empty() {
            return None;
        }

        let original = self.inner;
        let mut remaining = original;
        let min = take_oid_component(&mut remaining)?;
        let max = if remaining.first() == Some(&0x80) {
            remaining = &remaining[1..];
            None
        } else {
            let max = take_oid_component(&mut remaining)?;
            if compare_oid_components(min, max) == Ordering::Greater {
                return None;
            }
            Some(max)
        };

        self.inner = remaining;
        Some(TrustAnchorGroupRange { min, max })
    }
}

struct DebugTrustAnchorGroupComponents<'a>(RefCell<TrustAnchorGroupIter<'a>>);

impl fmt::Debug for DebugTrustAnchorGroupComponents<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.borrow_mut().by_ref())
            .finish()
    }
}

impl fmt::Debug for TrustAnchorGroupRange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let min = DebugRelativeOidBytes(self.min);
        match self.max {
            Some(max) if max == self.min => min.fmt(f),
            Some(max) => write!(f, "{min:?}..={:?}", DebugRelativeOidBytes(max)),
            None => write!(f, "{min:?}.."),
        }
    }
}

struct DebugRelativeOidBytes<'a>(&'a [u8]);

impl fmt::Debug for DebugRelativeOidBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let capacity = usize::from(u8::MAX) * 4;
        let mut text = Box::<[u8]>::new_uninit_slice(capacity);
        match relative_oid_to_text(text.as_mut(), self.0) {
            Ok(text) => DebugRelativeOid(text).fmt(f),
            Err(()) if is_valid_asn1_relative_oid(self.0) => {
                RelativeOidBytes(DebugBytes::new(self.0)).fmt(f)
            }
            Err(()) => InvalidRelativeOid(DebugBytes::new(self.0)).fmt(f),
        }
    }
}

/// A serialized list of trust-anchor IDs.
#[derive(Clone)]
pub struct TrustAnchorIdList<T>(T);

/// An owned serialized list of trust-anchor IDs.
pub type OwnedTrustAnchorIdList = TrustAnchorIdList<Box<[u8]>>;

/// A borrowed serialized list of trust-anchor IDs.
pub type BorrowedTrustAnchorIdList<'a> = TrustAnchorIdList<&'a [u8]>;

impl<T: AsRef<[u8]>> fmt::Debug for TrustAnchorIdList<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids = DebugIds(RefCell::new(self.into_iter()));

        let mut debug = f.debug_struct("TrustAnchorIdList");
        debug.field("ids", &ids);
        let trailing = ids.0.borrow().inner;
        if !trailing.is_empty() {
            debug.field("trailing", &DebugBytes::new(trailing));
        }
        debug.finish()
    }
}

struct DebugIds<'a>(RefCell<TrustAnchorIdListIter<'a>>);

impl fmt::Debug for DebugIds<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let capacity = usize::from(u8::MAX) * 4;
        let mut text = Box::<[u8]>::new_uninit_slice(capacity);
        let mut debug = f.debug_list();

        for id in self.0.borrow_mut().by_ref() {
            match relative_oid_to_text(text.as_mut(), id) {
                Ok(text) => debug.entry(&DebugRelativeOid(text)),
                Err(()) if is_valid_asn1_relative_oid(id) => {
                    debug.entry(&RelativeOidBytes(DebugBytes::new(id)))
                }
                Err(()) => debug.entry(&InvalidRelativeOid(DebugBytes::new(id))),
            };
        }

        debug.finish()
    }
}

struct DebugRelativeOid<'a>(&'a [u8]);

impl fmt::Debug for DebugRelativeOid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = std::str::from_utf8(self.0).expect("relative OID text is ASCII");
        f.write_str(text)
    }
}

fn is_valid_asn1_relative_oid(der: &[u8]) -> bool {
    let cbs = ffi::cbs_init(der);
    // SAFETY: `cbs` borrows `der`, which remains live for this call.
    unsafe { ffi::CBS_is_valid_asn1_relative_oid(&cbs) == 1 }
}

struct RelativeOidBytes<'a>(DebugBytes<'a>);

impl fmt::Debug for RelativeOidBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RelativeOidBytes").field(&self.0).finish()
    }
}

struct InvalidRelativeOid<'a>(DebugBytes<'a>);

impl fmt::Debug for InvalidRelativeOid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InvalidRelativeOid").field(&self.0).finish()
    }
}

impl TrustAnchorIdList<Box<[u8]>> {
    /// Serializes trust-anchor IDs as non-empty, `u8`-length-prefixed byte strings.
    ///
    /// An empty list is valid and may be used to signal support for the trust-anchor retry flow
    /// without requesting a specific trust anchor. BoringSSL validates the binary format of each
    /// trust-anchor ID when the list is applied to an SSL context or connection.
    pub fn new<T: AsRef<[u8]>>(ids: &[T]) -> Result<Self, TrustAnchorIdListError> {
        let mut encoded_len = 0usize;
        for (index, id) in ids.iter().enumerate() {
            let id = id.as_ref();
            if id.is_empty() {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::EmptyId { index },
                ));
            }
            if id.len() > u8::MAX as usize {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::IdTooLong {
                        index,
                        len: id.len(),
                    },
                ));
            }

            encoded_len = encoded_len
                .checked_add(1)
                .and_then(|len| len.checked_add(id.len()))
                .ok_or(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::LengthOverflow,
                ))?;
        }

        let mut encoded = Vec::with_capacity(encoded_len);
        for id in ids {
            let id = id.as_ref();
            encoded.push(id.len() as u8);
            encoded.extend_from_slice(id);
        }

        Ok(Self(encoded.into_boxed_slice()))
    }
}

impl<'a> TrustAnchorIdList<&'a [u8]> {
    /// Borrows a serialized trust-anchor ID list after validating its framing.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, TrustAnchorIdListError> {
        let mut remaining = bytes;
        let mut index = 0;
        while !remaining.is_empty() {
            let id_len = usize::from(remaining[0]);
            remaining = &remaining[1..];
            if id_len == 0 {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::EmptyId { index },
                ));
            }
            if id_len > remaining.len() {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::TruncatedId {
                        index,
                        declared: id_len,
                        remaining: remaining.len(),
                    },
                ));
            }

            remaining = &remaining[id_len..];
            index += 1;
        }

        Ok(Self::from_bytes_unchecked(bytes))
    }

    /// Borrows a serialized trust-anchor ID list without validating its framing.
    ///
    /// Iteration stops before the first malformed ID. The [`Debug`] implementation indicates
    /// malformed input with a `trailing` field containing the unparsed bytes.
    #[must_use]
    pub fn from_bytes_unchecked(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Copies this list into an owned list.
    #[must_use]
    pub fn to_owned(&self) -> OwnedTrustAnchorIdList {
        TrustAnchorIdList(self.0.into())
    }
}

impl<T: AsRef<[u8]>> TrustAnchorIdList<T> {
    /// Returns the serialized trust-anchor ID list.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Borrows this list's serialized representation.
    #[must_use]
    pub fn as_ref(&self) -> BorrowedTrustAnchorIdList<'_> {
        TrustAnchorIdList(self.as_bytes())
    }

    /// Returns an iterator over the trust-anchor IDs in this list.
    ///
    /// For a list constructed without validation, iteration stops before the first malformed ID.
    pub fn iter(&self) -> TrustAnchorIdListIter<'_> {
        TrustAnchorIdListIter {
            inner: self.as_bytes(),
        }
    }
}

impl<'a, T: AsRef<[u8]>> IntoIterator for &'a TrustAnchorIdList<T> {
    type Item = &'a [u8];
    type IntoIter = TrustAnchorIdListIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// An iterator over the IDs in a [`TrustAnchorIdList`].
pub struct TrustAnchorIdListIter<'a> {
    inner: &'a [u8],
}

impl<'a> Iterator for TrustAnchorIdListIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.inner.is_empty() {
            return None;
        }

        let len = usize::from(self.inner[0]);
        if len == 0 || len > self.inner.len() - 1 {
            return None;
        }

        let id = &self.inner[1..1 + len];
        self.inner = &self.inner[1 + len..];
        Some(id)
    }
}

impl std::iter::FusedIterator for TrustAnchorIdListIter<'_> {}

/// An error encountered while constructing a [`TrustAnchorIdList`].
#[derive(Debug)]
pub struct TrustAnchorIdListError(TrustAnchorIdListErrorKind);

#[derive(Debug)]
enum TrustAnchorIdListErrorKind {
    EmptyId {
        index: usize,
    },
    IdTooLong {
        index: usize,
        len: usize,
    },
    TruncatedId {
        index: usize,
        declared: usize,
        remaining: usize,
    },
    LengthOverflow,
}

impl fmt::Display for TrustAnchorIdListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            TrustAnchorIdListErrorKind::EmptyId { index } => {
                write!(f, "trust-anchor ID at index {index} must not be empty")
            }
            TrustAnchorIdListErrorKind::IdTooLong { index, len } => write!(
                f,
                "trust-anchor ID at index {index} is {len} bytes, exceeding the maximum of {} bytes",
                u8::MAX
            ),
            TrustAnchorIdListErrorKind::TruncatedId {
                index,
                declared,
                remaining,
            } => write!(
                f,
                "trust-anchor ID at index {index} declares length {declared}, but remaining data length is {remaining}"
            ),
            TrustAnchorIdListErrorKind::LengthOverflow => {
                f.write_str("encoded trust-anchor ID list length overflowed usize")
            }
        }
    }
}

impl std::error::Error for TrustAnchorIdListError {}

impl SslContextBuilder {
    /// Configures the context to request a certificate issued by one of the specified trust anchors.
    #[corresponds(SSL_CTX_set1_requested_trust_anchors)]
    pub fn set_requested_trust_anchors(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_requested_trust_anchors_bytes(ids.as_bytes())
    }

    /// Configures the context to request a certificate issued by one of the serialized trust anchors.
    ///
    /// `ids` contains non-empty, `u8`-length-prefixed trust-anchor IDs in native wire format. An
    /// empty slice is valid and signals support for the retry flow without requesting a specific
    /// trust anchor.
    #[corresponds(SSL_CTX_set1_requested_trust_anchors)]
    pub fn set_requested_trust_anchors_bytes(&mut self, ids: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_CTX_set1_requested_trust_anchors(
                self.as_ptr(),
                ids.as_ptr(),
                ids.len(),
            ))
        }
    }

    /// Configures the context to send the specified available trust anchors.
    #[corresponds(SSL_CTX_set1_available_trust_anchors)]
    pub fn set_available_trust_anchors(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_available_trust_anchors_bytes(ids.as_bytes())
    }

    /// Configures the context to send the specified serialized available trust anchors.
    ///
    /// `ids` contains a non-empty list of non-empty, `u8`-length-prefixed trust-anchor IDs in
    /// native wire format, ordered by decreasing preference.
    #[corresponds(SSL_CTX_set1_available_trust_anchors)]
    pub fn set_available_trust_anchors_bytes(&mut self, ids: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_CTX_set1_available_trust_anchors(
                self.as_ptr(),
                ids.as_ptr(),
                ids.len(),
            ))
        }
    }
}

impl SslRef {
    /// Configures the connection to send the specified available trust anchors.
    #[corresponds(SSL_set1_available_trust_anchors)]
    pub fn set_available_trust_anchors(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_available_trust_anchors_bytes(ids.as_bytes())
    }

    /// Configures the connection to send the specified serialized available trust anchors.
    ///
    /// `ids` contains a non-empty list of non-empty, `u8`-length-prefixed trust-anchor IDs in
    /// native wire format, ordered by decreasing preference.
    #[corresponds(SSL_set1_available_trust_anchors)]
    pub fn set_available_trust_anchors_bytes(&mut self, ids: &[u8]) -> Result<(), ErrorStack> {
        unsafe {
            cvt(ffi::SSL_set1_available_trust_anchors(
                self.as_ptr(),
                ids.as_ptr(),
                ids.len(),
            ))
        }
    }

    /// Returns the peer's available trust-anchor IDs, if provided.
    ///
    /// BoringSSL validates the list while parsing the peer's extension.
    ///
    /// This value is only available during the handshake. Clients can save it during certificate
    /// verification or from the handshake-done info callback to implement the retry flow.
    #[corresponds(SSL_get0_peer_available_trust_anchors)]
    #[must_use]
    pub fn peer_available_trust_anchors_bytes(&self) -> Option<&[u8]> {
        unsafe {
            let mut data = ptr::null();
            let mut len = 0;
            ffi::SSL_get0_peer_available_trust_anchors(self.as_ptr(), &mut data, &mut len);

            if len == 0 {
                None
            } else {
                assert!(!data.is_null());
                // SAFETY: BoringSSL returned a non-null handshake buffer of this length.
                Some(slice::from_raw_parts(data, len))
            }
        }
    }

    /// Returns the peer's available trust-anchor IDs, if provided.
    pub fn peer_available_trust_anchors(&self) -> Option<BorrowedTrustAnchorIdList<'_>> {
        self.peer_available_trust_anchors_bytes()
            .map(TrustAnchorIdList::from_bytes_unchecked)
    }

    /// Returns whether the peer reported that its certificate chain matched a requested trust anchor.
    ///
    /// This value is only available during the handshake and is intended for use during certificate
    /// verification.
    #[corresponds(SSL_peer_matched_trust_anchor)]
    #[must_use]
    pub fn peer_matched_trust_anchor(&self) -> bool {
        unsafe { ffi::SSL_peer_matched_trust_anchor(self.as_ptr()) != 0 }
    }
}
