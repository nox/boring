#![allow(
    clippy::missing_safety_doc,
    clippy::redundant_static_lifetimes,
    clippy::too_many_arguments,
    clippy::unreadable_literal,
    clippy::upper_case_acronyms,
    improper_ctypes,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unused_imports
)]

#[allow(
    clippy::manual_div_ceil,
    clippy::useless_transmute,
    clippy::derive_partial_eq_without_eq,
    clippy::ptr_offset_with_cast,
    dead_code,
    unnecessary_transmutes
)]
mod generated {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/generated/ffi_platform_types.rs"
    ));
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

mod adhoc {
    use std::os::raw::{c_int, c_uint, c_ulong};

    use crate::generated::{CRYPTO_library_init, CBS};

    #[must_use]
    pub const fn ERR_PACK(l: c_int, f: c_int, r: c_int) -> c_ulong {
        ((l as c_ulong & 0x0FF) << 24) | ((f as c_ulong & 0xFFF) << 12) | (r as c_ulong & 0xFFF)
    }

    #[must_use]
    pub const fn ERR_GET_LIB(l: c_uint) -> c_int {
        ((l >> 24) & 0x0FF) as c_int
    }

    #[must_use]
    pub const fn ERR_GET_FUNC(l: c_uint) -> c_int {
        ((l >> 12) & 0xFFF) as c_int
    }

    #[must_use]
    pub const fn ERR_GET_REASON(l: c_uint) -> c_int {
        (l & 0xFFF) as c_int
    }

    pub fn init() {
        unsafe {
            CRYPTO_library_init();
        }
    }

    /// Constructs a BoringSSL byte string which borrows `data`.
    #[inline]
    #[must_use]
    pub fn cbs_init(data: &[u8]) -> CBS {
        CBS {
            data: data.as_ptr(),
            len: data.len(),
        }
    }

    pub mod internal {
        pub use crate::generated::CRYPTO_tls1_prf;
    }
}

mod ffi {
    pub use crate::adhoc::*;
    pub use crate::generated::*;
}

pub use ffi::*;
pub use ErrLib as _bindgen_ty_1;
