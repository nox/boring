#[rustfmt::skip]
macro_rules! define_ffi_items_category {
    ($d:tt $category:ident $foreach:ident $iterator:ident) => {
        macro_rules! $category {
            ($d($d items:tt)*) => {
                #[macro_export]
                macro_rules! $foreach {
                    ($d callback:ident) => {
                        $crate::$iterator! { $d callback { $d($d items)* } }
                    };
                    (@collect $d callback:ident) => {
                        $d callback! { $d($d items)* }
                    };
                }
            };
        }
    };
}

define_ffi_items_category!($ functions foreach_function_sig foreach_function_sig_impl);
define_ffi_items_category!($ structs foreach_struct foreach_struct_impl);
define_ffi_items_category!($ unions foreach_union foreach_union_impl);
define_ffi_items_category!($ opaques foreach_opaque foreach_opaque_impl);
define_ffi_items_category!($ aliases foreach_alias foreach_alias_impl);
define_ffi_items_category!($ enums foreach_enum foreach_enum_impl);
define_ffi_items_category!($ anon_enums foreach_anon_enum foreach_anon_enum_impl);
define_ffi_items_category!($ typedef_enums foreach_typedef_enum foreach_typedef_enum_impl);
define_ffi_items_category!($ constants foreach_constant foreach_constant_impl);
define_ffi_items_category!($ bitfields foreach_bitfield foreach_bitfield_impl);
define_ffi_items_category!($ c_typedefs foreach_c_typedef foreach_c_typedef_impl);
define_ffi_items_category!($ c_function_typedefs foreach_c_function_typedef foreach_c_function_typedef_impl);
define_ffi_items_category!($ c_const_typedefs foreach_c_const_typedef foreach_c_const_typedef_impl);

#[macro_export]
macro_rules! foreach_function_sig_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? fn $name:ident $args:tt $(-> $ret:ty)?;)* }) => {
        $($callback! { $(#[cfg($cfg)])? fn $name $args $(-> $ret)?; })*
    };
}

#[macro_export]
macro_rules! foreach_struct_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? struct $name:ident { $($field:ident: $ty:ty),* $(,)? })* }) => {
        $($callback! { $(#[cfg($cfg)])? struct $name { $($field: $ty),* } })*
    };
}

#[macro_export]
macro_rules! foreach_union_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? union $name:ident { $($field:ident: $ty:ty),* $(,)? })* }) => {
        $($callback! { $(#[cfg($cfg)])? union $name { $($field: $ty),* } })*
    };
}

#[macro_export]
macro_rules! foreach_opaque_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? struct $name:ident;)* }) => {
        $($callback! { $(#[cfg($cfg)])? struct $name; })*
    };
}

#[macro_export]
macro_rules! foreach_alias_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? type $name:ident = $ty:ty;)* }) => {
        $($callback! { $(#[cfg($cfg)])? type $name = $ty; })*
    };
}

#[macro_export]
macro_rules! foreach_enum_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? enum $name:ident { $($variant:ident = $value:expr),* $(,)? })* }) => {
        $($callback! { $(#[cfg($cfg)])? enum $name { $($variant = $value),* } })*
    };
}

#[macro_export]
macro_rules! foreach_anon_enum_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? enum $name:ident { $($variant:ident = $value:expr),* $(,)? })* }) => {
        $($callback! { $(#[cfg($cfg)])? enum $name { $($variant = $value),* } })*
    };
}

#[macro_export]
macro_rules! foreach_typedef_enum_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? enum $name:ident { $($variant:ident = $value:expr),* $(,)? })* }) => {
        $($callback! { $(#[cfg($cfg)])? enum $name { $($variant = $value),* } })*
    };
}

#[macro_export]
macro_rules! foreach_constant_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? const $name:ident: $ty:ty = $value:expr;)* }) => {
        $($callback! { $(#[cfg($cfg)])? const $name: $ty = $value; })*
    };
}

#[macro_export]
macro_rules! foreach_bitfield_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? struct $name:ident { $storage:ident { $($field:ident: $ty:ty),* $(,)? } })* }) => {
        $($callback! { $(#[cfg($cfg)])? struct $name { $storage { $($field: $ty),* } } })*
    };
}

#[macro_export]
macro_rules! foreach_c_typedef_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? $kind:ident $name:ident;)* }) => {
        $($callback! { $(#[cfg($cfg)])? $kind $name; })*
    };
}

#[macro_export]
macro_rules! foreach_c_function_typedef_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? type $name:ident;)* }) => {
        $($callback! { $(#[cfg($cfg)])? type $name; })*
    };
}

#[macro_export]
macro_rules! foreach_c_const_typedef_impl {
    ($callback:ident { $($(#[cfg($cfg:meta)])? type $name:ident;)* }) => {
        $($callback! { $(#[cfg($cfg)])? type $name; })*
    };
}
