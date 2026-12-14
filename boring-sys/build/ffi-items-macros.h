#ifndef BORING_SYS_FFI_ITEMS_MACROS_H
#define BORING_SYS_FFI_ITEMS_MACROS_H

#include <stddef.h>

#define BSSL_SIG(name, signature) _Static_assert(_Generic(&(name), signature: 1, default: 0), #name " signature changed")
#define BSSL_CONST(name, value) _Static_assert((name) == (value), #name " value changed")
#define BSSL_ALIAS(name, type) _Static_assert(_Generic((name *)0, type: 1, default: 0), #name " type changed")
#define BSSL_FN_ALIAS(name, signature) _Static_assert(_Generic((name *)0, signature: 1, default: 0), #name " signature changed")
#define BSSL_ALIGN_UP(value, alignment) (((value) + (alignment) - 1) & ~((alignment) - 1))
#define BSSL_MAX(left, right) ((left) > (right) ? (left) : (right))
#define BSSL_ALIGNOF_TYPE(type) _Alignof(type)
#ifdef _MSC_VER
#define BSSL_ALIGNOF_FIELD(type, field) __alignof(((type *)0)->field)
#else
#define BSSL_ALIGNOF_FIELD(type, field) __alignof__(((type *)0)->field)
#endif
#define BSSL_FIELD_TYPE(type, field, expected) _Static_assert(_Generic(((type *)0)->field, expected: 1, default: 0), #type "." #field " type changed")
#define BSSL_FIELD_OFFSET(type, field, expected) _Static_assert(offsetof(type, field) == (expected), #type "." #field " offset changed")
#define BSSL_STRUCT_SIZE(type, expected) _Static_assert(sizeof(type) == (expected), #type " size changed")
#define BSSL_STRUCT_ALIGN(type, expected) _Static_assert(_Alignof(type) == (expected), #type " alignment changed")

#endif
