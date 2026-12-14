function(boring_sys_check_ffi_items)
  set(_boring_sys_items_build "${CMAKE_BINARY_DIR}/boring-sys-ffi-items")
  set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
  try_compile(
    BORING_SYS_FFI_ITEMS_OK
    "${_boring_sys_items_build}"
    SOURCES "${BORING_SYS_FFI_ITEMS_SOURCE}"
    CMAKE_FLAGS "-DINCLUDE_DIRECTORIES=${BORING_SYS_FFI_ITEMS_INCLUDE}"
    COMPILE_DEFINITIONS ${BORING_SYS_FFI_ITEMS_DEFINITIONS}
    OUTPUT_VARIABLE BORING_SYS_FFI_ITEMS_OUTPUT
  )
  file(
    WRITE "${BORING_SYS_FFI_ITEMS_REPORT}"
    "${BORING_SYS_FFI_ITEMS_OK}\n${BORING_SYS_FFI_ITEMS_OUTPUT}"
  )
endfunction()

cmake_language(DEFER CALL boring_sys_check_ffi_items)
