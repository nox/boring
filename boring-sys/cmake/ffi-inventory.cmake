function(boring_sys_check_ffi_inventory)
  set(_boring_sys_inventory_build "${CMAKE_BINARY_DIR}/boring-sys-ffi-inventory")
  set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
  try_compile(
    BORING_SYS_FFI_INVENTORY_OK
    "${_boring_sys_inventory_build}"
    SOURCES "${BORING_SYS_FFI_INVENTORY_SOURCE}"
    CMAKE_FLAGS "-DINCLUDE_DIRECTORIES=${BORING_SYS_FFI_INVENTORY_INCLUDE}"
    COMPILE_DEFINITIONS ${BORING_SYS_FFI_INVENTORY_DEFINITIONS}
    OUTPUT_VARIABLE BORING_SYS_FFI_INVENTORY_OUTPUT
  )
  file(
    WRITE "${BORING_SYS_FFI_INVENTORY_REPORT}"
    "${BORING_SYS_FFI_INVENTORY_OK}\n${BORING_SYS_FFI_INVENTORY_OUTPUT}"
  )
endfunction()

cmake_language(DEFER CALL boring_sys_check_ffi_inventory)
