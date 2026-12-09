pub type GetEnvironmentVariableA =
    unsafe extern "system" fn(lpname: PCSTR, lpbuffer: PSTR, nsize: DWORD) -> DWORD;
unsafe extern "system" {
    pub fn GetEnvironmentVariableA(lpname: PCSTR, lpbuffer: PSTR, nsize: DWORD) -> DWORD;
}
pub type DWORD = u32;
pub type PCSTR = *const u8;
pub type PSTR = *mut u8;
