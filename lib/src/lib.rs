#![no_std]

unsafe extern "C" {
    safe fn do_stuff_secure(num: u32) -> u32;
}

pub fn test(num: u32) -> u32 {
    do_stuff_secure(num)
}
