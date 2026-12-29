// The generated library and shell metadata come from the same build.
// Only shell start states and successful transitions can become live states.
unsafe extern "C" {
    #[cfg(blood)]
    fn blood_last_trap_code() -> i32;
    fn dtd_step(state: u32, symbol: u32) -> u32;
    fn dtd_attr(list: u32, attr: u32) -> u32;
    fn dtd_final(state: u32) -> u32;
}

// Blood uses zero both for a valid result and for a trapped export.
fn checked(value: u32) -> u32 {
    #[cfg(blood)]
    if value == 0 {
        assert_eq!(unsafe { blood_last_trap_code() }, 0, "Blood model trapped");
    }
    value
}

pub(super) fn step(state: u32, sym: u16) -> Option<u32> {
    let next = checked(unsafe { dtd_step(state, sym.into()) });
    (next != 65535).then_some(next)
}

pub(super) fn attribute(list: usize, aid: u16) -> Option<u16> {
    let decl = checked(unsafe { dtd_attr(list as u32, aid.into()) });
    (decl != 65535).then_some(decl as u16)
}

pub(super) fn accepting(state: u32) -> bool {
    checked(unsafe { dtd_final(state) }) != 0
}
