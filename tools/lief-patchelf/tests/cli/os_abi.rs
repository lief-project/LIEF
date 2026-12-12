use crate::utils::*;

const ELFOSABI_FREEBSD: u8 = 9;

#[test]
fn set_os_abi_trims_the_value() {
    let ws = Workspace::new("set_os_abi_trims_the_value");
    let program = ws.compile("main", EMPTY_MAIN).build();

    patchelf()
        .args(["--set-os-abi", " FreeBSD "])
        .arg(&program)
        .succeeds();

    assert_eq!(ei_osabi(&program), ELFOSABI_FREEBSD);
}

#[test]
fn print_os_abi_prints_the_unknown_values_in_hexadecimal() {
    let ws = Workspace::new("print_os_abi_prints_the_unknown_values_in_hexadecimal");
    let program = ws.compile("main", EMPTY_MAIN).build();
    set_ei_osabi(&program, 0x61);

    let printed = patchelf()
        .arg("--print-os-abi")
        .arg(&program)
        .succeeds()
        .stdout;

    assert_eq!(printed, "0x61\n");
}
