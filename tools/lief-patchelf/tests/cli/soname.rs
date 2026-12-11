use crate::utils::*;

#[test]
fn print_soname_prints_nothing_without_dt_soname() {
    let ws = Workspace::new("print_soname_prints_nothing_without_dt_soname");
    let library = ws
        .compile("libfoo.so", LIBFOO)
        .arg("-shared")
        .arg("-fPIC")
        .build();

    let printed = patchelf()
        .arg("--print-soname")
        .arg(&library)
        .succeeds()
        .stdout;

    assert_eq!(printed, "");
}

#[test]
fn set_soname_ignores_the_executables() {
    let ws = Workspace::new("set_soname_ignores_the_executables");
    let program = ws.compile("main", EMPTY_MAIN).arg("-no-pie").build();

    patchelf()
        .args(["--set-soname", "libmain.so"])
        .arg(&program)
        .succeeds();
    assert_eq!(soname_of(&program).as_deref(), Some("libmain.so"));
}
