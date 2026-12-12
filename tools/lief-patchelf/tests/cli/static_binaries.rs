use crate::utils::*;

#[test]
fn set_rpath_fails_on_static_binaries() {
    let ws = Workspace::new("set_rpath_fails_on_static_binaries");
    let program = ws.compile("main", EMPTY_MAIN).arg("-static").build();

    patchelf()
        .args(["--set-rpath", "/opt/lib"])
        .arg(&program)
        .fails();
}

#[test]
fn print_needed_fails_on_static_binaries() {
    let ws = Workspace::new("print_needed_fails_on_static_binaries");
    let program = ws.compile("main", EMPTY_MAIN).arg("-static").build();

    patchelf().arg("--print-needed").arg(&program).fails();
}

#[test]
fn set_soname_fails_on_static_binaries() {
    let ws = Workspace::new("set_soname_fails_on_static_binaries");
    let program = ws.compile("main", EMPTY_MAIN).arg("-static").build();
    let original = read(&program);

    patchelf()
        .args(["--set-soname", "libmain.so"])
        .arg(&program)
        .fails();
    assert_eq!(read(&program), original);
}
