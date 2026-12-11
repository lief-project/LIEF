use crate::utils::*;

#[test]
fn set_rpath_adds_a_dt_runpath() {
    let ws = Workspace::new("set_rpath_adds_a_dt_runpath");
    let program = ws.compile("main", EMPTY_MAIN).build();

    patchelf()
        .args(["--set-rpath", "/opt/lib"])
        .arg(&program)
        .succeeds();

    assert_eq!(runpath_of(&program).as_deref(), Some("/opt/lib"));
}

#[test]
fn print_needed_does_not_convert_dt_rpath() {
    let ws = Workspace::new("print_needed_does_not_convert_dt_rpath");
    let program = ws.compile("main", EMPTY_MAIN).rpath("/opt/lib").build();
    let original = read(&program);

    patchelf().arg("--print-needed").arg(&program).succeeds();

    assert_eq!(read(&program), original);
}

#[test]
fn set_rpath_updates_both_dt_rpath_and_dt_runpath() {
    let ws = Workspace::new("set_rpath_updates_both_dt_rpath_and_dt_runpath");
    let program = ws.compile("main", EMPTY_MAIN).rpath("/old").build();
    add_dt_runpath(&program, "/old");

    patchelf()
        .args(["--set-rpath", "/new"])
        .arg(&program)
        .succeeds();

    assert_eq!(rpath_of(&program).as_deref(), Some("/new"));
    assert_eq!(runpath_of(&program).as_deref(), Some("/new"));
}

#[test]
fn set_rpath_conflicts_with_add_rpath() {
    let ws = Workspace::new("set_rpath_conflicts_with_add_rpath");
    let program = ws.compile("main", EMPTY_MAIN).build();

    patchelf()
        .args(["--set-rpath", "/a", "--add-rpath", "/b"])
        .arg(&program)
        .fails();
}
