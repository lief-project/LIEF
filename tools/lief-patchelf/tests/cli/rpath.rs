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
