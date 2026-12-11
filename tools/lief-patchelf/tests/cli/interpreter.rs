use crate::utils::*;

#[test]
fn set_interpreter_keeps_the_file_when_unchanged() {
    let ws = Workspace::new("set_interpreter_keeps_the_file_when_unchanged");
    let program = ws.compile("main", EMPTY_MAIN).build();
    let interpreter = interpreter_of(&program);
    let original = read(&program);

    patchelf()
        .arg("--set-interpreter")
        .arg(&interpreter)
        .arg(&program)
        .succeeds();

    assert_eq!(read(&program), original);
}

#[test]
fn print_interpreter_fails_without_pt_interp() {
    let ws = Workspace::new("print_interpreter_fails_without_pt_interp");
    let program = ws.compile("main", EMPTY_MAIN).arg("-static").build();

    patchelf().arg("--print-interpreter").arg(&program).fails();
}
