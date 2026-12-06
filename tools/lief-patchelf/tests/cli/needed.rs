use crate::utils::*;

#[test]
fn print_needed_lists_the_libraries() {
    let ws = Workspace::new("print_needed_lists_the_libraries");
    let libdir = ws.libfoo_dir("lib");
    let program = ws
        .compile("main", MAIN_USING_FOO)
        .link(&libdir, "foo")
        .build();

    let printed = patchelf()
        .arg("--print-needed")
        .arg(&program)
        .succeeds()
        .stdout;

    assert_eq!(printed.lines().next(), Some("libfoo.so"));
}
