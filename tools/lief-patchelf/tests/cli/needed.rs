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

#[test]
fn add_needed_keeps_the_order_of_the_libraries() {
    let ws = Workspace::new("add_needed_keeps_the_order_of_the_libraries");
    let program = ws.compile("main", EMPTY_MAIN).build();
    let original = needed_libraries(&program);

    patchelf()
        .args(["--add-needed", "liba.so", "--add-needed", "libb.so"])
        .arg(&program)
        .succeeds();

    let expected = [vec!["liba.so".to_string(), "libb.so".to_string()], original].concat();
    assert_eq!(needed_libraries(&program), expected);
}

#[test]
fn add_needed_does_not_duplicate_a_library() {
    let ws = Workspace::new("add_needed_does_not_duplicate_a_library");
    let libdir = ws.libfoo_dir("lib");
    let program = ws
        .compile("main", MAIN_USING_FOO)
        .link(&libdir, "foo")
        .build();
    let original = read(&program);

    patchelf()
        .args(["--add-needed", "libfoo.so"])
        .arg(&program)
        .succeeds();

    assert_eq!(read(&program), original);
}
