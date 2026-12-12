use crate::utils::*;

#[test]
fn rename_dynamic_symbols_accepts_tabs_and_empty_lines() {
    let ws = Workspace::new("rename_dynamic_symbols_accepts_tabs_and_empty_lines");
    let libdir = ws.libfoo_dir("lib");
    let program = ws
        .compile("main", MAIN_USING_FOO)
        .link(&libdir, "foo")
        .build();
    let map = ws.path("map.txt");
    std::fs::write(&map, "foo\tbar\n\n").unwrap();

    patchelf()
        .arg("--rename-dynamic-symbols")
        .arg(&map)
        .arg(&program)
        .succeeds();

    assert!(has_dynamic_symbol(&program, "bar"));
    assert!(!has_dynamic_symbol(&program, "foo"));
}
