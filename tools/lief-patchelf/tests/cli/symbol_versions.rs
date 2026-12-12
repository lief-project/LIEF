use crate::utils::*;

const VER_NDX_GLOBAL: u16 = 1;

#[test]
fn remove_needed_version_only_unversions_the_symbols_of_the_library() {
    let ws = Workspace::new("remove_needed_version_only_unversions_the_symbols_of_the_library");
    ws.versioned_library("foo", "V1");
    ws.versioned_library("bar", "V1");
    let program = ws
        .compile(
            "main",
            "int foo(void);\nint bar(void);\nint main(void) { return foo() + bar(); }\n",
        )
        .link(&ws.path("lib"), "foo")
        .link(&ws.path("lib"), "bar")
        .build();

    patchelf()
        .args(["--remove-needed-version", "libbar.so", "V1"])
        .arg(&program)
        .succeeds();

    assert_eq!(symbol_version(&program, "bar"), VER_NDX_GLOBAL);
    assert_ne!(symbol_version(&program, "foo"), VER_NDX_GLOBAL);
}

#[test]
fn clear_symbol_version_removes_the_unused_requirements() {
    let ws = Workspace::new("clear_symbol_version_removes_the_unused_requirements");
    ws.versioned_library("foo", "V1");
    let program = ws
        .compile("main", MAIN_USING_FOO)
        .link(&ws.path("lib"), "foo")
        .build();
    assert_eq!(required_versions(&program, "libfoo.so"), ["V1"]);

    patchelf()
        .args(["--clear-symbol-version", "foo"])
        .arg(&program)
        .succeeds();

    assert!(required_versions(&program, "libfoo.so").is_empty());
}
