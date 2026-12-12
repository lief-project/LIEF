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

#[test]
fn print_rpath_prints_the_value_of_dt_rpath() {
    let ws = Workspace::new("print_rpath_prints_the_value_of_dt_rpath");
    let program = ws.compile("main", EMPTY_MAIN).rpath("/opt/lib").build();

    let printed = patchelf()
        .arg("--print-rpath")
        .arg(&program)
        .succeeds()
        .stdout;

    assert_eq!(printed, "/opt/lib (legacy)\n");
}

#[test]
fn print_rpath_prints_an_empty_line_without_run_path() {
    let ws = Workspace::new("print_rpath_prints_an_empty_line_without_run_path");
    let program = ws.compile("main", EMPTY_MAIN).build();

    let printed = patchelf()
        .arg("--print-rpath")
        .arg(&program)
        .succeeds()
        .stdout;

    assert_eq!(printed, "");
}

#[test]
fn shrink_rpath_keeps_the_relative_directories() {
    let ws = Workspace::new("shrink_rpath_keeps_the_relative_directories");
    let libdir = ws.libfoo_dir("lib");
    let run_path = format!("$ORIGIN/missing:{}", libdir.display());
    let program = ws
        .compile("main", MAIN_USING_FOO)
        .link(&libdir, "foo")
        .runpath(&run_path)
        .build();

    patchelf().arg("--shrink-rpath").arg(&program).succeeds();

    assert_eq!(runpath_of(&program), Some(run_path));
}

#[test]
fn shrink_rpath_ignores_the_files_that_the_binary_can_not_load() {
    let ws = Workspace::new("shrink_rpath_ignores_the_files_that_the_binary_can_not_load");
    let decoy = ws.path("decoy");
    std::fs::create_dir_all(&decoy).unwrap();
    std::fs::write(decoy.join("libfoo.so"), "INPUT(libfoo.so.1)\n").unwrap();
    let libdir = ws.libfoo_dir("lib");
    let program = ws
        .compile("main", MAIN_USING_FOO)
        .link(&libdir, "foo")
        .runpath(format!("{}:{}", decoy.display(), libdir.display()))
        .build();

    patchelf().arg("--shrink-rpath").arg(&program).succeeds();

    assert_eq!(runpath_of(&program), Some(libdir.display().to_string()));
}

#[test]
fn add_rpath_skips_the_directories_of_the_run_path() {
    let ws = Workspace::new("add_rpath_skips_the_directories_of_the_run_path");
    let program = ws.compile("main", EMPTY_MAIN).runpath("/a").build();

    patchelf()
        .args(["--add-rpath", "/a:/b", "--add-rpath", "/b"])
        .arg(&program)
        .succeeds();

    assert_eq!(runpath_of(&program).as_deref(), Some("/a:/b"));
}

#[test]
fn shrink_rpath_shrinks_the_run_path_given_with_set_rpath() {
    let ws = Workspace::new("shrink_rpath_shrinks_the_run_path_given_with_set_rpath");
    let empty = ws.path("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let libdir = ws.libfoo_dir("lib");
    let program = ws
        .compile("main", MAIN_USING_FOO)
        .link(&libdir, "foo")
        .build();
    let requested = format!("{}:{}", empty.display(), libdir.display());

    patchelf()
        .args(["--shrink-rpath", "--set-rpath", requested.as_str()])
        .arg(&program)
        .succeeds();

    assert_eq!(runpath_of(&program), Some(libdir.display().to_string()));
}
