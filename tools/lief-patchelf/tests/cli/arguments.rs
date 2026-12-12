use lief::elf::segment;

use crate::utils::*;

#[test]
fn page_size_aligns_the_new_segments() {
    const PAGE_SIZE: u64 = 0x40000;
    let ws = Workspace::new("page_size_aligns_the_new_segments");
    let program = ws.compile("main", EMPTY_MAIN).build();
    let long_interpreter = format!("/{}/ld.so", "x".repeat(300));

    patchelf()
        .args(["--page-size", &PAGE_SIZE.to_string()])
        .args(["--set-interpreter", &long_interpreter])
        .arg(&program)
        .succeeds();

    let elf = parse(&program);
    let interp = elf
        .segment_by_type(segment::Type::INTERP)
        .expect("no PT_INTERP segment");
    let interp_load = elf
        .segments()
        .find(|load| {
            let range = load.virtual_address()..load.virtual_address() + load.virtual_size();
            load.p_type() == segment::Type::LOAD && range.contains(&interp.virtual_address())
        })
        .expect("PT_INTERP is not covered by a PT_LOAD segment");
    assert_eq!(interp_load.alignment(), PAGE_SIZE);
}

#[test]
fn page_size_must_be_a_power_of_two() {
    let ws = Workspace::new("page_size_must_be_a_power_of_two");
    let program = ws.compile("main", EMPTY_MAIN).build();

    for invalid in ["0", "3000"] {
        patchelf()
            .args(["--page-size", invalid, "--print-needed"])
            .arg(&program)
            .fails();
    }
    patchelf()
        .args(["--page-size", "4096", "--print-needed"])
        .arg(&program)
        .succeeds();
}

#[test]
fn unreadable_argument_file_is_named_in_the_error() {
    let ws = Workspace::new("unreadable_argument_file_is_named_in_the_error");
    let program = ws.compile("main", EMPTY_MAIN).build();
    let missing = ws.path("missing.txt");

    let stderr = patchelf()
        .arg("--set-rpath")
        .arg(format!("@{}", missing.display()))
        .arg(&program)
        .fails()
        .stderr;

    let expected = format!("getting info about '{}'", missing.display());
    assert!(stderr.contains(&expected), "{stderr}");
}
