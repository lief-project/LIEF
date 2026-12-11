use lief::elf::segment::Flags;

use crate::utils::*;

#[test]
fn clear_execstack_adds_a_missing_gnu_stack() {
    let ws = Workspace::new("clear_execstack_adds_a_missing_gnu_stack");
    let program = ws.compile("main", EMPTY_MAIN).build();
    disable_gnu_stack(&program);

    patchelf().arg("--clear-execstack").arg(&program).succeeds();

    assert_eq!(gnu_stack_flags(&program), Some(Flags::R | Flags::W));
}

#[test]
fn print_execstack_takes_precedence_over_set_execstack() {
    let ws = Workspace::new("print_execstack_takes_precedence_over_set_execstack");
    let program = ws.compile("main", EMPTY_MAIN).build();
    let original = read(&program);

    patchelf()
        .args(["--print-execstack", "--set-execstack"])
        .arg(&program)
        .succeeds();

    assert_eq!(read(&program), original);
}
