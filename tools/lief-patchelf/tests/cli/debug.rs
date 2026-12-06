use crate::utils::*;

#[test]
fn debug_prints_the_messages_on_stderr() {
    let ws = Workspace::new("debug_prints_the_messages_on_stderr");
    let program = ws.compile("main", EMPTY_MAIN).build();

    let stderr = patchelf()
        .args(["--debug", "--print-needed"])
        .arg(&program)
        .succeeds()
        .stderr;

    assert!(stderr.contains("patching ELF file"), "{stderr}");
}

#[test]
fn patchelf_debug_enables_the_messages() {
    let ws = Workspace::new("patchelf_debug_enables_the_messages");
    let program = ws.compile("main", EMPTY_MAIN).build();

    let stderr = patchelf()
        .env("PATCHELF_DEBUG", "1")
        .arg("--print-needed")
        .arg(&program)
        .succeeds()
        .stderr;

    assert!(stderr.contains("patching ELF file"), "{stderr}");
}
