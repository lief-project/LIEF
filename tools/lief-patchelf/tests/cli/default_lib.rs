use lief::elf::dynamic::DtFlags;

use crate::utils::*;

#[test]
fn no_default_lib_adds_a_missing_dt_flags_1() {
    let ws = Workspace::new("no_default_lib_adds_a_missing_dt_flags_1");
    let library = ws.libfoo_dir("lib").join("libfoo.so");
    assert_eq!(dt_flags_1(&library), None);

    patchelf().arg("--no-default-lib").arg(&library).succeeds();

    assert!(dt_flags_1(&library).is_some_and(|flags| flags.contains(DtFlags::NODEFLIB)));
}
