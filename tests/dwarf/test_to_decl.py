from textwrap import dedent

import lief
import pytest

from utils import get_sample

if not lief.__extended__:
    pytest.skip("skipping: extended version only", allow_module_level=True)


@pytest.mark.private
def test_annotations():
    libdexprotector = lief.dwarf.load(
        get_sample("private/DWARF/binaryninja/libdexprotector.so.dwarf")
    )
    assert libdexprotector is not None
    func = libdexprotector.find_function("JNI_OnLoad")
    assert func is not None

    assert func.to_decl() == dedent("""\
    /*
     * Address: 0x1ed4
     */
    jint JNI_OnLoad(JavaVM *vm, void *reserved) {
        /* Start: 0x001eec */ {
            /* Start: 0x001ef8 */ {
              Call the JNI_OnLoad from the payload loaded by the first DT_INIT_ARRAY constructor
            } /* End: 0x001efc */
        } /* End: 0x001f10 */
    }""")

    var = libdexprotector.find_variable("linker64_r_debug")
    assert var is not None
    config = lief.DeclOpt()
    config.is_cpp = True
    assert var.to_decl(config) == dedent("""\
    /*
     * pointer to the r_debug structure defined in the linker(64)
     * Addr: 0xabc8
     * size: 0x0008
     */
    static r_debug_t *linker64_r_debug;""")

    func = libdexprotector.find_function("dp_derive_key")
    assert func is not None

    assert func.to_decl(config) == dedent("""\
    /*
     * Address: 0x063c
     */
    r_debug_t *dp_derive_key(key_t *key) {
        /*
         * Stack addr: -0x00d0
         * size: 0x0080
         */
        struct_4 var_d0;
        /* Start: 0x000988 */ {
            /* Start: 0x00098c */ {
              This block derives the key based on the assembly of r_debug.r_brk.

              Frida hooks this function such as the regular "ret" is transformed by a trampoline
            } /* End: 0x000990 */
        } /* End: 0x0009a4 */
    }""")


@pytest.mark.private
def test_anonymous_enum():
    libdexprotector = lief.dwarf.load(
        get_sample("private/DWARF/binaryninja/libdexprotector.so.dwarf")
    )
    assert libdexprotector is not None
    r_debug = libdexprotector.find_type("r_debug_t")
    assert r_debug is not None

    assert r_debug.to_decl() == dedent("""\
    struct r_debug_t {
        int r_version;
        char __padding1__[4];
        struct link_map *r_map;
        Elf64_Addr r_brk;
        enum {
            RT_CONSISTENT = 0U,
            RT_ADD = 1U,
            RT_DELETE = 2U
        } r_state;
        char __padding4__[4];
        Elf64_Addr r_ldbase;
    }""")


@pytest.mark.private
def test_compilation_unit():
    libdexprotector = lief.dwarf.load(
        get_sample("private/DWARF/binaryninja/libdexprotector.so.dwarf")
    )
    assert libdexprotector is not None

    cu = None
    for unit in libdexprotector.compilation_units:
        assert unit is not None
        if "JNI_OnLoad" in unit.to_decl():
            cu = unit
            break

    assert cu is not None
    decl = cu.to_decl()
    assert isinstance(decl, str)
    assert "JNI_OnLoad" in decl

    # The configuration object is accepted
    config = lief.DeclOpt()
    config.is_cpp = True
    assert isinstance(cu.to_decl(config), str)


@pytest.mark.private
def test_show_field_offsets():
    libdexprotector = lief.dwarf.load(
        get_sample("private/DWARF/binaryninja/libdexprotector.so.dwarf")
    )
    assert libdexprotector is not None
    r_debug = libdexprotector.find_type("r_debug_t")
    assert r_debug is not None

    opt = lief.DeclOpt()
    assert opt.show_field_offsets is False
    assert "/* 0x" not in r_debug.to_decl(opt)

    opt.show_field_offsets = True
    decorated = r_debug.to_decl(opt)
    assert "/* 0x00 */ int r_version;" in decorated
    assert "/* 0x08 */ struct link_map *r_map;" in decorated
    assert "/* 0x20 */ Elf64_Addr r_ldbase;" in decorated
    # The offset is emitted for every member which includes padding
    assert decorated.count("/* 0x") >= 5


def test_target_triple():
    opt = lief.DeclOpt()
    assert opt.target_triple == ""

    dbg = lief.dwarf.load(get_sample("DWARF/main_DW_OP_piece.elf"))
    assert dbg is not None
    func = dbg.find_function("process_pair")
    assert func is not None

    # The target is inferred from the binary (x86-64)
    opt.is_cpp = True
    assert func.to_decl(opt).endswith("uint64_t process_pair(Pair64 p /* rdi, rsi */);")

    opt.target_triple = "aarch64-unknown-linux-gnu"
    assert opt.target_triple == "aarch64-unknown-linux-gnu"
    assert func.to_decl(opt).endswith("uint64_t process_pair(Pair64 p /* x5, x4 */);")

    copy = lief.DeclOpt()
    copy.target_triple = opt.target_triple
    assert copy.target_triple == "aarch64-unknown-linux-gnu"

    opt.target_triple = "invalid-target"
    assert func.to_decl(opt) == ""

    opt.target_triple = ""
    assert func.to_decl(opt).endswith("(Pair64 p /* rdi, rsi */);")
