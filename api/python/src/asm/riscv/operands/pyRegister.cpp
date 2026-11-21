/* Copyright 2026 R. Thomas
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <nanobind/nanobind.h>

#include "LIEF/asm/riscv/operands/Register.hpp"
#include "asm/riscv/init.hpp"

namespace nanobind::detail {
template<>
struct type_caster<LIEF::assembly::riscv::operands::Register::reg_t> {
  NB_TYPE_CASTER(
      LIEF::assembly::riscv::operands::Register::reg_t,
      const_name(
          "Optional[Union[lief.assembly.riscv.REG, lief.assembly.riscv.SYSREG]]"
      )
  );

  bool from_python(handle, uint32_t, cleanup_list*) noexcept {
    return false;
  }

  static handle from_cpp(LIEF::assembly::riscv::operands::Register::reg_t val,
                         rv_policy, cleanup_list*) noexcept {
    using namespace LIEF::assembly::riscv;
    using namespace LIEF::assembly::riscv::operands;
    switch (val.type) {
      case Register::reg_t::TYPE::REG:
        return make_caster<REG>::from_cpp(val.reg, rv_policy::copy,
                                          /*cleanup_list*/ nullptr);

      case Register::reg_t::TYPE::SYSREG:
        return make_caster<SYSREG>::from_cpp(val.sysreg, rv_policy::copy,
                                             /*cleanup_list*/ nullptr);
      case Register::reg_t::TYPE::NONE: return nb::none();
    }
    return nb::none();
  }
};
}

namespace LIEF::assembly::riscv::py {
template<>
void create<riscv::operands::Register>(nb::module_& m) {
  nb::class_<riscv::operands::Register, riscv::Operand> obj(
      m, "Register",
      R"doc(
      This class represents a register operand.

      .. code-block:: text

        csrr    a0, mstatus
                |   |
         +------+   +-------+
         |                  |
         v                  v
         REG              SYSREG
      )doc"_doc
  );

  obj.attr("__match_args__") = nb::make_tuple("value");

  obj.def_prop_ro(
      "value", &operands::Register::value,
      R"doc(
      The effective register as either: a :class:`lief.assembly.riscv.REG` or
      a :class:`lief.assembly.riscv.SYSREG`.
      )doc"_doc
  );
}
}
