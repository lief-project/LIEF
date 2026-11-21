/* Copyright 2024 - 2026 R. Thomas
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
#include "LIEF/asm/mips/Instruction.hpp"
#include "pyOwningIterator.hpp"

#include <nanobind/make_iterator.h>

#include "asm/mips/init.hpp"

#include <nanobind/stl/unique_ptr.h>

namespace LIEF::assembly::mips::py {
template<>
void create<mips::Instruction>(nb::module_& m) {
  nb::class_<mips::Instruction, assembly::Instruction> obj(
      m, "Instruction",
      "This class represents a Mips instruction (including mips64, mips32)"_doc
  );

  obj.attr("__match_args__") = nb::make_tuple("opcode", "operands");

  obj.def_prop_ro("opcode", &Instruction::opcode,
                  "The instruction opcode as defined in LLVM"_doc)
      .def_prop_ro(
          "operands",
          [](const mips::Instruction& self) {
            auto ops = LIEF::py::owning_range(self.operands());
            return nb::make_iterator<nb::rv_policy::reference_internal>(
                nb::type<mips::Instruction>(), "operands_it", ops.begin(),
                ops.end(), nb::keep_alive<0, 1>()
            );
          },
          nb::keep_alive<0, 1>(),
          "Iterator over the operands of the current instruction"_doc
      );
}
}
