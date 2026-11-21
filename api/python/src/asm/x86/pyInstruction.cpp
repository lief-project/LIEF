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
#include "LIEF/asm/x86/Instruction.hpp"

#include "asm/x86/init.hpp"
#include "pyOwningIterator.hpp"

#include <nanobind/make_iterator.h>

#include <nanobind/stl/unique_ptr.h>

namespace LIEF::assembly::x86::py {
template<>
void create<x86::Instruction>(nb::module_& m) {
  nb::class_<x86::Instruction, assembly::Instruction> obj(
      m, "Instruction", "This class represents a x86/x86-64 instruction"_doc
  );

  obj.attr("__match_args__") = nb::make_tuple("opcode", "operands");

  obj.def_prop_ro(
         "operands",
         [](const x86::Instruction& self) {
           auto ops = LIEF::py::owning_range(self.operands());
           return nb::make_iterator<nb::rv_policy::reference_internal>(
               nb::type<x86::Instruction>(), "operands_it", ops.begin(), ops.end(),
               nb::keep_alive<0, 1>()
           );
         },
         nb::keep_alive<0, 1>(),
         "Iterator over the operands of the current instruction"_doc
  )
      .def_prop_ro("opcode", &Instruction::opcode,
                   "The instruction opcode as defined in LLVM"_doc)
      .def_prop_ro("has_lock_prefix", &Instruction::has_lock_prefix,
                   "True if this instruction has a ``LOCK`` prefix"_doc)
      .def_prop_ro(
          "is_lockable", &Instruction::is_lockable,
          R"doc(True if the ``LOCK`` prefix is architecturally valid on this instruction)doc"_doc
      )
      .def_prop_ro(
          "is_atomic", &Instruction::is_atomic,
          "True if this instruction executes as an atomic read-modify-write"_doc
      )
      .def("lock", &Instruction::lock,
           R"doc(
           Re-encoded copy of this instruction with a ``LOCK`` prefix added.

           If the instruction already has a ``LOCK`` prefix, it returns a plain copy.
           )doc"_doc)
      .def("unlock", &Instruction::unlock,
           R"doc(
           Re-encoded copy of this instruction with the ``LOCK`` prefix removed.

           If the instruction does not have a ``LOCK`` prefix, it returns a plain
           copy or ``None`` if the ``LOCK`` semantic can't be removed.
           )doc"_doc);
}
}
