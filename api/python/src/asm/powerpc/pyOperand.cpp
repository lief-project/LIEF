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
#include "LIEF/asm/powerpc/Operand.hpp"

#include "asm/powerpc/init.hpp"

#include <nanobind/stl/string.h>

#include "pyLIEF.hpp"

namespace LIEF::assembly::powerpc::operands {
class Immediate;
class Register;
class Memory;
class PCRelative;
}

namespace LIEF::assembly::powerpc::py {
template<>
void create<powerpc::Operand>(nb::module_& m) {
  nb::class_<powerpc::Operand> obj(
      m, "Operand",
      "This class represents an operand for a PowerPC instruction"_doc
  );

  obj.def_prop_ro("to_string", &Operand::to_string,
                  "Pretty representation of the operand"_doc)
      .LIEF_DEFAULT_STR(powerpc::Operand);

  nb::module_ operands = m.def_submodule("operands");
  create<powerpc::operands::Immediate>(operands);
  create<powerpc::operands::Register>(operands);
  create<powerpc::operands::Memory>(operands);
  create<powerpc::operands::PCRelative>(operands);
}
}
