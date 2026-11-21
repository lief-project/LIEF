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
#include "asm/powerpc/init.hpp"
namespace LIEF::assembly::powerpc {
enum class OPCODE;
enum class REG;
class Instruction;
class Operand;
}

namespace LIEF::assembly::powerpc::py {
void init(nb::module_& m) {
  nb::module_ mod = m.def_submodule("powerpc");

  create<OPCODE>(mod);
  create<REG>(mod);
  create<Instruction>(mod);
  create<Operand>(mod);
}
}
