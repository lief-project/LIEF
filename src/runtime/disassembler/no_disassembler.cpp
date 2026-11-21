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
#include "LIEF/asm/Instruction.hpp"
#include "LIEF/runtime/Process.hpp"
#include "LIEF/runtime/disassembler.hpp"

#include "internal_utils.hpp"
#include "logging.hpp"
#include "messages.hpp"

namespace LIEF::assembly::details {
class Instruction {};
class InstructionIt {};
}

namespace LIEF::runtime {
instructions_it disassemble(uintptr_t /*address*/) {
  LIEF_ERR(ASSEMBLY_NOT_SUPPORTED);
  return make_empty_iterator<assembly::Instruction>();
}

assembly::Engine* Process::default_engine() {
  return nullptr;
}

}
