/* Copyright 2017 - 2026 R. Thomas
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
#include "LIEF/COFF/AuxiliarySymbols/AuxiliaryFile.hpp"
#include <algorithm>

namespace LIEF::COFF {

std::unique_ptr<AuxiliaryFile>
    AuxiliaryFile::parse(const std::vector<uint8_t>& payload) {
  const auto end = std::find(payload.begin(), payload.end(), uint8_t{0});
  return std::make_unique<AuxiliaryFile>(std::string(payload.begin(), end));
}
}
