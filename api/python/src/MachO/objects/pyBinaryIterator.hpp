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
#pragma once

#include "LIEF/MachO/Binary.hpp"
#include "LIEF/MachO/FatBinary.hpp"

#include <cstddef>
#include <functional>
#include <stdexcept>

namespace LIEF::MachO::py {

struct BinaryIterator {
  using value_type = Binary;
  using reference = Binary&;

  std::function<FatBinary::it_binaries()> range;
  size_t initial_size = range().size();
  size_t index = 0;

  size_t size() const {
    if (range().size() != initial_size) {
      throw std::runtime_error("Mach-O binary iterator invalidated by removal");
    }
    return initial_size;
  }

  bool is_end() const {
    return index == size();
  }

  Binary& operator[](size_t i) const {
    return range()[i];
  }

  Binary& operator*() const {
    return (*this)[index];
  }

  void operator++() {
    ++index;
  }
};
}
