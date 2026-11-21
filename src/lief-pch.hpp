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
// IWYU pragma: begin_exports
#include "LIEF/config.h"

#if defined __cplusplus
  #include "spdlog/spdlog.h"
  #include <spdlog/fmt/fmt.h>
  #include <spdlog/fmt/ranges.h>

  #include <unordered_map>
  #include <algorithm>
  #include <array>
  #include <cstddef>
  #include <cstdint>
  #include <map>
  #include <memory>
  #include <ostream>
  #include <set>
  #include <sstream>
  #include <string>
  #include <vector>

  #if LIEF_JSON_SUPPORT
    #if defined(__clang__)
      #pragma clang diagnostic push
      #pragma clang diagnostic ignored "-Wunknown-warning-option"
      #pragma clang diagnostic ignored "-Wlifetime-safety"
    #endif
    #ifndef LIEF_NLOHMANN_JSON_EXTERNAL
      #include "internal/nlohmann/json.hpp"
    #else
      #include <nlohmann/json.hpp>
    #endif
    #if defined(__clang__)
      #pragma clang diagnostic pop
    #endif
  #endif
#else
  #include <stddef.h>
  #include <stdint.h>
#endif
// IWYU pragma: end_exports
