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
#include "linux_android_shared/Process.hpp"
namespace LIEF::runtime::linux_android {

std::optional<std::string> cmdline() {
  return std::nullopt;
}

result<uint64_t> peak_rss() {
  return make_error_code(lief_errors::not_implemented);
}

result<uint64_t> peak_rss(int32_t /*pid*/) {
  return make_error_code(lief_errors::not_implemented);
}
}
