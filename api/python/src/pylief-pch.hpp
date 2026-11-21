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
#if defined __cplusplus
  #include <nanobind/make_iterator.h>
  #include <nanobind/nanobind.h>
  #include <nanobind/stl/string.h>
  #include <nanobind/stl/unique_ptr.h>

  #include <algorithm>
  #include <cstdint>
  #include <memory>
  #include <ostream>
  #include <sstream>
  #include <string>
  #include <vector>
#else
  #include <stddef.h>
  #include <stdint.h>
#endif
// IWYU pragma: end_exports
