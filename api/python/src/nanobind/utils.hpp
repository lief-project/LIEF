/* Copyright 2023 - 2026 R. Thomas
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
#ifndef PY_LIEF_NB_UTILS_H
#define PY_LIEF_NB_UTILS_H

#include <LIEF/BinaryStream/SpanStream.hpp>
#include <string_view>
#include <nanobind/nanobind.h>
#include <memory>
#include <vector>

#include "nanobind/extra/memoryview.hpp"

NAMESPACE_BEGIN(NB_NAMESPACE)

inline nanobind::bytes to_bytes(const std::vector<uint8_t>& vec) {
  return nanobind::bytes(reinterpret_cast<const char*>(vec.data()), vec.size());
}

inline nanobind::bytes to_bytes(LIEF::span<const uint8_t> sp) {
  return nanobind::bytes(reinterpret_cast<const char*>(sp.data()), sp.size());
}

inline nanobind::bytes to_bytes(std::string_view str) {
  return nanobind::bytes(str.data(), str.size());
}

inline nanobind::extra::memoryview to_memoryview(LIEF::span<const uint8_t> sp) {
  return nanobind::extra::memoryview::from_memory(sp.data(), sp.size());
}

inline nanobind::extra::memoryview to_memoryview(const std::vector<uint8_t>& vec) {
  return nanobind::extra::memoryview::from_memory(vec.data(), vec.size());
}

inline std::vector<uint8_t> to_vector(nanobind::bytes bytes) {
  const auto* ptr = reinterpret_cast<const uint8_t*>(bytes.c_str());
  return {ptr, ptr + bytes.size()};
}

inline std::unique_ptr<LIEF::SpanStream> to_stream(nanobind::bytes bytes) {
  const auto* ptr = reinterpret_cast<const uint8_t*>(bytes.c_str());
  return std::make_unique<LIEF::SpanStream>(ptr, bytes.size());
}

NAMESPACE_END(NB_NAMESPACE)

#endif
