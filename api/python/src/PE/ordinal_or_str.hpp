/* Copyright 2025 - 2026 R. Thomas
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
// nanobind uses this type_caster implicitly
// IWYU pragma: always_keep

#include <nanobind/nanobind.h>
#include <string>

#include "LIEF/PE/resources/ResourceDialog.hpp"
#include "nanobind/extra/stl/u16string.h"

NAMESPACE_BEGIN(NB_NAMESPACE)
NAMESPACE_BEGIN(detail)

template<>
struct type_caster<LIEF::PE::ResourceDialog::ordinal_or_str_t> {
  NB_TYPE_CASTER(LIEF::PE::ResourceDialog::ordinal_or_str_t,
                 const_name("Optional[Union[int, str]]"));

  bool from_python(handle, uint32_t, cleanup_list*) noexcept {
    return false;
  }

  static handle from_cpp(const LIEF::PE::ResourceDialog::ordinal_or_str_t& val,
                         rv_policy rp, cleanup_list* cl) noexcept {
    if (val.ordinal) {
      return int_(*val.ordinal).release();
    }

    if (val.string.empty()) {
      return none().release();
    }

    return type_caster<std::u16string>::from_cpp(val.string, rp, cl).inc_ref();
  }
};

NAMESPACE_END(detail)
NAMESPACE_END(NB_NAMESPACE)
