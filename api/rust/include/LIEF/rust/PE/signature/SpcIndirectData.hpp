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
#pragma once
#include "LIEF/PE/signature/SpcIndirectData.hpp"
#include "LIEF/rust/PE/Binary.hpp"
#include "LIEF/rust/PE/signature/ContentInfo.hpp"
#include "LIEF/rust/Span.hpp"
#include "LIEF/rust/helpers.hpp"

class PE_SpcIndirectData : public PE_ContentInfo_Content {
  public:
  using lief_t = LIEF::PE::SpcIndirectData;

  auto digest_algorithm() const {
    return as_u32(impl().digest_algorithm());
  }

  auto digest() const {
    return make_span(impl().digest());
  }

  auto page_hash_algorithm() const {
    return as_u32(impl().page_hash_algorithm());
  }

  auto page_hash_count() const {
    return impl().page_hashes().size();
  }

  auto page_hash_offset(size_t index) const {
    return impl().page_hashes()[index].offset;
  }

  auto page_hash_digest(size_t index) const {
    return make_span(impl().page_hashes()[index].digest);
  }

  bool verify_page_hashes(const PE_Binary& pe) const {
    return impl().verify_page_hashes(
        static_cast<const LIEF::PE::Binary&>(pe.get())
    );
  }

  auto file() const {
    return to_unique_string(impl().file());
  }

  auto url() const {
    return to_unique_string(impl().url());
  }

  static auto classof(const PE_ContentInfo_Content& info) {
    return lief_t::classof(&info.get());
  }

  private:
  const lief_t& impl() const {
    return as<lief_t>(this);
  }
};
