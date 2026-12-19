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
#include "LIEF/PE/signature/PKCS9TSTInfo.hpp"
#include "LIEF/rust/PE/signature/ContentInfo.hpp"
#include "LIEF/rust/Span.hpp"
#include "LIEF/rust/helpers.hpp"

class PE_PKCS9TSTInfo : public PE_ContentInfo_Content {
  public:
  using lief_t = LIEF::PE::PKCS9TSTInfo;

  auto version() const {
    return impl().version();
  }

  auto imprint_algorithm() const {
    return as_u32(impl().imprint_algorithm());
  }

  auto message_imprint() const {
    return make_span(impl().message_imprint());
  }

  auto encoded_content() const {
    return make_span(impl().encoded_content());
  }

  auto generation_time() const {
    return make_unique_vector<uint64_t>(
        details::make_vector(impl().generation_time())
    );
  }

  auto has_fractional_seconds() const {
    return impl().has_fractional_seconds();
  }

  static auto classof(const PE_ContentInfo_Content& info) {
    return lief_t::classof(&info.get());
  }

  private:
  const lief_t& impl() const {
    return as<lief_t>(this);
  }
};
