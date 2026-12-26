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
#include "hash_stream.hpp"
#include "logging.hpp"
#include "mbedtls/md.h"

namespace LIEF {

template<class Ptr>
static mbedtls_md_context_t* cast(const Ptr& in) {
  return reinterpret_cast<mbedtls_md_context_t*>(in.get());
}

void hashstream::md_context_deleter::operator()(md_context_t* ctx) const {
  auto* md = reinterpret_cast<mbedtls_md_context_t*>(ctx);
  mbedtls_md_free(md);
  delete md;
}

hashstream hashstream::create(HASH type) {
  md_context_ptr_t ctx{
      reinterpret_cast<md_context_t*>(new mbedtls_md_context_t{})
  };
  std::vector<uint8_t> output;
  int ret = 0;
  mbedtls_md_init(cast(ctx));

  switch (type) {
    case HASH::MD5:
    {
      const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
      ret = mbedtls_md_setup(cast(ctx), info, 0);
      output.resize(mbedtls_md_get_size(info));
      break;
    }

    case HASH::SHA1:
    {
      const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
      ret = mbedtls_md_setup(cast(ctx), info, 0);
      output.resize(mbedtls_md_get_size(info));
      break;
    }

    case HASH::SHA224:
    {
      const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA224);
      ret = mbedtls_md_setup(cast(ctx), info, 0);
      output.resize(mbedtls_md_get_size(info));
      break;
    }

    case HASH::SHA256:
    {
      const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
      ret = mbedtls_md_setup(cast(ctx), info, 0);
      output.resize(mbedtls_md_get_size(info));
      break;
    }

    case HASH::SHA384:
    {
      const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA384);
      ret = mbedtls_md_setup(cast(ctx), info, 0);
      output.resize(mbedtls_md_get_size(info));
      break;
    }


    case HASH::SHA512:
    {
      const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
      ret = mbedtls_md_setup(cast(ctx), info, 0);
      output.resize(mbedtls_md_get_size(info));
      break;
    }
  }
  mbedtls_md_starts(cast(ctx));
  if (ret != 0) {
    LIEF_WARN("Failed to set up hash function");
  }

  return {std::move(output), std::move(ctx)};
}

hashstream& hashstream::write(const uint8_t* s, size_t n) {
  int ret = mbedtls_md_update(cast(this->ctx_), s, n);
  if (ret != 0) {
    LIEF_WARN(
        "Call to mbedtls_md_update(0x{}, {:#x}) failed with return code {:#x}",
        reinterpret_cast<uintptr_t>(s), n, ret
    );
  }
  return *this;
}

hashstream& hashstream::flush() {
  int ret = mbedtls_md_finish(cast(this->ctx_), this->output_.data());
  if (ret != 0) {
    LIEF_WARN("Call to mbedtls_md_finish() failed with return code {:#x}", ret);
  }
  return *this;
}
}
