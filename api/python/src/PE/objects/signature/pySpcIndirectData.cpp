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
#include "PE/pyPE.hpp"

#include "LIEF/PE/Binary.hpp" // IWYU pragma: keep
#include "LIEF/PE/signature/SpcIndirectData.hpp"

#include <nanobind/extra/stl/lief_span.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/string_view.h>
#include <nanobind/stl/vector.h>
#include <nanobind/utils.hpp>

namespace LIEF::PE::py {

template<>
void create<SpcIndirectData>(nb::module_& m) {
  auto indirect_data =
      nb::class_<SpcIndirectData, ContentInfo::Content>(m, "SpcIndirectData");

  nb::class_<SpcIndirectData::PageHash>(
      indirect_data, "PageHash", "An entry in the signed PE page hash table."_doc
  )
      .def_ro("offset", &SpcIndirectData::PageHash::offset,
              "File offset of the hashed data."_doc)
      .def_prop_ro(
          "digest",
          [](const SpcIndirectData::PageHash& entry) {
            return nanobind::to_bytes(entry.digest);
          },
          "Digest of the page."_doc
      );

  indirect_data
      .def_prop_ro("digest_algorithm", &SpcIndirectData::digest_algorithm,
                   R"delim(
                   Digest used to hash the file. This should match
                   :attr:`~lief.PE.SignerInfo.digest_algorithm`
                   )delim"_doc)

      .def_prop_ro("digest",
                   nb::overload_cast<>(&SpcIndirectData::digest, nb::const_))
      .def_prop_ro("page_hash_algorithm", &SpcIndirectData::page_hash_algorithm,
                   "Algorithm of the page hashes"_doc)
      .def_prop_ro(
          "page_hashes", &SpcIndirectData::page_hashes,
          R"doc(
          Entries in the signed page hash table.

          The table starts with PE headers and the last entry records the end of the
          last hashed section. This is expected to have an (all)zero digest.
          )doc"_doc
      )
      .def(
          "verify_page_hashes", &SpcIndirectData::verify_page_hashes,
          R"doc(
          Check the page hash table against the given PE binary.

          The page hashes are computed like Windows does.
          It is then compared to :attr:`~.page_hashes` and the function returns
          ``False`` if the table is missing or if an entry is different.

          For a signature verification, see :meth:`lief.PE.Binary.verify_signature`
          )doc"_doc,
          "pe"_a
      )
      .def_prop_ro("file", &SpcIndirectData::file)
      .def_prop_ro("url", &SpcIndirectData::url)
      .LIEF_DEFAULT_STR(SpcIndirectData);
}

}
