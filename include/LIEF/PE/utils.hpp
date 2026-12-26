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
#ifndef LIEF_PE_UTILS_H
#define LIEF_PE_UTILS_H
#include <string_view>
#include <string>
#include <vector>

#include "LIEF/PE/enums.hpp"
#include "LIEF/errors.hpp"
#include "LIEF/visibility.h"

namespace LIEF {
class BinaryStream;

namespace PE {
class Binary;
class Import;

/// Enum to define the behavior of LIEF::PE::get_imphash
enum class IMPHASH_MODE {
  /// Default implementation
  DEFAULT = 0,

  /// Same as IMPHASH_MODE::DEFAULT
  LIEF = DEFAULT,

  /// Use pefile algorithm
  PEFILE,

  /// Same as IMPHASH_MODE::PEFILE since Virus Total is using pefile
  VT = PEFILE,

};

/// Enum to define the rules that LIEF::PE::check_layout checks
enum class LAYOUT_MODE {
  /// Try to infer the PE type and run the appropriated rules
  AUTO = 0,

  /// Rules for a user-mode binary
  USER,

  /// Rules for a kernel (driver) binary
  KERNEL,
};

/// Check if the given stream wraps a PE binary
LIEF_API bool is_pe(BinaryStream& stream);

/// check if the `file` is a PE file
LIEF_API bool is_pe(std::string_view file);

/// check if the raw data is a PE file
LIEF_API bool is_pe(const std::vector<uint8_t>& raw);

/// if the input `file` is a PE one, return `PE32` or `PE32+`
LIEF_API result<PE_TYPE> get_type(std::string_view file);

/// Return `PE32` or `PE32+`
LIEF_API result<PE_TYPE> get_type(const std::vector<uint8_t>& raw);

// In this case we assume that stream contains a valid PE stream
LIEF_LOCAL result<PE_TYPE> get_type_from_stream(BinaryStream& stream);

/// Compute the hash of imported functions
///
/// By default, it generates a hash with the following properties:
///   * Order agnostic
///   * Case agnostic
///   * Ordinal (**in some extent**) agnostic
///
/// If one needs the same output as Virus Total (i.e. pefile), you can pass
/// IMPHASH_MODE::PEFILE as second parameter.
///
/// @warning The default algorithm used to compute the *imphash* value has some
/// variations compared to Yara, pefile, VT implementation
///
/// @see
/// https://www.fireeye.com/blog/threat-research/2014/01/tracking-malware-import-hashing.html
LIEF_API std::string get_imphash(const Binary& binary,
                                 IMPHASH_MODE mode = IMPHASH_MODE::DEFAULT);

/// Take a PE::Import as entry and try to resolve imports
/// by ordinal.
///
/// The ``strict`` boolean parameter enables to throw an LIEF::not_found exception
/// if the ordinal can't be resolved. Otherwise, it skips the entry.
///
/// @param[in] import Import to resolve
/// @param[in] strict If set to ``true``, throw an exception if the import can't be
/// resolved
/// @param[in] use_std If ``true``, it will use the
/// [pefile](https://github.com/erocarrera/pefile/tree/09264be6f731bf8578aee8638cc4046154e03abf/ordlookup)
/// look-up table for resolving imports
///
/// @return The PE::import resolved with PE::ImportEntry::name set
LIEF_API result<Import> resolve_ordinals(const Import& import, bool strict = false,
                                         bool use_std = false);

LIEF_API ALGORITHMS algo_from_oid(std::string_view oid);

/// Check that the layout of the given Binary is correct from the Windows loader
/// perspective
///
/// If `hvci` is true, a kernel driver is also checked with
/// the rules that Windows enforces when Hypervisor-protected Code Integrity
/// (HVCI, *Memory integrity*) is enabled.
LIEF_API bool check_layout(const Binary& bin, std::string* error_info = nullptr,
                           LAYOUT_MODE mode = LAYOUT_MODE::AUTO, bool hvci = true);

}
}
#endif
