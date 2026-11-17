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
#include <string_view>
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <iterator>
#include <string>

#include <spdlog/fmt/fmt.h>

#include "LIEF/endianness_support.hpp"
#include "LIEF/errors.hpp"
#include "LIEF/utils.hpp"
#include "LIEF/version.h"

#include "third-party/utfcpp.hpp"

#include "LIEF/config.h"

#include "internal_utils.hpp"
#include "logging.hpp"

namespace LIEF {

inline std::u16string host_order_utf16(const char16_t* buffer, size_t size,
                                       bool remove_null_char) {
  constexpr char16_t BYTE_ORDER_MARK = 0xFEFF;
  constexpr char16_t SWAPPED_BYTE_ORDER_MARK = 0xFFFE;

  std::u16string_view str(buffer, size);
  if (remove_null_char) {
    str = str.substr(0, str.find(u'\0'));
  }

  std::u16string units(str);
  if (!units.empty() && units.front() == SWAPPED_BYTE_ORDER_MARK) {
    for (char16_t& unit : units) {
      swap_endian(&unit);
    }
  }

  if (!units.empty() && units.front() == BYTE_ORDER_MARK) {
    units.erase(units.begin());
  }
  return units;
}

inline std::string valid_utf16_to_utf8(const std::u16string& units) {
  std::string out;
  utf8::unchecked::utf16to8(units.begin(), units.end(), std::back_inserter(out));
  return out;
}

result<std::string> u16tou8(const char16_t* buffer, size_t size,
                            bool remove_null_char) {
  const std::u16string units = host_order_utf16(buffer, size, remove_null_char);
  if (!utf8::is_valid16(units.begin(), units.end())) {
    return make_error_code(lief_errors::conversion_error);
  }
  return valid_utf16_to_utf8(units);
}

std::string u16tou8_lossy(const char16_t* buffer, size_t size,
                          bool remove_null_char) {
  const std::u16string units = host_order_utf16(buffer, size, remove_null_char);
  std::u16string valid_units;
  utf8::unchecked::replace_invalid16(units.begin(), units.end(),
                                     std::back_inserter(valid_units));
  return valid_utf16_to_utf8(valid_units);
}


result<std::u16string> u8tou16(std::string_view string) {
  if (!utf8::is_valid(string.begin(), string.end())) {
    return make_error_code(lief_errors::conversion_error);
  }

  std::u16string out;
  utf8::unchecked::utf8to16(string.begin(), string.end(), std::back_inserter(out));
  return out;
}

inline std::string pretty_hex(char c) {
  if (is_printable(c)) {
    return std::string("") + c;
  }
  return ".";
}

std::string dump(const uint8_t* buffer, size_t size, std::string_view title,
                 std::string_view prefix, size_t limit) {
  if (size < 2) {
    return "";
  }

  std::string out;
  std::string banner;

  if (!title.empty()) {
    banner = std::string(prefix) + "+" +
             std::string(size_t{22} * 3, '-')
                 .append("---+\n")
                 .append(prefix)
                 .append("| ");
    banner += title;
    if (title.size() < 68) {
      banner += std::string(68 - title.size(), ' ');
    }
    banner += "|\n";
  }

  out = std::string(size_t{22} * 3, '-') + "\n";
  std::string rhs;
  if (limit > 0) {
    size = std::min<size_t>(size, limit);
  }

  for (size_t i = 0; i < size; ++i) {
    if (i == 0) {
      out = std::string(prefix) + "+" +
            std::string(size_t{22} * 3, '-')
                .append("---+\n")
                .append(prefix)
                .append("| ");
    }

    if (i > 0 && i % 16 == 0) {
      out.append("\n").append(prefix).append("| ");
    }

    rhs += pretty_hex((char)(buffer[i]));
    out += fmt::format("{:02x} ", buffer[i]);

    if (i % 16 == 15 || i == (size - 1)) {
      if (i == (size - 1)) {
        out += std::string(((16 - ((size - 1) % 16) - 1)) * 3, ' ');
        rhs += std::string(((16 - ((size - 1) % 16) - 1)) * 1, ' ');
      }
      out += " | ";
      out += rhs + " |";
      rhs = "";
    }
  }

  out.append("\n")
      .append(prefix)
      .append("+")
      .append(size_t{22} * 3, '-')
      .append("---+");
  return banner + out;
}


bool is_extended() {
  return lief_extended;
}

std::string lief_version_t::to_string() const {
  if (id == 0) {
    return fmt::format("{}.{}.{}", major, minor, patch);
  }
  return fmt::format("{}.{}.{}.{}", major, minor, patch, id);
}

lief_version_t version() {
  if (lief_extended) {
    return extended_version();
  }
  return {LIEF_VERSION_MAJOR, LIEF_VERSION_MINOR, LIEF_VERSION_PATCH, 0};
}

#if !defined(LIEF_EXTENDED)
result<std::string> demangle(std::string_view /*mangled*/) {
  logging::needs_lief_extended();
  return make_error_code(lief_errors::require_extended_version);
}
#endif

#if !defined(LIEF_EXTENDED)
std::string extended_version_info() {
  return "";
}
#endif

#if !defined(LIEF_EXTENDED)
lief_version_t extended_version() {
  return {};
}
#endif

}
