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
#include <LIEF/utils.hpp>
#include <catch2/catch_test_macros.hpp>
using namespace LIEF;

TEST_CASE("lief.test.utils", "[lief][test][utils]") {

  SECTION("align") {
    CHECK(align(30, 0) == 30);
    CHECK(align(3, 8) == 8);
    CHECK(align(15, 16) == 16);
    CHECK(align(29, 16) == 32);
  }

  SECTION("round") {
    CHECK(LIEF::round(1) == 1);
    CHECK(LIEF::round(0x99) == 0x100);
    CHECK(LIEF::round(0x10000) == 0x10000);
    CHECK(LIEF::round(std::numeric_limits<uint16_t>::max() - 1) == 0x10000);
  }

  SECTION("size_literal") {
    CHECK(2_KB == 2048);
    CHECK(3_MB == 3072_KB);
    CHECK(4_GB == 4096_MB);
  }

  SECTION("u16tou8") {
    const auto convert = [](const std::u16string& str, bool remove_null = false) {
      result<std::string> u8 = u16tou8(str, remove_null);
      REQUIRE(u8.has_value());
      return *u8;
    };

    const auto is_invalid = [](const std::u16string& str) {
      result<std::string> u8 = u16tou8(str);
      return !u8 && u8.error() == lief_errors::conversion_error;
    };

    CHECK(convert(u"").empty());
    CHECK(convert(u"abc") == "abc");
    CHECK(convert({0x00E9, 0x20AC}) == "\xc3\xa9\xe2\x82\xac");
    CHECK(convert({0xFFFF}) == "\xef\xbf\xbf");

    // Surrogate pairs
    CHECK(convert({0xD83D, 0xDE00}) == "\xf0\x9f\x98\x80");
    CHECK(convert({u'a', 0xD83D, 0xDE00, u'z'}) == "a\xf0\x9f\x98\x80z");
    CHECK(convert({0xDBFF, 0xDFFF}) == "\xf4\x8f\xbf\xbf");

    // Unpaired surrogates
    CHECK(is_invalid({0xD800, u'a'}));
    CHECK(is_invalid({0xDC00, u'a'}));
    CHECK(is_invalid({u'a', 0xD83D}));
    CHECK(is_invalid({0xDE00, 0xD83D}));
    CHECK(is_invalid({0xD83D, 0xD83D, 0xDE00}));

    // Byte order mark
    CHECK(convert({0xFEFF}).empty());
    CHECK(convert({0xFFFE}).empty());
    CHECK(convert({0xFEFF, u'a'}) == "a");
    CHECK(convert({0xFEFF, 0xFEFF}) == "\xef\xbb\xbf");
    CHECK(convert({0xFFFE, 0x6100, 0x3DD8, 0x00DE}) == "a\xf0\x9f\x98\x80");
    CHECK(is_invalid({0xFFFE, 0x00D8, 0x6100}));

    // Null characters
    CHECK(convert({u'a', 0, u'b'}) == std::string("a\0b", 3));
    CHECK(convert({u'a', 0, u'b'}, /*remove_null=*/true) == "a");
    CHECK(convert({0xD83D, 0xDE00, 0, 0xD800}, /*remove_null=*/true) ==
          "\xf0\x9f\x98\x80");

    result<std::u16string> u16 = u8tou16("a\xf0\x9f\x98\x80");
    REQUIRE(u16.has_value());
    CHECK(*u16 == std::u16string{u'a', 0xD83D, 0xDE00});
    CHECK(convert(*u16) == "a\xf0\x9f\x98\x80");
  }

  SECTION("u16tou8_lossy") {
    const std::string replacement = "\xef\xbf\xbd";

    CHECK(u16tou8_lossy(u"").empty());
    CHECK(u16tou8_lossy(u"abc") == "abc");
    CHECK(u16tou8_lossy({u'a', 0xD83D, 0xDE00}) == "a\xf0\x9f\x98\x80");

    // Unpaired surrogates
    CHECK(u16tou8_lossy({0xD800, u'a'}) == replacement + "a");
    CHECK(u16tou8_lossy({0xDC00, u'a'}) == replacement + "a");
    CHECK(u16tou8_lossy({u'a', 0xD83D}) == "a" + replacement);
    CHECK(u16tou8_lossy({0xDE00, 0xD83D}) == replacement + replacement);
    CHECK(u16tou8_lossy({0xD83D, 0xD83D, 0xDE00}) ==
          replacement + "\xf0\x9f\x98\x80");

    // Byte order mark and null characters
    CHECK(u16tou8_lossy({0xFFFE, 0x00D8, 0x6100}) == replacement + "a");
    CHECK(u16tou8_lossy({u'a', 0, 0xD800}, /*remove_null_char=*/true) == "a");
  }

  SECTION("u8tou16") {
    const auto convert = [](std::string_view str) {
      result<std::u16string> u16 = u8tou16(str);
      REQUIRE(u16.has_value());
      return *u16;
    };

    const auto is_invalid = [](std::string_view str) {
      result<std::u16string> u16 = u8tou16(str);
      return !u16 && u16.error() == lief_errors::conversion_error;
    };

    CHECK(convert("").empty());
    CHECK(convert("abc") == u"abc");
    CHECK(convert("\xc3\xa9\xe2\x82\xac") == std::u16string{0x00E9, 0x20AC});
    CHECK(convert("\xf4\x8f\xbf\xbf") == std::u16string{0xDBFF, 0xDFFF});

    // Invalid lead byte, truncated and overlong sequences
    CHECK(is_invalid("\xff"));
    CHECK(is_invalid("\x80"));
    CHECK(is_invalid("a\xe2\x82"));
    CHECK(is_invalid("\xc0\xaf"));

    // Surrogates and code points beyond U+10FFFF
    CHECK(is_invalid("\xed\xa0\x80"));
    CHECK(is_invalid("\xf4\x90\x80\x80"));
  }
}
