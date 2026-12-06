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
#include "linux_android_shared/Process.hpp"
#include "fmt_formatter/error_code.hpp" // IWYU pragma: keep
#include "fmt_formatter/filesystem.hpp" // IWYU pragma: keep
#include "logging.hpp"

#include <string_view>
#include <algorithm>
#include <charconv>
#include <filesystem>
#include <fstream>

namespace LIEF::runtime::linux_android {

static constexpr uint64_t KIB = 1024;

static std::optional<uint64_t> parse_vm_hwm_kib(std::string_view line) {
  static constexpr std::string_view KEY = "VmHWM:";
  static constexpr std::string_view UNIT = " kB";
  if (!line.starts_with(KEY) || !line.ends_with(UNIT)) {
    return std::nullopt;
  }
  line.remove_prefix(KEY.size());
  line.remove_suffix(UNIT.size());
  line.remove_prefix(std::min(line.find_first_not_of(" \t"), line.size()));

  uint64_t kib = 0;
  const char* begin = line.data();
  const char* end = begin + line.size();
  auto [ptr, ec] = std::from_chars(begin, end, kib);
  if (ec != std::errc() || ptr != end) {
    return std::nullopt;
  }
  return kib;
}

static result<uint64_t> peak_rss_from(const std::filesystem::path& proc_dir) {
  std::ifstream status(proc_dir / "status");
  if (!status) {
    std::error_code ec;
    const bool is_running = std::filesystem::exists(proc_dir, ec);
    return make_error_code(is_running ? lief_errors::read_error :
                                        lief_errors::not_found);
  }

  std::string line;
  while (std::getline(status, line)) {
    if (std::optional<uint64_t> kib = parse_vm_hwm_kib(line)) {
      return *kib * KIB;
    }
  }
  return make_error_code(lief_errors::read_error);
}

result<uint64_t> peak_rss() {
  return peak_rss_from("/proc/self");
}

result<uint64_t> peak_rss(int32_t pid) {
  if (pid <= 0) {
    return make_error_code(lief_errors::not_found);
  }
  return peak_rss_from(std::filesystem::path("/proc") / std::to_string(pid));
}

std::optional<std::string> cmdline() {
  static std::filesystem::path CMDLINE_FS("/proc/cmdline");
  std::error_code ec;
  std::uintmax_t fsize = std::filesystem::file_size(CMDLINE_FS, ec);
  if (ec) {
    LIEF_ERR("Failed to determine the file size of {} ({})", CMDLINE_FS, ec);
    return std::nullopt;
  }

  std::ifstream ifs(CMDLINE_FS, std::ios_base::binary);
  if (!ifs) {
    LIEF_ERR("Failed to open: {}", CMDLINE_FS);
    return std::nullopt;
  }

  std::string content;
  content.resize_and_overwrite(fsize, [&ifs](char* buff, size_t size) {
    ifs.read(buff, size);
    return ifs.gcount();
  });
  if (!content.empty() && content.back() == '\n') {
    content.pop_back();
  }
  return content;
}
}
