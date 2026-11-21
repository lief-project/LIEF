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
#include "log.hpp"

#include <binaryninja/binaryninjaapi.h>
#include <binaryninja/binaryninjacore.h>

#include <filesystem>

#include "binaryninja/analysis/Analyzer.hpp"

namespace BN = BinaryNinja;

namespace fs = std::filesystem;

using namespace analysis_plugin;

int main(int argc, const char** argv) {
  if (argc < 2) {
    BN_ERR("Usage: {} <path>.bndb", argv[0]);
    return 1;
  }

  BN::InitPlugins();
  BN::Ref<BN::BinaryView> bv = BN::Load(argv[1], /*updateAnalysis=*/false);

  if (!bv) {
    BN_ERR("Can't load: {}", argv[1]);
    return EXIT_FAILURE;
  }

  auto analyzer = analysis_plugin::Analyzer::from_bv(*bv);
  if (analyzer == nullptr) {
    return EXIT_FAILURE;
  }

  analyzer->run();

  fs::path file_path = bv->GetFile()->GetFilename();
  std::string filename = file_path.filename().string();
  fs::path new_bndb = file_path.parent_path() / ("updated_" + filename);

  bv->CreateDatabase(new_bndb.generic_string());

  bv->GetFile()->Close();
  BNShutdown();

  return 0;
}
