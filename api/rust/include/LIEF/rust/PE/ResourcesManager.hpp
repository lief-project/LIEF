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
#include <cstdint>

#include "LIEF/PE/ResourcesManager.hpp"
#include "LIEF/rust/Iterator.hpp"
#include "LIEF/rust/Mirror.hpp"
#include "LIEF/rust/PE/ResourceAccelerator.hpp"
#include "LIEF/rust/PE/ResourceIcon.hpp"
#include "LIEF/rust/PE/ResourceNode.hpp"
#include "LIEF/rust/PE/ResourceVersion.hpp"
#include "LIEF/rust/helpers.hpp"

class PE_ResourcesManager_string_entry_t
  : private Mirror<LIEF::PE::ResourcesManager::string_entry_t> {
  public:
  using lief_t = LIEF::PE::ResourcesManager::string_entry_t;
  using Mirror::Mirror;

  auto string() const {
    return to_unique_string(get().string_u8());
  }

  auto id() const {
    return get().id;
  }
};

class PE_ResourcesManager : private Mirror<LIEF::PE::ResourcesManager> {
  public:
  using lief_t = LIEF::PE::ResourcesManager;
  using Mirror::Mirror;

  class it_icons : public ContainerIterator<PE_ResourceIcon,
                                            LIEF::PE::ResourcesManager::icons_t> {
    public:
    it_icons(const PE_ResourcesManager::lief_t& src) :
      it_icons(src.icons()) {}

    auto next() {
      return ContainerIterator::next();
    }

    auto size() const {
      return ContainerIterator::size();
    }

    private:
    it_icons(const LIEF::PE::ResourcesManager::it_const_icons& icons) :
      ContainerIterator(LIEF::PE::ResourcesManager::icons_t(icons.begin(),
                                                            icons.end())) {}
  };

  class it_version
    : public ContainerIterator<PE_ResourceVersion,
                               std::vector<LIEF::PE::ResourceVersion>> {
    public:
    it_version(const PE_ResourcesManager::lief_t& src) :
      ContainerIterator(src.version()) {}

    auto next() {
      return ContainerIterator::next();
    }

    auto size() const {
      return ContainerIterator::size();
    }
  };

  class it_accelerator
    : public ContainerIterator<PE_ResourceAccelerator,
                               LIEF::PE::ResourcesManager::accelerators_t> {
    public:
    it_accelerator(const PE_ResourcesManager::lief_t& src) :
      it_accelerator(src.accelerator()) {}

    auto next() {
      return ContainerIterator::next();
    }

    auto size() const {
      return ContainerIterator::size();
    }

    private:
    it_accelerator(
        const LIEF::PE::ResourcesManager::it_const_accelerators& accelerators
    ) :
      ContainerIterator(LIEF::PE::ResourcesManager::accelerators_t(
          accelerators.begin(), accelerators.end()
      )) {}
  };

  class it_string_table_entry
    : public ContainerIterator<PE_ResourcesManager_string_entry_t,
                               LIEF::PE::ResourcesManager::strings_table_t> {
    public:
    using container_t = LIEF::PE::ResourcesManager::strings_table_t;
    it_string_table_entry(const PE_ResourcesManager::lief_t& src) :
      ContainerIterator(src.string_table()) {}

    auto next() {
      return ContainerIterator::next();
    }

    auto size() const {
      return ContainerIterator::size();
    }
  };

  auto find_node_type(uint32_t type) const {
    return details::try_unique<PE_ResourceNode>(
        get().get_node_type(LIEF::PE::ResourcesManager::TYPE(type))
    );
  }

  auto get_types() const {
    auto values = make_unique_vector<uint32_t>();
    auto types = get().get_types();
    std::transform(types.begin(), types.end(), std::back_inserter(*values),
                   [](LIEF::PE::ResourcesManager::TYPE ty) {
                     return (uint32_t)ty;
                   });
    return values;
  }

  auto has_type(uint32_t type) const {
    return get().has_type(LIEF::PE::ResourcesManager::TYPE(type));
  }

  auto manifest() const {
    return to_unique_string(get().manifest());
  }

  auto set_manifest(const std::string& str) {
    get().manifest(str);
  }

  auto print_tree() const {
    return to_unique_string(get().print());
  }

  auto print_tree_with_depth(uint32_t depth) const {
    return to_unique_string(get().print(depth));
  }

  auto html() const {
    return make_unique_vector<std::string>(get().html());
  }

  auto icons() const {
    return std::make_unique<it_icons>(get());
  }

  auto version() const {
    return std::make_unique<it_version>(get());
  }

  auto accelerator() const {
    return std::make_unique<it_accelerator>(get());
  }

  auto string_table() const {
    return std::make_unique<it_string_table_entry>(get());
  }
};

using PE_ResourcesManager_it_icons = PE_ResourcesManager::it_icons;
using PE_ResourcesManager_it_version = PE_ResourcesManager::it_version;
using PE_ResourcesManager_it_accelerator = PE_ResourcesManager::it_accelerator;
using PE_ResourcesManager_it_string_table_entry =
    PE_ResourcesManager::it_string_table_entry;
