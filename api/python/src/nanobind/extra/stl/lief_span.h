#pragma once

#include <nanobind/nanobind.h>
#include <nanobind/stl/detail/nb_list.h>

#include "LIEF/span.hpp"
#include "nanobind/extra/memoryview.hpp"

NAMESPACE_BEGIN(NB_NAMESPACE)
NAMESPACE_BEGIN(detail)

template<class T>
inline constexpr bool is_memoryview_element_v =
    std::is_same_v<uint8_t, std::remove_const_t<T>> ||
    std::is_same_v<char, std::remove_const_t<T>>;

template<class T>
struct type_caster<LIEF::span<T>, enable_if_t<is_memoryview_element_v<T>>> {
  static constexpr auto IsRO = std::is_const_v<T>;

  NB_TYPE_CASTER(LIEF::span<T>, const_name("memoryview"));

  bool from_python(handle /*src*/, uint32_t, cleanup_list*) noexcept {
    return false;
  }

  // The view returned by a method keeps the object it comes from alive
  static handle from_cpp(LIEF::span<T> val, rv_policy,
                         cleanup_list* cleanup) noexcept {
    static const uint8_t empty = 0;
    void* mem = (void*)val.data();
    if (val.empty()) {
      mem = (void*)&empty;
    }

    if (cleanup != nullptr && cleanup->self() != nullptr) {
      return extra::details::owned_memory::view(mem, val.size(), IsRO,
                                                cleanup->self());
    }

    return PyMemoryView_FromMemory(reinterpret_cast<char*>(mem), val.size(),
                                   IsRO ? PyBUF_READ : PyBUF_WRITE);
  }
};

/// Other spans are returned as a list of their elements
template<class T>
struct type_caster<LIEF::span<T>, enable_if_t<!is_memoryview_element_v<T>>> {
  NB_TYPE_CASTER(LIEF::span<T>,
                 const_name("list[") + make_caster<T>::Name + const_name("]"));

  bool from_python(handle /*src*/, uint32_t, cleanup_list*) noexcept {
    return false;
  }

  static handle from_cpp(LIEF::span<T> val, rv_policy policy,
                         cleanup_list* cleanup) noexcept {
    return list_caster<LIEF::span<T>, T>::from_cpp(val, policy, cleanup);
  }
};

NAMESPACE_END(detail)
NAMESPACE_END(NB_NAMESPACE)
