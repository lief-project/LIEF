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
#include "pyIOStream.hpp"
#include "LIEF/logging.hpp"

#include <algorithm>

static constexpr int PY_SEEK_SET = 0;
static constexpr int PY_SEEK_END = 2;

namespace LIEF::py {
PyIOStream::PyIOStream(PyIOStream&& other) = default;
PyIOStream& PyIOStream::operator=(PyIOStream&& other) = default;

result<PyIOStream> PyIOStream::from_python(nb::object object) {
  const nb::module_ mod_io = nb::module_::import_("io");
  const nb::object IOBase = mod_io.attr("IOBase");

  if (!nb::isinstance(object, IOBase)) {
    logging::log(logging::Level::Err,
                 "The provided io object does not sub-class io.IOBase");
    return make_error_code(lief_errors::read_error);
  }

  if (!nb::hasattr(object, "read") && !nb::hasattr(object, "readinto")) {
    logging::log(logging::Level::Err,
                 "The provided io object does not implement read() or readinto()");
    return make_error_code(lief_errors::read_error);
  }

  auto seek = object.attr("seek");
  seek(0, PY_SEEK_SET);
  seek(0, PY_SEEK_END);
  const auto size = nb::cast<size_t>(object.attr("tell")());

  if (size == 0) {
    return PyIOStream(std::move(object), {});
  }

  std::vector<uint8_t> data;
  data.resize(size);

  seek(0, PY_SEEK_SET);
  if (nb::hasattr(object, "readinto")) {
    nb::bytearray python_owned_buffer(data.data(), size);
    object.attr("readinto")(python_owned_buffer);
    std::copy_n(static_cast<const uint8_t*>(python_owned_buffer.data()),
                std::min(size, python_owned_buffer.size()), data.data());

  } else if (nb::hasattr(object, "read")) {
    auto content = nb::cast<nb::bytes>(object.attr("read")(size));
    std::copy_n(static_cast<const uint8_t*>(content.data()),
                std::min(size, content.size()), data.data());
  }

  return PyIOStream(std::move(object), std::move(data));
}

PyIOStream::PyIOStream(nb::object io, std::vector<uint8_t> data) :
  VectorStream(std::move(data)),
  io_{std::move(io)} {}


PyIOStream::~PyIOStream() = default;
}
