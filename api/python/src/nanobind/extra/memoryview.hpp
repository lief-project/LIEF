#ifndef PY_LIEF_MEMORY_VIEW_H
#define PY_LIEF_MEMORY_VIEW_H

#include <nanobind/nanobind.h>

NAMESPACE_BEGIN(NB_NAMESPACE)

namespace extra {
namespace details {

/* Exports, through the buffer protocol, memory that belongs to a Python object.
 * A memoryview of this exporter and the views derived from it (slices, casts)
 * all hold a reference to the exporter, which keeps the owner alive.
 */
struct owned_memory {
  PyObject base;
  PyObject* owner;
  void* data;
  Py_ssize_t size;
  int readonly;

  static int get_buffer(PyObject* self, Py_buffer* view, int flags) {
    const auto* memory = reinterpret_cast<const owned_memory*>(self);
    return PyBuffer_FillInfo(view, self, memory->data, memory->size,
                             memory->readonly, flags);
  }

  static void dealloc(PyObject* self) {
    PyTypeObject* type = Py_TYPE(self);
    Py_XDECREF(reinterpret_cast<owned_memory*>(self)->owner);
    reinterpret_cast<freefunc>(PyType_GetSlot(type, Py_tp_free))(self);
    Py_DECREF(type);
  }

  static PyTypeObject* type() {
    static PyType_Slot slots[] = {
        {Py_bf_getbuffer, reinterpret_cast<void*>(get_buffer)},
        {Py_tp_dealloc, reinterpret_cast<void*>(dealloc)},
        {0, nullptr},
    };
    static PyType_Spec spec = {
        "lief._lief.owned_memory",
        sizeof(owned_memory),
        0,
        Py_TPFLAGS_DEFAULT | Py_TPFLAGS_DISALLOW_INSTANTIATION,
        slots,
    };
    static PyObject* type = PyType_FromSpec(&spec);
    return reinterpret_cast<PyTypeObject*>(type);
  }

  /// New memoryview, or nullptr with a Python error set
  static PyObject* view(void* data, Py_ssize_t size, bool readonly,
                        PyObject* owner) noexcept {
    PyTypeObject* exporter_type = type();
    if (exporter_type == nullptr) {
      return nullptr;
    }
    PyObject* exporter = PyType_GenericAlloc(exporter_type, 0);
    if (exporter == nullptr) {
      return nullptr;
    }
    auto* memory = reinterpret_cast<owned_memory*>(exporter);
    Py_INCREF(owner);
    memory->owner = owner;
    memory->data = data;
    memory->size = size;
    memory->readonly = readonly ? 1 : 0;

    PyObject* memory_view = PyMemoryView_FromObject(exporter);
    Py_DECREF(exporter);
    return memory_view;
  }
};

}

/* the memoryview wrapper class has been introduced in nanobind with the commit
 * 7206bc2 but it misses important helpers like data().
 *
 * Tracked by the discussion: https://github.com/wjakob/nanobind/discussions/233
 * PR: https://github.com/wjakob/nanobind/pull/1291
 */
class memoryview : public object {
  using ssize_t = Py_ssize_t;

  public:
  NB_OBJECT(memoryview, object, "memoryview", PyMemoryView_Check)

  memoryview(const object& o) :
    object(check_(o) ? o.inc_ref().ptr() : PyMemoryView_FromObject(o.ptr()),
           detail::steal_t{}) {
    if (!m_ptr) {
      detail::raise_python_error();
    }
  }

  memoryview(object&& o) :
    object(check_(o) ? o.release().ptr() : PyMemoryView_FromObject(o.ptr()),
           detail::steal_t{}) {

    if (!m_ptr) {
      detail::raise_python_error();
    }
  }

  static memoryview from_memory(void* mem, ssize_t size, bool readonly = false) {
    PyObject* ptr = PyMemoryView_FromMemory(reinterpret_cast<char*>(mem), size,
                                            (readonly) ? PyBUF_READ : PyBUF_WRITE);
    if (!ptr) {
      detail::raise_python_error();
    }
    return memoryview(object(ptr, detail::steal_t{}));
  }

  static memoryview from_memory(const void* mem, ssize_t size) {
    return memoryview::from_memory(const_cast<void*>(mem), size, true);
  }

  const uint8_t* data() const {
#if defined(Py_LIMITED_API)
    Py_buffer view;
    if (PyObject_GetBuffer(ptr(), &view, PyBUF_SIMPLE) != 0) {
      detail::raise_python_error();
    }

    auto* buf_ptr = static_cast<const uint8_t*>(view.buf);

    PyBuffer_Release(&view);
    return buf_ptr;
#else
    return (const uint8_t*)PyMemoryView_GET_BUFFER(this->ptr())->buf;
#endif
  }

  size_t size() const {
#if defined(Py_LIMITED_API)
    Py_buffer view;
    if (PyObject_GetBuffer(ptr(), &view, PyBUF_SIMPLE) != 0) {
      detail::raise_python_error();
    }

    size_t len = static_cast<size_t>(view.len);

    PyBuffer_Release(&view);
    return len;
#else
    return PyMemoryView_GET_BUFFER(ptr())->len;
#endif
  }
};

}

NAMESPACE_END(NB_NAMESPACE)

#endif
