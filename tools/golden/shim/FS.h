// Minimal in-memory Arduino FS shim (RP2040 flavour) for building
// RegionMap on a host.
#pragma once
#include <stdint.h>
#include <string.h>
#include <map>
#include <string>
#include <vector>

namespace fs {

class File {
  std::vector<uint8_t>* _data = nullptr;
  size_t _pos = 0;

public:
  File() {}
  explicit File(std::vector<uint8_t>* d) : _data(d) {}
  explicit operator bool() const { return _data != nullptr; }
  int read(uint8_t* buf, size_t len) {
    size_t n = _data->size() - _pos;
    if (n > len) n = len;
    memcpy(buf, _data->data() + _pos, n);
    _pos += n;
    return (int)n;
  }
  size_t write(const uint8_t* buf, size_t len) {
    _data->insert(_data->end(), buf, buf + len);
    return len;
  }
  void close() { _data = nullptr; }
};

class FS {
public:
  std::map<std::string, std::vector<uint8_t>> files;

  bool exists(const char* path) { return files.count(path) > 0; }
  bool remove(const char* path) { return files.erase(path) > 0; }
  bool mkdir(const char*) { return true; }
  File open(const char* path, const char* mode = "r") {
    if (mode[0] == 'w') {
      files[path].clear();
      return File(&files[path]);
    }
    auto it = files.find(path);
    return it == files.end() ? File() : File(&it->second);
  }
};

}  // namespace fs

using fs::File;
