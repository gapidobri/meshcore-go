// Minimal Arduino Stream shim for building MeshCore on a host. The default
// stream writes to stdout; subclasses override write(uint8_t).
#pragma once
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

class Stream {
public:
  virtual ~Stream() {}
  virtual size_t write(uint8_t c) { return fputc(c, stdout) == EOF ? 0 : 1; }
  virtual size_t write(const uint8_t* buf, size_t len) {
    size_t n = 0;
    while (n < len && write(buf[n])) n++;
    return n;
  }
  virtual int available() { return 0; }
  virtual int read() { return -1; }
  virtual int peek() { return -1; }
  virtual void flush() {}

  size_t print(char c) { return write((uint8_t)c); }
  size_t print(const char* s) {
    size_t n = 0;
    while (*s) n += write((uint8_t)*s++);
    return n;
  }
  size_t println() { return print('\n'); }
  size_t printf(const char* f, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, f);
    vsnprintf(buf, sizeof(buf), f, ap);
    va_end(ap);
    return print(buf);
  }
  size_t readBytes(uint8_t* buf, size_t len) { (void)buf; (void)len; return 0; }
};
