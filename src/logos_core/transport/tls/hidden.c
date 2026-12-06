/* BoringSSL's three allocator hooks, closed in this library's own link
 * (DECISIONS G125 (b), G923, G934, G939). On ELF, BoringSSL's crypto/mem.cc
 * declares them weak: left alone, each stays an undefined dynamic symbol,
 * which another library in the same process could define and so capture this
 * library's allocator.
 *
 * Here the same three names are declared weak and hidden. The linker merges a
 * symbol's visibility to the most constraining one, so each hook becomes a
 * hidden undefined weak symbol, which a shared library resolves to 0 when it is
 * linked: nothing dynamic, nothing another library can bind. The array only
 * makes the compiler emit the three symbols.
 *
 * Linked on every ELF target (Android and Linux), never on Mach-O, where
 * mem.cc declares no such symbols. */
#include <stddef.h>
extern void *OPENSSL_memory_alloc(size_t) __attribute__((weak, visibility("hidden")));
extern void OPENSSL_memory_free(void *) __attribute__((weak, visibility("hidden")));
extern size_t OPENSSL_memory_get_size(void *) __attribute__((weak, visibility("hidden")));
__attribute__((used)) static void *const lcn_closed_hooks[] = {
    (void *)OPENSSL_memory_alloc, (void *)OPENSSL_memory_free, (void *)OPENSSL_memory_get_size};
