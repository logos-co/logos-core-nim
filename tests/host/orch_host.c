/* A C host of the library's built-in orchestrator, for tests/test_host_orchestrator.nim
 * (RUNTIME §13; DECISIONS G954, G955). It includes only logos_runtime.h and links against
 * liblogos_runtime, as a phone app does; the orchestrator is the library's own, selected by the
 * configuration's builtin_orchestrator. Built by tests/support/hostbuild.nim as strict C11 with
 * warnings as errors.
 *
 *   orch_host <configuration file> <standard error file> run|register
 *
 * Standard error goes to its file before logos_runtime_create, as an app points it at its log.
 * Every result is one line on standard output, "<what> <code> <message>".
 *
 * Its own modules, each a C static binding it registers:
 * - idle_module (binding "idle"): its initialization returns LOGOS_OK;
 * - gated_module ("gated"): its initialization waits until the host opens the gate;
 * - failing_module ("failing"): its initialization fails with LOGOS_ERR_MODULE;
 * - stopper ("stopper"): keeps its Runtime Control binding, through which the host asks
 *   stop_module, as the module's own code would. A C host has no call surface of its own
 *   (RUNTIME l.3972).
 *
 * "run": create, register the four bindings, start; then one command per line of standard input:
 * - "stop <module> <instance>": stopper's stop_module, answered "stop <code>";
 * - "entered": waits up to 60 s for gated_module's initialization to begin, "entered <0|1>";
 * - "open": opens the gate, "open 0";
 * - "end", or the end of the input: request_shutdown, wait_for_shutdown, destroy, then exits 0.
 * A start that fails is also followed by the end.
 *
 * "register": create, then the host's own registration of binding lcn_orchestrator (with idle's
 * table), then destroy. */

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#include "logos_runtime.h"

static atomic_int gate_open, gate_entered, stopper_calls;
static _Atomic(const logos_runtime_control_binding_t *) stopper_rc;

static void pause_ms(int ms) {
#ifdef _WIN32
  Sleep((DWORD)ms);
#else
  struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
  nanosleep(&ts, NULL);
#endif
}

static logos_result_t ok_result(void) {
  logos_result_t r = {LOGOS_OK, NULL, NULL, 0};
  return r;
}

static logos_result_t module_context(logos_module_context_t **out_context) {
  *out_context = (logos_module_context_t *)calloc(1, 16);
  return ok_result();
}

/* idle_module */

static const char *idle_name(void) { return "idle_module"; }

static logos_result_t idle_init(const logos_module_init_input_t *input,
                                logos_module_context_t **out_context) {
  (void)input;
  return module_context(out_context);
}

static void idle_destroy(logos_module_context_t *module) { free(module); }

/* gated_module */

static const char *gated_name(void) { return "gated_module"; }

static logos_result_t gated_init(const logos_module_init_input_t *input,
                                 logos_module_context_t **out_context) {
  (void)input;
  atomic_store(&gate_entered, 1);
  while (!atomic_load(&gate_open)) pause_ms(1);
  return module_context(out_context);
}

static void gated_destroy(logos_module_context_t *module) { free(module); }

/* failing_module */

static const char *failing_name(void) { return "failing_module"; }

static logos_result_t failing_init(const logos_module_init_input_t *input,
                                   logos_module_context_t **out_context) {
  (void)input;
  (void)out_context;
  logos_result_t r = {LOGOS_ERR_MODULE, "failing_module fails by design", NULL, 0};
  return r;
}

static void failing_destroy(logos_module_context_t *module) { free(module); }

/* stopper */

static const char *stopper_name(void) { return "stopper"; }

static logos_result_t stopper_init(const logos_module_init_input_t *input,
                                   logos_module_context_t **out_context) {
  atomic_store(&stopper_rc, input->runtime_control);
  return module_context(out_context);
}

static void stopper_destroy(logos_module_context_t *module) {
  atomic_store(&stopper_rc, NULL);
  while (atomic_load(&stopper_calls) > 0) pause_ms(1);
  free(module);
}

/* One CBOR text string of fewer than 24 bytes. */
static size_t cbor_text(uint8_t *p, const char *s) {
  size_t n = strlen(s);
  p[0] = (uint8_t)(0x60u | n);
  memcpy(p + 1, s, n);
  return n + 1;
}

/* stop_module {"module": m, "instance": i}, in deterministic key order. */
static int stopper_stop(const char *module, const char *instance) {
  if (strlen(module) >= 24 || strlen(instance) >= 24) return -1;
  atomic_fetch_add(&stopper_calls, 1);
  const logos_runtime_control_binding_t *rc = atomic_load(&stopper_rc);
  int code = -1;
  if (rc != NULL) {
    uint8_t p[64];
    size_t n = 0;
    p[n++] = 0xA2;
    n += cbor_text(p + n, "module");
    n += cbor_text(p + n, module);
    n += cbor_text(p + n, "instance");
    n += cbor_text(p + n, instance);
    uint8_t *response = NULL;
    size_t response_len = 0;
    logos_result_t r = rc->vtable->call(rc, "stop_module", p, n, &response, &response_len);
    if (response != NULL) rc->vtable->release_response(rc, response, response_len);
    code = (int)r.code;
  }
  atomic_fetch_sub(&stopper_calls, 1);
  return code;
}

/* The host */

static void say(const char *what, logos_result_t r) {
  printf("%s %d %s\n", what, (int)r.code, r.message != NULL ? r.message : "");
  fflush(stdout);
}

static logos_result_t register_module(logos_runtime_t *runtime, const char *binding,
                                      const char *module,
                                      logos_runtime_symbol_address_t name,
                                      logos_runtime_symbol_address_t init,
                                      logos_runtime_symbol_address_t destroy) {
  char names[3][80];
  snprintf(names[0], sizeof names[0], "logos_%s_MODULE_name", module);
  snprintf(names[1], sizeof names[1], "logos_%s_MODULE_init", module);
  snprintf(names[2], sizeof names[2], "logos_%s_MODULE_destroy", module);
  logos_runtime_native_symbol_t symbols[3] = {
      {names[0], name}, {names[1], init}, {names[2], destroy}};
  logos_runtime_native_binding_t b = {LOGOS_RUNTIME_HOST_ABI_VERSION, sizeof b, binding,
                                      symbols, 3};
  return logos_runtime_register_binding(runtime, &b);
}

#define SYM(f) ((logos_runtime_symbol_address_t)(f))

static int register_all(logos_runtime_t *runtime) {
  logos_result_t r;
  r = register_module(runtime, "idle", "idle_module", SYM(idle_name), SYM(idle_init),
                      SYM(idle_destroy));
  if (r.code != LOGOS_OK) return say("register idle", r), 1;
  r = register_module(runtime, "gated", "gated_module", SYM(gated_name), SYM(gated_init),
                      SYM(gated_destroy));
  if (r.code != LOGOS_OK) return say("register gated", r), 1;
  r = register_module(runtime, "failing", "failing_module", SYM(failing_name),
                      SYM(failing_init), SYM(failing_destroy));
  if (r.code != LOGOS_OK) return say("register failing", r), 1;
  r = register_module(runtime, "stopper", "stopper", SYM(stopper_name), SYM(stopper_init),
                      SYM(stopper_destroy));
  if (r.code != LOGOS_OK) return say("register stopper", r), 1;
  return 0;
}

static void end(logos_runtime_t *runtime) {
  atomic_store(&gate_open, 1);
  say("request_shutdown", logos_runtime_request_shutdown(runtime));
  say("wait_for_shutdown", logos_runtime_wait_for_shutdown(runtime));
  say("destroy", logos_runtime_destroy(runtime));
}

static void serve(logos_runtime_t *runtime) {
  char line[256];
  while (fgets(line, sizeof line, stdin) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    char module[64], instance[64];
    if (sscanf(line, "stop %63s %63s", module, instance) == 2) {
      printf("stop %d\n", stopper_stop(module, instance));
    } else if (strcmp(line, "entered") == 0) {
      for (int i = 0; i < 60000 && !atomic_load(&gate_entered); i++) pause_ms(1);
      printf("entered %d\n", atomic_load(&gate_entered));
    } else if (strcmp(line, "open") == 0) {
      atomic_store(&gate_open, 1);
      printf("open 0\n");
    } else if (strcmp(line, "end") == 0) {
      break;
    } else {
      printf("unknown %s\n", line);
    }
    fflush(stdout);
  }
  end(runtime);
}

static uint8_t *read_file(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (f == NULL) return NULL;
  size_t cap = 1 << 16, n = 0;
  uint8_t *buf = malloc(cap);
  size_t got;
  while (buf != NULL && (got = fread(buf + n, 1, cap - n, f)) > 0) {
    n += got;
    if (n == cap) {
      uint8_t *more = realloc(buf, cap * 2);
      if (more == NULL) free(buf);
      buf = more;
      cap *= 2;
    }
  }
  fclose(f);
  *len = n;
  return buf;
}

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  size_t len = 0;
  uint8_t *bytes = read_file(argv[1], &len);
  if (bytes == NULL) return 2;
  /* Before create: where the library's diagnostics go (DECISIONS G955). */
  if (freopen(argv[2], "w", stderr) == NULL) return 2;

  logos_runtime_config_t config = {LOGOS_RUNTIME_HOST_ABI_VERSION, sizeof config,
                                   LCN_RUNTIME_CONFIG_FORMAT_APP_V1, bytes, len};
  logos_runtime_t *runtime = NULL;
  logos_result_t r = logos_runtime_create(&config, &runtime);
  say("create", r);
  free(bytes);
  if (r.code != LOGOS_OK) return 0;

  if (strcmp(argv[3], "register") == 0) {
    logos_runtime_symbol_address_t a = SYM(idle_name), b = SYM(idle_init),
                                   c = SYM(idle_destroy);
    say("register", register_module(runtime, "lcn_orchestrator", "lcn_orchestrator", a, b, c));
    say("destroy", logos_runtime_destroy(runtime));
    return 0;
  }
  if (strcmp(argv[3], "run") != 0) return 2;
  if (register_all(runtime) != 0) return 1;
  r = logos_runtime_start(runtime);
  say("start", r);
  if (r.code != LOGOS_OK) {
    end(runtime);
    return 0;
  }
  serve(runtime);
  return 0;
}
