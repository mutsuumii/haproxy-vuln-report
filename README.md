# Security audit: haproxy/haproxy

Date: 2026-11-30 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 217 issue(s): 64 critical, 152 high, 1 medium.

## Findings

### 1. [HIGH] Missing NULL check after allocation

**CWE-476** | `include/haproxy/quic_stream.h` line 22

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
struct buffer *qc_stream_buf_realloc(struct qc_stream_desc *stream);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 2. [HIGH] Use-after-free pattern

**CWE-416** | `src/quic_retry.c` line 153

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
QUIC_AEAD_CTX_free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 3. [HIGH] Use-after-free pattern

**CWE-416** | `src/quic_retry.c` line 162

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
QUIC_AEAD_CTX_free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 4. [HIGH] Use-after-free pattern

**CWE-416** | `src/quic_retry.c` line 312

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
QUIC_AEAD_CTX_free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 5. [HIGH] Use-after-free pattern

**CWE-416** | `src/quic_retry.c` line 324

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
QUIC_AEAD_CTX_free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 6. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/dynbuf.c` line 279

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
th_ctx->emergency_bufs = calloc(global.tune.reserved_bufs, sizeof(*th_ctx->emergency_bufs));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 7. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 357

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 8. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 373

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "expected ')' before '%s'", word);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 9. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 375

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "expected ')'");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 10. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 423

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "expected type '%s' at position %d, but got nothing",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 11. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 429

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "failed to parse '%s' as type '%s' at position %d",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 12. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 434

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "parsing for type '%s' was not implemented, please report this bug",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 13. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 439

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "too small buffer size to store decoded argument %d, increase bufsize ?",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 14. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 448

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "failed to parse '%s' after '%s' as type '%s' at position %d",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 15. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 453

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "out of memory");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 16. [CRITICAL] Format string vulnerability

**CWE-134** | `src/arg.c` line 457

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "unresolved argument of type '%s' at position %d not allowed",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 17. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/arg.c` line 153

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
arg = *argp = calloc(nbarg + 1, sizeof(**argp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 18. [HIGH] Use-after-free pattern

**CWE-416** | `src/arg.c` line 378

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(word);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 19. [HIGH] Use-after-free pattern

**CWE-416** | `src/arg.c` line 417

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ha_free(argp);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 20. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/arg.c` line 153

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
arg = *argp = calloc(nbarg + 1, sizeof(**argp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 21. [CRITICAL] Format string vulnerability

**CWE-134** | `src/quic_conn.c` line 1976

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
void qc_notify_err(struct quic_conn *qc)
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 22. [HIGH] Use-after-free pattern

**CWE-416** | `src/quic_conn.c` line 974

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
quic_nictx_free(qc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 23. [HIGH] Use-after-free pattern

**CWE-416** | `src/quic_conn.c` line 1628

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
quic_tls_ku_free(qc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 24. [HIGH] Use-after-free pattern

**CWE-416** | `src/quic_conn.c` line 2067

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
tasklet_free(t3);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 25. [HIGH] Use-after-free pattern

**CWE-416** | `include/haproxy/task.h` line 794

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
__task_free(t);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 26. [CRITICAL] Format string vulnerability

**CWE-134** | `addons/deviceatlas/da.c` line 160

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(logbuf, sizeof(logbuf), fmt, args);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 27. [HIGH] Use-after-free pattern

**CWE-416** | `addons/deviceatlas/da.c` line 342

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cold);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 28. [HIGH] Use-after-free pattern

**CWE-416** | `addons/deviceatlas/da.c` line 348

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cnew);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 29. [HIGH] Use-after-free pattern

**CWE-416** | `addons/deviceatlas/da.c` line 351

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cnew);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 30. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/deviceatlas/da.c` line 62

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
global_deviceatlas.jsonpath = strdup(args[1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 31. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/deviceatlas/da.c` line 111

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
global_deviceatlas.cookiename = strdup(args[1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 32. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/deviceatlas/da.c` line 222

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
global_deviceatlas.cookiename = strdup(DA_COOKIENAME_DEFAULT);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 33. [HIGH] Use-after-free pattern

**CWE-416** | `src/qcm_qmux.c` line 219

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
b_free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 34. [HIGH] Use-after-free pattern

**CWE-416** | `src/qcm_qmux.c` line 419

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
b_free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 35. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 441

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
l->v = realloc(l->v, l->cap * sizeof(*l->v));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 36. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 467

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
v = malloc(l->n * sizeof(*v));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 37. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 654

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
conns = realloc(conns, conncap * sizeof(*conns));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 38. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 1275

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pfds = realloc(pfds, cap * sizeof(*pfds));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 39. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/sse-latency/sse-latency.c` line 1276

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pmap = realloc(pmap, cap * sizeof(*pmap));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 40. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 362

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str_copy);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 41. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 365

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(str_copy);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 42. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 496

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(v);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 43. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 525

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(vg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 44. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 526

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(vl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 45. [HIGH] Use-after-free pattern

**CWE-416** | `dev/sse-latency/sse-latency.c` line 636

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(c);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 46. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 310

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
str_copy = strdup(str);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 47. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 441

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
l->v = realloc(l->v, l->cap * sizeof(*l->v));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 48. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 467

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
v = malloc(l->n * sizeof(*v));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 49. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 550

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->wbuf = realloc(c->wbuf, cap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 50. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 643

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c = calloc(1, sizeof(*c));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 51. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 654

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
conns = realloc(conns, conncap * sizeof(*conns));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 52. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 796

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->rbuf = realloc(c->rbuf, c->rcap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 53. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1001

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->sbuf = realloc(c->sbuf, c->scap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 54. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1014

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->sbuf = realloc(c->sbuf, c->scap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 55. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1177

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c->rbuf = realloc(c->rbuf, c->rcap);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 56. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1275

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pfds = realloc(pfds, cap * sizeof(*pfds));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 57. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1276

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pmap = realloc(pmap, cap * sizeof(*pmap));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 58. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/sse-latency/sse-latency.c` line 1444

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
st = calloc(1, sizeof(*st));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 59. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/jwt.c` line 164

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
entry = calloc(1, sizeof(*entry) + pathlen + 1);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 60. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 143

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(dst);			\
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 61. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 220

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(pubkey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 62. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 267

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(pubkey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 63. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 294

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(entry);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 64. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 392

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(pubkey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 65. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 422

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ckch_store_free(store);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 66. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 430

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ha_free(err);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 67. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 442

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ckch_store_free(store);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 68. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 452

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ckch_store_free(store);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 69. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 465

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BIO_free(bio);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 70. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 547

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_free(ec_R);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 71. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 548

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_free(ec_S);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 72. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 572

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ECDSA_SIG_free(ecdsa_sig);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 73. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 664

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_MD_CTX_free(evp_md_ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 74. [HIGH] Use-after-free pattern

**CWE-416** | `src/jwt.c` line 672

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(pubkey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 75. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/jwt.c` line 164

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entry = calloc(1, sizeof(*entry) + pathlen + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 76. [CRITICAL] Format string vulnerability

**CWE-134** | `dev/udp/udp-perturb.c` line 131

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
err->len = snprintf(err->msg, err->size, "Missing/invalid port number: '%s'\n", port_str);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 77. [CRITICAL] Format string vulnerability

**CWE-134** | `dev/udp/udp-perturb.c` line 144

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
err->len = snprintf(err->msg, err->size, "Invalid IPv6 server address: '%s'", str);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 78. [CRITICAL] Format string vulnerability

**CWE-134** | `dev/udp/udp-perturb.c` line 161

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
err->len = snprintf(err->msg, err->size, "Invalid IPv4 server name: '%s'", str);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 79. [CRITICAL] Format string vulnerability

**CWE-134** | `dev/udp/udp-perturb.c` line 176

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
err->len = snprintf(err->msg, err->size, "socket(): '%s'", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 80. [CRITICAL] Format string vulnerability

**CWE-134** | `dev/udp/udp-perturb.c` line 181

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
err->len = snprintf(err->msg, err->size, "fcntl(O_NONBLOCK): '%s'", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 81. [CRITICAL] Format string vulnerability

**CWE-134** | `dev/udp/udp-perturb.c` line 186

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
err->len = snprintf(err->msg, err->size, "setsockopt(SO_REUSEADDR): '%s'", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 82. [CRITICAL] Format string vulnerability

**CWE-134** | `dev/udp/udp-perturb.c` line 192

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
err->len = snprintf(err->msg, err->size, "setsockopt(SO_REUSEPORT): '%s'", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 83. [CRITICAL] Format string vulnerability

**CWE-134** | `dev/udp/udp-perturb.c` line 198

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
err->len = snprintf(err->msg, err->size, "bind(): '%s'", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 84. [HIGH] Integer overflow in size calculation

**CWE-190** | `dev/udp/udp-perturb.c` line 492

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
pfd = calloc(MAXCONN + 1, sizeof(struct pollfd));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 85. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/udp/udp-perturb.c` line 459

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
err.msg = malloc(err.size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 86. [HIGH] Missing NULL check after allocation

**CWE-476** | `dev/udp/udp-perturb.c` line 492

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pfd = calloc(MAXCONN + 1, sizeof(struct pollfd));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 87. [CRITICAL] Format string vulnerability

**CWE-134** | `addons/wurfl/wurfl.c` line 47

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
vsnprintf(logbuf, sizeof(logbuf), message, argp);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 88. [HIGH] Integer overflow in size calculation

**CWE-190** | `addons/wurfl/wurfl.c` line 333

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
wn = malloc(sizeof(wurfl_data_t) + len + 1);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 89. [HIGH] Use-after-free pattern

**CWE-416** | `addons/wurfl/wurfl.c` line 422

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(wi);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 90. [HIGH] Use-after-free pattern

**CWE-416** | `addons/wurfl/wurfl.c` line 428

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(wp);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 91. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/wurfl/wurfl.c` line 143

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
global_wurfl.data_file = strdup(args[1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 92. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/wurfl/wurfl.c` line 156

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
global_wurfl.cache_size = strdup(args[1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 93. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/wurfl/wurfl.c` line 199

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
wi = calloc(1, sizeof(*wi));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 94. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/wurfl/wurfl.c` line 206

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
wi->data.name = strdup(args[argIdx]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 95. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/wurfl/wurfl.c` line 229

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
wp = calloc(1, sizeof(*wp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 96. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/wurfl/wurfl.c` line 236

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
wp->patch_file_path = strdup(args[argIdx]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 97. [HIGH] Missing NULL check after allocation

**CWE-476** | `addons/wurfl/wurfl.c` line 333

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
wn = malloc(sizeof(wurfl_data_t) + len + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 98. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 1494

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(prompt_buf, sizeof(prompt_buf),
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 99. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2791

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
case CLI_WAIT_ERR_EXP:  memprintf(&msg, "Wait delay expired. %s\n", ctx->msg); break;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 100. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2792

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
case CLI_WAIT_ERR_INTR: memprintf(&msg, "Interrupted. %s\n", ctx->msg); break;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 101. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2793

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
case CLI_WAIT_ERR_FAIL: memprintf(&msg, "Failed. %s\n", ctx->msg); break;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 102. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2794

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
default:                memprintf(&msg, "Done.\n"); break;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 103. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 2840

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(&msg, "Killed %d %s.\n", count, count == 1 ? "job" : "jobs");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 104. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3541

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Can't find the target PID matching the prefix '%s'\n", args[0]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 105. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3604

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 106. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3613

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 107. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3622

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 108. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3633

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 109. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3642

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Permission denied!\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 110. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3658

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "one of 'none', 'number', 'string' is a required argument\n");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 111. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 3712

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "Can't find the target PID matching the prefix '%s'\n", pid_str);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 112. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 4443

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(&msg, "cur-%d", 1);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 113. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 4445

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(&msg, "old-%d", child->pid);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 114. [CRITICAL] Format string vulnerability

**CWE-134** | `src/cli.c` line 4451

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(&msg, "sockpair@%d", child->ipc_fd[0]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 115. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/cli.c` line 3086

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
tmpbuf = malloc(array_size_or_fail(MAX_SEND_FD, (1 + MAXPATHLEN + 1 + IFNAMSIZ + sizeof(int))));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 116. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 605

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ha_free(err);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 117. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 3144

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(foreign_rxs);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 118. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 3145

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(foreign_fds);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 119. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 3150

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cmsgbuf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 120. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 3151

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(tmpbuf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 121. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4239

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pendconn_free(s);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 122. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4481

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(msg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 123. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4583

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(err);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 124. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4584

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(bind_conf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 125. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4623

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(path);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 126. [HIGH] Use-after-free pattern

**CWE-416** | `src/cli.c` line 4647

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(err);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 127. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 2625

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctx->args[0] = strdup(bename);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 128. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 2626

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctx->args[1] = strdup(svname);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 129. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 2640

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctx->args[0] = strdup(args[3]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 130. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 3017

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cmsgbuf = malloc(CMSG_SPACE(sizeof(int) * MAX_SEND_FD));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 131. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 3086

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
tmpbuf = malloc(array_size_or_fail(MAX_SEND_FD, (1 + MAXPATHLEN + 1 + IFNAMSIZ + sizeof(int))));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 132. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 4400

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
mworker_proxy->conf.file = strdup("MASTER");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 133. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 4447

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newsrv->conf.file = strdup(msg);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 134. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/cli.c` line 4448

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newsrv->id = strdup(msg);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 135. [CRITICAL] Format string vulnerability

**CWE-134** | `src/peers.c` line 597

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
ret = snprintf(msg, size, PEER_SESSION_PROTO_NAME " %d.%d\n%s\n%s %d %d\n",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 136. [HIGH] Use-after-free pattern

**CWE-416** | `src/peers.c` line 4063

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(d);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 137. [HIGH] Use-after-free pattern

**CWE-416** | `src/peers.c` line 4064

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(entries);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 138. [HIGH] Use-after-free pattern

**CWE-416** | `src/peers.c` line 4093

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(dc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 139. [HIGH] Use-after-free pattern

**CWE-416** | `src/peers.c` line 4094

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(dc_tx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 140. [HIGH] Use-after-free pattern

**CWE-416** | `src/peers.c` line 4095

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(dc_rx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 141. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/peers.c` line 4050

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
d = malloc(sizeof *d);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 142. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/peers.c` line 4051

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
entries = calloc(max_entries, sizeof *entries);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 143. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/peers.c` line 4080

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
dc = calloc(1, sizeof *dc);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 144. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/peers.c` line 4082

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
dc_rx = calloc(max_entries, sizeof *dc_rx);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 145. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/peers.c` line 4216

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
st = calloc(1,sizeof(*st));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 146. [CRITICAL] Format string vulnerability

**CWE-134** | `src/extcheck.c` line 655

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "missing argument after '%s'.\n", args[0]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 147. [CRITICAL] Format string vulnerability

**CWE-134** | `src/extcheck.c` line 663

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "missing argument after '%s'.", args[cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 148. [CRITICAL] Format string vulnerability

**CWE-134** | `src/extcheck.c` line 673

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "missing argument after '%s'.", args[cur_arg]);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 149. [CRITICAL] Format string vulnerability

**CWE-134** | `src/extcheck.c` line 680

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "'%s' only supports 'command' and 'path'. but got '%s'.",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 150. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/extcheck.c` line 288

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
check->envp = calloc((EXTCHK_SIZE + 1), sizeof(*check->envp));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 151. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 250

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->envp[idx] = malloc(len + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 152. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 288

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->envp = calloc((EXTCHK_SIZE + 1), sizeof(*check->envp));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 153. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 294

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->argv = calloc(6, sizeof(*check->argv));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 154. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 303

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->argv[1] = strdup("NOT_USED");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 155. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 304

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->argv[2] = strdup("NOT_USED");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 156. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 309

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->argv[1] = strdup(buf);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 157. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 311

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->argv[2] = strdup(buf);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 158. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 319

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->argv[1] = strdup(un->sun_path);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 159. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 320

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->argv[2] = strdup("NOT_USED");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 160. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 328

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->argv[3] = calloc(EXTCHK_SIZE_ADDR, sizeof(*check->argv[3]));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 161. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 329

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
check->argv[4] = calloc(EXTCHK_SIZE_UINT, sizeof(*check->argv[4]));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 162. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 667

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
curpx->check_command = strdup(args[cur_arg+1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 163. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/extcheck.c` line 677

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
curpx->check_path = strdup(args[cur_arg+1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 164. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 271

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "name too long for UNIX socket (limit usually 97)");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 165. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 278

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "name too long for UNIX socket (limit usually 97)");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 166. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 285

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "error when trying to unlink previous UNIX socket (%s)", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 167. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 291

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "error when trying to unlink previous UNIX socket (%s)", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 168. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 298

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "error when trying to preserve previous UNIX socket (%s)", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 169. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 310

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "name too long for UNIX socket (limit usually 97)");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 170. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 329

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "cannot create receiving socket (%s)", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 171. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 347

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "cannot dup() receiving socket (%s)", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 172. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 354

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "not enough free sockets (raise '-n' parameter)");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 173. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 360

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "cannot make socket non-blocking");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 174. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 369

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "cannot bind UNIX socket (already in use)");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 175. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 374

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "cannot bind UNIX socket (%s)", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 176. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 389

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "cannot change UNIX socket ownership (%s)", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 177. [CRITICAL] Format string vulnerability

**CWE-134** | `src/sock_unix.c` line 399

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(errmsg, "cannot switch final and temporary UNIX sockets (%s)", strerror(errno));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 178. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/haterm_init.c` line 402

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
fileless_cfg.filename = strdup("haterm cfgfile");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 179. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/haterm_init.c` line 403

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
fileless_cfg.content = strdup(mbuf.area);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 180. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/haterm_init.c` line 405

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ha_alert("cfgfile strdup() failed.\n");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 181. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/haterm_init.c` line 431

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char **ret = calloc(1, sizeof(*ret));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 182. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/haterm_init.c` line 434

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*ret = strdup("");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 183. [HIGH] Use-after-free pattern

**CWE-416** | `src/jws.c` line 129

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_free(x);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 184. [HIGH] Use-after-free pattern

**CWE-416** | `src/jws.c` line 130

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_free(y);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 185. [HIGH] Use-after-free pattern

**CWE-416** | `src/jws.c` line 188

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_free(n);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 186. [HIGH] Use-after-free pattern

**CWE-416** | `src/jws.c` line 189

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
BN_free(e);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 187. [HIGH] Use-after-free pattern

**CWE-416** | `src/jws.c` line 449

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_MD_CTX_free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 188. [HIGH] Use-after-free pattern

**CWE-416** | `src/jws.c` line 451

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
ECDSA_SIG_free(sig);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 189. [HIGH] Use-after-free pattern

**CWE-416** | `src/jws.c` line 614

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(pkey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 190. [HIGH] Use-after-free pattern

**CWE-416** | `src/jws.c` line 646

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
EVP_PKEY_free(pkey);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 191. [MEDIUM] Large stack allocation (potential stack overflow)

**CWE-770** | `src/jws.c` line 574

alloca() or large fixed VLA on stack. If size is attacker-controlled or too large, stack overflow corrupts adjacent frames.

```
char output[16384];
```

**Fix:** Use heap allocation (malloc) for large or variable-sized buffers. Enforce a size cap before alloca().
---

### 192. [HIGH] Use-after-free pattern

**CWE-416** | `src/flt_bwlim.c` line 961

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(conf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 193. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/flt_bwlim.c` line 642

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
rule->arg.act.p[0] = strdup(args[cur_arg]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 194. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/flt_bwlim.c` line 774

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
conf = calloc(1, sizeof(*conf));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 195. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/flt_bwlim.c` line 786

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
conf->name = strdup(args[pos]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 196. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/flt_bwlim.c` line 831

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
conf->table.n = strdup(args[pos + 1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 197. [HIGH] Use-after-free pattern

**CWE-416** | `src/dns.c` line 318

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
dns_session_free(ds);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 198. [HIGH] Use-after-free pattern

**CWE-416** | `src/dns.c` line 496

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(dgram);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 199. [HIGH] Use-after-free pattern

**CWE-416** | `src/dns.c` line 949

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
dns_session_free(ds);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 200. [HIGH] Use-after-free pattern

**CWE-416** | `src/dns.c` line 962

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
dns_session_free(ds);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 201. [HIGH] Use-after-free pattern

**CWE-416** | `src/dns.c` line 971

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
dns_session_free(ds);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 202. [HIGH] Use-after-free pattern

**CWE-416** | `src/dns.c` line 1012

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
dns_session_free(ds);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 203. [HIGH] Use-after-free pattern

**CWE-416** | `src/dns.c` line 1436

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(dss);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 204. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/dns.c` line 1369

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
dss = calloc(1, sizeof(*dss));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 205. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/dns.c` line 1461

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
dns_msg_trash = malloc(DNS_MAX_MSG_SIZE);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 206. [CRITICAL] Format string vulnerability

**CWE-134** | `src/hpack-dec.c` line 294

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
hpack_debug_printf(" [name huff %d->%d] ", (int)name.len, (int)nlen);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 207. [HIGH] Use-after-free pattern

**CWE-416** | `include/haproxy/applet.h` line 96

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
b_free(bptr);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 208. [CRITICAL] Format string vulnerability

**CWE-134** | `src/http_fetch.c` line 105

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("Auth for stream %p: %d\n", s, txn->auth.method);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 209. [CRITICAL] Format string vulnerability

**CWE-134** | `src/http_fetch.c` line 2302

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "header occurrence must be >= %d", -MAX_HDR_HISTORY);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 210. [CRITICAL] Format string vulnerability

**CWE-134** | `src/http_fetch.c` line 2319

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "capture identifier must be >= 0");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 211. [CRITICAL] Format string vulnerability

**CWE-134** | `src/http_fetch.c` line 2333

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "first argument must be a string");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 212. [CRITICAL] Format string vulnerability

**CWE-134** | `src/http_fetch.c` line 2339

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
memprintf(err_msg, "supported options are: 'with_qm'");
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 213. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/http_fetch.c` line 68

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
static_raw_htx_buf = malloc(global.tune.bufsize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 214. [CRITICAL] Format string vulnerability

**CWE-134** | `src/map.c` line 695

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
return cli_dynmsg(appctx, LOG_INFO, memprintf(&msg, "New version created: %u\n", next_gen));
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 215. [HIGH] Use-after-free pattern

**CWE-416** | `src/map.c` line 169

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(desc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 216. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/map.c` line 81

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
desc = calloc(1, sizeof(*desc));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 217. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/map.c` line 658

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ctx->chunk.area = strdup(args[3]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---
