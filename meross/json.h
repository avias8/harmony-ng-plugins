/* Minimal in-place JSON helpers scoped to an object's own keys. Needs plugin.h. */
#ifndef MEROSS_JSON_H
#define MEROSS_JSON_H

#include <ctype.h>

static const char *mr_skip(const char *p) {
    int depth = 0;
    for (; *p; p++) {
        if (*p == '"') {
            for (p++; *p && *p != '"'; p++)
                if (*p == '\\' && p[1]) p++;
            if (!*p) return p;
        } else if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            if (depth == 0) return p;
            depth--;
        } else if (depth == 0 && *p == ',') {
            return p;
        } else {
            continue;
        }
        if (depth == 0) return p + 1;
    }
    return p;
}

static const char *mr_space(const char *p) {
    while (*p == ' ' || *p == ',' || *p == ':' || *p == '\n' || *p == '\r' || *p == '\t') p++;
    return p;
}

/* Value of an object's own key; NULL when missing or JSON null. */
static const char *mr_val(const char *obj, const char *key) {
    if (!obj) return NULL;
    obj = mr_space(obj);
    if (*obj != '{') return NULL;
    size_t kl = strlen(key);
    for (const char *p = mr_space(obj + 1); *p == '"';) {
        const char *end = mr_skip(p), *v = mr_space(end);
        if ((size_t)(end - p) == kl + 2 && memcmp(p + 1, key, kl) == 0)
            return strncmp(v, "null", 4) == 0 ? NULL : v;
        p = mr_space(mr_skip(v));
    }
    return NULL;
}

/* Copy a string/scalar value into out (empty if missing, object/array, or truncated). */
static void mr_str(const char *obj, const char *key, char *out, size_t sz) {
    char one[1024];
    const char *v = mr_val(obj, key);
    if (!sz) return;
    out[0] = '\0';
    if (!v || *v == '{' || *v == '[') return;
    size_t n = (size_t)(mr_skip(v) - v);
    if (n >= sizeof(one) - 5) return;
    snprintf(one, sizeof(one), "\"x\":%.*s", (int)n, v);
    plg_json_str(one, "x", out, sz);
}

/* Copy a display name, clipping cleanly at sz - 1 bytes. */
static void mr_text(const char *obj, const char *key, char *out, size_t sz) {
    char one[1024];
    const char *v = mr_val(obj, key);
    if (!sz) return;
    out[0] = '\0';
    if (!v || *v != '"') return;
    size_t n = (size_t)(mr_skip(v) - v);
    if (n > sizeof(one) - 5) n = sizeof(one) - 5;
    snprintf(one, sizeof(one), "\"x\":%.*s", (int)n, v);
    plg_json_str(one, "x", out, sz);
}

static long mr_num(const char *obj, const char *key, long dflt) {
    const char *v = mr_val(obj, key);
    if (!v || (*v != '-' && !isdigit((unsigned char)*v))) return dflt;
    double d = strtod(v, NULL);
    if (d >= 2147483647.0) return 2147483647L;
    if (d <= -2147483647.0) return -2147483647L;
    return (long)d;
}

static int mr_num_ok(const char *obj, const char *key, double *out) {
    const char *v = mr_val(obj, key);
    if (!v || (*v != '-' && !isdigit((unsigned char)*v))) return 0;
    char *end = NULL;
    double d = strtod(v, &end);
    if (end == v || d != d) return 0;
    if (out) *out = d;
    return 1;
}

/* Iterate items of a JSON array: pass NULL for the first item, then the previous item. */
static const char *mr_item(const char *arr, const char *prev) {
    if (!arr || *arr != '[') return NULL;
    const char *p = mr_space(prev ? mr_skip(prev) : arr + 1);
    return *p && *p != ']' && *p != '}' ? p : NULL;
}

#endif
