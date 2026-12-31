/* Minimal in-place JSON helpers scoped to an object's own keys. Needs plugin.h. */
#ifndef SWITCHBOT_JSON_H
#define SWITCHBOT_JSON_H

#include <ctype.h>

static const char *sb_skip(const char *p) {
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

static const char *sb_space(const char *p) {
    while (*p == ' ' || *p == ',' || *p == ':' || *p == '\n' || *p == '\r' || *p == '\t') p++;
    return p;
}

/* Value of an object's own key; NULL when missing or JSON null. */
static const char *sb_val(const char *obj, const char *key) {
    if (!obj) return NULL;
    obj = sb_space(obj);
    if (*obj != '{') return NULL;
    size_t kl = strlen(key);
    for (const char *p = sb_space(obj + 1); *p == '"';) {
        const char *end = sb_skip(p), *v = sb_space(end);
        if ((size_t)(end - p) == kl + 2 && memcmp(p + 1, key, kl) == 0)
            return strncmp(v, "null", 4) == 0 ? NULL : v;
        p = sb_space(sb_skip(v));
    }
    return NULL;
}

/* Copy a string/scalar value into out (empty if missing, object/array, or truncated). */
static void sb_str(const char *obj, const char *key, char *out, size_t sz) {
    char one[1024];
    const char *v = sb_val(obj, key);
    if (!sz) return;
    out[0] = '\0';
    if (!v || *v == '{' || *v == '[') return;
    size_t n = (size_t)(sb_skip(v) - v);
    if (n >= sizeof(one) - 5) return;
    snprintf(one, sizeof(one), "\"x\":%.*s", (int)n, v);
    plg_json_str(one, "x", out, sz);
}

/* Copy a display name, clipping cleanly at sz - 1 bytes. */
static void sb_text(const char *obj, const char *key, char *out, size_t sz) {
    char one[1024];
    const char *v = sb_val(obj, key);
    if (!sz) return;
    out[0] = '\0';
    if (!v || *v != '"') return;
    size_t n = (size_t)(sb_skip(v) - v);
    if (n > sizeof(one) - 5) n = sizeof(one) - 5;
    snprintf(one, sizeof(one), "\"x\":%.*s", (int)n, v);
    plg_json_str(one, "x", out, sz);
}

static long sb_num(const char *obj, const char *key, long dflt) {
    const char *v = sb_val(obj, key);
    if (!v || (*v != '-' && !isdigit((unsigned char)*v))) return dflt;
    double d = strtod(v, NULL);
    if (d >= 2147483647.0) return 2147483647L;
    if (d <= -2147483647.0) return -2147483647L;
    return (long)d;
}

static int sb_num_ok(const char *obj, const char *key, double *out) {
    const char *v = sb_val(obj, key);
    if (!v || (*v != '-' && !isdigit((unsigned char)*v))) return 0;
    char *end = NULL;
    double d = strtod(v, &end);
    if (end == v || d != d) return 0;
    if (out) *out = d;
    return 1;
}

static int sb_bool(const char *obj, const char *key, int dflt) {
    const char *v = sb_val(obj, key);
    if (!v) return dflt;
    if (strncmp(v, "true", 4) == 0 || *v == '1') return 1;
    if (strncmp(v, "false", 5) == 0 || *v == '0') return 0;
    return dflt;
}

/* Iterate items of a JSON array: pass NULL for the first item, then the previous item. */
static const char *sb_item(const char *arr, const char *prev) {
    if (!arr || *arr != '[') return NULL;
    const char *p = sb_space(prev ? sb_skip(prev) : arr + 1);
    return *p && *p != ']' && *p != '}' ? p : NULL;
}

#endif
