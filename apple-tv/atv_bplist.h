/* Minimal Apple binary plist (bplist00) encoder/decoder for AirPlay 2 RTSP & DataStream.
 * Header-only, zero libm dependency. */
#ifndef ATV_BPLIST_H
#define ATV_BPLIST_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define ATV_BP_FN static __attribute__((unused))

/* Growable byte buffer shared by bplist, MRP protobuf, and AirPlay 2 HAP framing. */
typedef struct {
    uint8_t *p;
    size_t len, cap;
    int oom;
} atv_buf_t;

ATV_BP_FN int atv_buf_reserve(atv_buf_t *b, size_t extra) {
    if (b->oom) return -1;
    if (extra > (size_t)-1 - b->len) { b->oom = 1; return -1; }
    size_t need = b->len + extra;
    if (need <= b->cap) return 0;
    size_t nc = b->cap ? b->cap : 64;
    while (nc < need) {
        if (nc > ((size_t)-1) / 2) { nc = need; break; }
        nc *= 2;
    }
    uint8_t *np = (uint8_t *)realloc(b->p, nc);
    if (!np) { b->oom = 1; return -1; }
    b->p = np;
    b->cap = nc;
    return 0;
}

ATV_BP_FN int atv_buf_put(atv_buf_t *b, const void *src, size_t n) {
    if (!n) return b->oom ? -1 : 0;
    if (atv_buf_reserve(b, n) < 0) return -1;
    memcpy(b->p + b->len, src, n);
    b->len += n;
    return 0;
}

ATV_BP_FN int atv_buf_byte(atv_buf_t *b, uint8_t v) {
    return atv_buf_put(b, &v, 1);
}

ATV_BP_FN void atv_buf_free(atv_buf_t *b) {
    free(b->p);
    b->p = NULL;
    b->len = b->cap = 0;
    b->oom = 0;
}

ATV_BP_FN uint64_t atv_bp_read_be(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) v = (v << 8) | p[i];
    return v;
}

ATV_BP_FN void atv_bp_write_be(atv_buf_t *b, uint64_t v, size_t n) {
    for (size_t i = 0; i < n; i++)
        atv_buf_byte(b, (uint8_t)(v >> (8 * (n - 1 - i))));
}

/* ---- Reader ---- */
enum {
    BP_NULL = 0,
    BP_BOOL,
    BP_INT,
    BP_REAL,
    BP_STR,
    BP_DATA,
    BP_ARRAY,
    BP_DICT
};

typedef struct bp_val {
    int type;
    uint64_t u;
    double f;
    const uint8_t *p;
    size_t len;
    struct bp_val *child;
    struct bp_val *next;
} bp_val;

typedef struct {
    bp_val *nodes;
    int used, cap;
    uint8_t **str_bufs;
    int n_strs, str_cap;
} bp_arena;

typedef struct {
    bp_arena *a;
    const uint8_t *d;
    size_t n;
    uint64_t num_objs;
    uint64_t off_tbl;
    uint8_t off_size;
    uint8_t ref_size;
} bp_ctx;

ATV_BP_FN bp_val *atv_bp_alloc(bp_arena *a) {
    if (a->used >= a->cap) return NULL;
    bp_val *v = &a->nodes[a->used++];
    memset(v, 0, sizeof *v);
    return v;
}

ATV_BP_FN uint8_t *atv_bp_alloc_str(bp_arena *a, size_t len) {
    if (a->n_strs == a->str_cap) {
        int nc = a->str_cap ? a->str_cap * 2 : 8;
        uint8_t **nb = (uint8_t **)realloc(a->str_bufs, (size_t)nc * sizeof(uint8_t *));
        if (!nb) return NULL;
        a->str_bufs = nb;
        a->str_cap = nc;
    }
    uint8_t *s = (uint8_t *)malloc(len + 1);
    if (!s) return NULL;
    a->str_bufs[a->n_strs++] = s;
    return s;
}

ATV_BP_FN void bp_free(bp_arena *a) {
    free(a->nodes);
    for (int i = 0; i < a->n_strs; i++) free(a->str_bufs[i]);
    free(a->str_bufs);
    memset(a, 0, sizeof *a);
}

ATV_BP_FN int atv_bp_read_int_size(const bp_ctx *c, size_t *pos, uint64_t *out) {
    if (*pos >= c->n) return -1;
    uint8_t b = c->d[*pos];
    if ((b & 0xF0) != 0x10) return -1;
    size_t sz = 1u << (b & 0x0F);
    if (sz > 8 || *pos + 1 + sz > c->n) return -1;
    *out = atv_bp_read_be(c->d + *pos + 1, sz);
    *pos += 1 + sz;
    return 0;
}

ATV_BP_FN int atv_bp_read_count(const bp_ctx *c, uint8_t lo, size_t *pos, uint64_t *out) {
    if (lo != 0x0F) { *out = lo; return 0; }
    return atv_bp_read_int_size(c, pos, out);
}

ATV_BP_FN int atv_bp_utf16be_to_utf8(bp_arena *a, const uint8_t *src, size_t nchars,
                                     const uint8_t **out, size_t *out_len) {
    uint8_t *dst = atv_bp_alloc_str(a, nchars * 3);
    if (!dst) return -1;
    size_t o = 0;
    for (size_t i = 0; i < nchars; i++) {
        uint32_t cp = ((uint32_t)src[2 * i] << 8) | src[2 * i + 1];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < nchars) {
            uint32_t lo = ((uint32_t)src[2 * (i + 1)] << 8) | src[2 * (i + 1) + 1];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                i++;
            }
        }
        if (cp < 0x80) dst[o++] = (uint8_t)cp;
        else if (cp < 0x800) {
            dst[o++] = (uint8_t)(0xC0 | (cp >> 6));
            dst[o++] = (uint8_t)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            dst[o++] = (uint8_t)(0xE0 | (cp >> 12));
            dst[o++] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
            dst[o++] = (uint8_t)(0x80 | (cp & 0x3F));
        } else {
            dst[o++] = (uint8_t)(0xF0 | (cp >> 18));
            dst[o++] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
            dst[o++] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
            dst[o++] = (uint8_t)(0x80 | (cp & 0x3F));
        }
    }
    dst[o] = 0;
    *out = dst;
    *out_len = o;
    return 0;
}

ATV_BP_FN bp_val *atv_bp_parse_obj(const bp_ctx *c, uint64_t obj_idx, int depth) {
    if (depth > 32 || obj_idx >= c->num_objs) return NULL;
    uint64_t off_pos = c->off_tbl + obj_idx * c->off_size;
    if (off_pos + c->off_size > c->n - 32) return NULL;
    uint64_t off = atv_bp_read_be(c->d + off_pos, c->off_size);
    if (off < 8 || off >= c->off_tbl) return NULL;

    size_t pos = (size_t)off;
    uint8_t marker = c->d[pos++];
    uint8_t hi = marker >> 4, lo = marker & 0x0F;

    bp_val *v = atv_bp_alloc(c->a);
    if (!v) return NULL;

    switch (hi) {
    case 0x0:
        if (lo == 0x08) { v->type = BP_BOOL; v->u = 0; }
        else if (lo == 0x09) { v->type = BP_BOOL; v->u = 1; }
        else v->type = BP_NULL;
        return v;
    case 0x1: {
        size_t sz = 1u << lo;
        if (sz > 16 || pos + sz > c->off_tbl) return NULL;
        v->type = BP_INT;
        if (sz <= 8) v->u = atv_bp_read_be(c->d + pos, sz);
        else v->u = atv_bp_read_be(c->d + pos + sz - 8, 8);
        return v;
    }
    case 0x2: {
        size_t sz = 1u << lo;
        if ((sz != 4 && sz != 8) || pos + sz > c->off_tbl) return NULL;
        v->type = BP_REAL;
        if (sz == 4) {
            uint32_t raw = (uint32_t)atv_bp_read_be(c->d + pos, 4);
            float f;
            memcpy(&f, &raw, 4);
            v->f = (double)f;
        } else {
            uint64_t raw = atv_bp_read_be(c->d + pos, 8);
            memcpy(&v->f, &raw, 8);
        }
        return v;
    }
    case 0x3: {
        if (lo != 3 || pos + 8 > c->off_tbl) return NULL;
        uint64_t raw = atv_bp_read_be(c->d + pos, 8);
        v->type = BP_REAL;
        memcpy(&v->f, &raw, 8);
        return v;
    }
    case 0x4: {
        uint64_t len = 0;
        if (atv_bp_read_count(c, lo, &pos, &len) || pos + len > c->off_tbl) return NULL;
        v->type = BP_DATA;
        v->p = c->d + pos;
        v->len = (size_t)len;
        return v;
    }
    case 0x5: {
        uint64_t len = 0;
        if (atv_bp_read_count(c, lo, &pos, &len) || pos + len > c->off_tbl) return NULL;
        v->type = BP_STR;
        v->p = c->d + pos;
        v->len = (size_t)len;
        return v;
    }
    case 0x6: {
        uint64_t nchars = 0;
        if (atv_bp_read_count(c, lo, &pos, &nchars) || pos + nchars * 2 > c->off_tbl) return NULL;
        v->type = BP_STR;
        if (atv_bp_utf16be_to_utf8(c->a, c->d + pos, (size_t)nchars, &v->p, &v->len)) return NULL;
        return v;
    }
    case 0xA: {
        uint64_t cnt = 0;
        if (atv_bp_read_count(c, lo, &pos, &cnt) || cnt > 4096 || pos + cnt * c->ref_size > c->off_tbl) return NULL;
        v->type = BP_ARRAY;
        v->len = (size_t)cnt;
        bp_val **tail = &v->child;
        for (uint64_t i = 0; i < cnt; i++) {
            uint64_t ref = atv_bp_read_be(c->d + pos + i * c->ref_size, c->ref_size);
            bp_val *item = atv_bp_parse_obj(c, ref, depth + 1);
            if (!item) return NULL;
            *tail = item;
            tail = &item->next;
        }
        return v;
    }
    case 0xD: {
        uint64_t cnt = 0;
        if (atv_bp_read_count(c, lo, &pos, &cnt) || cnt > 4096 || pos + cnt * 2 * c->ref_size > c->off_tbl) return NULL;
        v->type = BP_DICT;
        v->len = (size_t)cnt;
        bp_val **tail = &v->child;
        for (uint64_t i = 0; i < cnt; i++) {
            uint64_t kr = atv_bp_read_be(c->d + pos + i * c->ref_size, c->ref_size);
            uint64_t vr = atv_bp_read_be(c->d + pos + (cnt + i) * c->ref_size, c->ref_size);
            bp_val *k = atv_bp_parse_obj(c, kr, depth + 1);
            if (!k) return NULL;
            bp_val *val = atv_bp_parse_obj(c, vr, depth + 1);
            if (!val) return NULL;
            *tail = k;
            k->next = val;
            tail = &val->next;
        }
        return v;
    }
    default:
        v->type = BP_NULL;
        return v;
    }
}

ATV_BP_FN bp_val *bp_parse(bp_arena *a, const uint8_t *data, size_t len) {
    memset(a, 0, sizeof *a);
    if (!data || len < 40 || memcmp(data, "bplist00", 8) != 0) return NULL;
    const uint8_t *tr = data + len - 32;
    uint8_t off_size = tr[6], ref_size = tr[7];
    uint64_t num_objs = atv_bp_read_be(tr + 8, 8);
    uint64_t top_obj = atv_bp_read_be(tr + 16, 8);
    uint64_t off_tbl = atv_bp_read_be(tr + 24, 8);
    if (off_size < 1 || off_size > 8 || ref_size < 1 || ref_size > 8) return NULL;
    if (num_objs == 0 || num_objs > 65536 || top_obj >= num_objs) return NULL;
    if (off_tbl < 8 || off_tbl > len - 32) return NULL;
    if (num_objs > (len - 32 - off_tbl) / off_size) return NULL;

    size_t max_nodes = (size_t)(num_objs * 2 + 16);
    if (max_nodes > 131072) max_nodes = 131072;
    a->nodes = (bp_val *)malloc(max_nodes * sizeof(bp_val));
    if (!a->nodes) return NULL;
    a->cap = (int)max_nodes;

    bp_ctx ctx = { a, data, len, num_objs, off_tbl, off_size, ref_size };
    bp_val *root = atv_bp_parse_obj(&ctx, top_obj, 0);
    if (!root) bp_free(a);
    return root;
}

ATV_BP_FN const bp_val *bp_get(const bp_val *dict, const char *key) {
    if (!dict || dict->type != BP_DICT || !key) return NULL;
    size_t kl = strlen(key);
    for (const bp_val *k = dict->child; k && k->next; k = k->next->next) {
        if (k->type == BP_STR && k->len == kl && memcmp(k->p, key, kl) == 0)
            return k->next;
    }
    return NULL;
}

ATV_BP_FN const bp_val *bp_idx(const bp_val *arr, size_t index) {
    if (!arr || arr->type != BP_ARRAY) return NULL;
    const bp_val *it = arr->child;
    for (size_t i = 0; i < index && it; i++) it = it->next;
    return it;
}

ATV_BP_FN int bp_get_uint(const bp_val *dict, const char *key, uint64_t *out) {
    const bp_val *v = bp_get(dict, key);
    if (!v || v->type != BP_INT) return -1;
    *out = v->u;
    return 0;
}

ATV_BP_FN const uint8_t *bp_get_data(const bp_val *dict, const char *key, size_t *out_len) {
    const bp_val *v = bp_get(dict, key);
    if (!v || v->type != BP_DATA) return NULL;
    if (out_len) *out_len = v->len;
    return v->p;
}

/* ---- Writer ---- */
typedef struct {
    atv_buf_t objects;
    size_t *offsets;
    size_t count, cap;
    int oom;
} bp_writer;

ATV_BP_FN void bpw_init(bp_writer *w) {
    memset(w, 0, sizeof *w);
}

ATV_BP_FN void bpw_free(bp_writer *w) {
    atv_buf_free(&w->objects);
    free(w->offsets);
    memset(w, 0, sizeof *w);
}

ATV_BP_FN int atv_bpw_begin(bp_writer *w) {
    if (w->oom) return -1;
    if (w->count == w->cap) {
        size_t nc = w->cap ? w->cap * 2 : 32;
        size_t *no = (size_t *)realloc(w->offsets, nc * sizeof(size_t));
        if (!no) { w->oom = 1; return -1; }
        w->offsets = no;
        w->cap = nc;
    }
    int idx = (int)w->count;
    w->offsets[w->count++] = 8 + w->objects.len;
    return idx;
}

ATV_BP_FN void atv_bpw_write_count(atv_buf_t *b, uint8_t hi, size_t len) {
    if (len < 15) {
        atv_buf_byte(b, (uint8_t)((hi << 4) | len));
    } else {
        atv_buf_byte(b, (uint8_t)((hi << 4) | 0x0F));
        if (len <= 0xFF) { atv_buf_byte(b, 0x10); atv_buf_byte(b, (uint8_t)len); }
        else if (len <= 0xFFFF) { atv_buf_byte(b, 0x11); atv_bp_write_be(b, len, 2); }
        else { atv_buf_byte(b, 0x12); atv_bp_write_be(b, len, 4); }
    }
}

ATV_BP_FN int bpw_bool(bp_writer *w, int v) {
    int idx = atv_bpw_begin(w);
    if (idx < 0) return -1;
    atv_buf_byte(&w->objects, v ? 0x09 : 0x08);
    return idx;
}

ATV_BP_FN int bpw_uint(bp_writer *w, uint64_t v) {
    int idx = atv_bpw_begin(w);
    if (idx < 0) return -1;
    if (v <= 0xFF) { atv_buf_byte(&w->objects, 0x10); atv_buf_byte(&w->objects, (uint8_t)v); }
    else if (v <= 0xFFFF) { atv_buf_byte(&w->objects, 0x11); atv_bp_write_be(&w->objects, v, 2); }
    else if (v <= 0xFFFFFFFFULL) { atv_buf_byte(&w->objects, 0x12); atv_bp_write_be(&w->objects, v, 4); }
    else { atv_buf_byte(&w->objects, 0x13); atv_bp_write_be(&w->objects, v, 8); }
    return idx;
}

ATV_BP_FN int bpw_str(bp_writer *w, const char *s) {
    int idx = atv_bpw_begin(w);
    if (idx < 0) return -1;
    size_t len = strlen(s);
    atv_bpw_write_count(&w->objects, 0x5, len);
    atv_buf_put(&w->objects, s, len);
    return idx;
}

ATV_BP_FN int bpw_data(bp_writer *w, const uint8_t *d, size_t len) {
    int idx = atv_bpw_begin(w);
    if (idx < 0) return -1;
    atv_bpw_write_count(&w->objects, 0x4, len);
    if (len) atv_buf_put(&w->objects, d, len);
    return idx;
}

ATV_BP_FN int bpw_array(bp_writer *w, const int *items, size_t count) {
    int idx = atv_bpw_begin(w);
    if (idx < 0) return -1;
    atv_bpw_write_count(&w->objects, 0xA, count);
    for (size_t i = 0; i < count; i++) {
        if (items[i] < 0 || items[i] > 255) { w->oom = 1; return -1; }
        atv_buf_byte(&w->objects, (uint8_t)items[i]);
    }
    return idx;
}

ATV_BP_FN int bpw_dict(bp_writer *w, const int *keys, const int *vals, size_t count) {
    int idx = atv_bpw_begin(w);
    if (idx < 0) return -1;
    atv_bpw_write_count(&w->objects, 0xD, count);
    for (size_t i = 0; i < count; i++) {
        if (keys[i] < 0 || keys[i] > 255) { w->oom = 1; return -1; }
        atv_buf_byte(&w->objects, (uint8_t)keys[i]);
    }
    for (size_t i = 0; i < count; i++) {
        if (vals[i] < 0 || vals[i] > 255) { w->oom = 1; return -1; }
        atv_buf_byte(&w->objects, (uint8_t)vals[i]);
    }
    return idx;
}

ATV_BP_FN int bpw_finish(bp_writer *w, int root, atv_buf_t *out) {
    if (w->oom || w->objects.oom || root < 0 || (size_t)root >= w->count || w->count > 255)
        return -1;
    size_t off_tbl = 8 + w->objects.len;
    uint8_t off_size = (off_tbl <= 0xFF) ? 1 : (off_tbl <= 0xFFFF) ? 2 : 4;

    atv_buf_put(out, "bplist00", 8);
    if (w->objects.len) atv_buf_put(out, w->objects.p, w->objects.len);
    for (size_t i = 0; i < w->count; i++)
        atv_bp_write_be(out, w->offsets[i], off_size);

    for (int i = 0; i < 6; i++) atv_buf_byte(out, 0);
    atv_buf_byte(out, off_size);
    atv_buf_byte(out, 1); /* ref_size = 1 */
    atv_bp_write_be(out, w->count, 8);
    atv_bp_write_be(out, (uint64_t)root, 8);
    atv_bp_write_be(out, off_tbl, 8);
    return out->oom ? -1 : 0;
}

#endif
