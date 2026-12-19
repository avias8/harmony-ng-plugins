/* AirPlay 2 RTSP/HAP/DataStream client tunneling Apple MediaRemoteProtocol (MRP)
 * for live Now Playing metadata updates. Header-only, uses BearSSL via atv_crypto.h
 * and plugin.h helpers (zero libm dependency). */
#ifndef ATV_AIRPLAY_MRP_H
#define ATV_AIRPLAY_MRP_H

#include "plugin.h"
#include "atv_crypto.h"
#include "atv_proto.h"
#include "atv_bplist.h"
#include "atv_mrp.h"
#include <stdarg.h>

#define ATV_AP2_FN static __attribute__((unused))

#define AP2_DEFAULT_PORT 7000
#define AP2_FEEDBACK_INTERVAL_MS 2000
#define HAP_MAX_BLOCK 1024
#define HAP_TAG_LEN 16
#define AP2_DS_HDR_LEN 32
#define AP2_MAX_BUF (512u * 1024u)

typedef struct {
    int enabled;
    uint8_t out_key[32];
    uint8_t in_key[32];
    uint64_t out_ctr;
    uint64_t in_ctr;
    uint8_t *enc_rx;
    size_t enc_rx_len, enc_rx_cap;
    uint8_t *plain_rx;
    size_t plain_rx_len, plain_rx_cap;
} hap_stream;

typedef void (*ap2_np_cb)(const mrp_now_playing_t *np, void *user);

typedef struct {
    int ctrl_fd;
    int event_fd;
    int data_fd;
    hap_stream ctrl_hap;
    hap_stream event_hap;
    hap_stream data_hap;
    uint8_t shared_secret[32];
    uint32_t cseq;
    uint64_t data_seqno;
    int connected;
    int debug;
    uint64_t last_feedback_ms;
    char host[128];
    int port;
    char err[192];
    mrp_tracker_t mrp;
    char wait_id[64];
    uint64_t wait_type;
    int wait_matched;
    ap2_np_cb on_np;
    void *cb_user;
} ap2_mrp_conn;

ATV_AP2_FN int ap2_fail(ap2_mrp_conn *c, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c->err, sizeof c->err, fmt, ap);
    va_end(ap);
    return -1;
}

ATV_AP2_FN void ap2_make_uuid_upper(char out[40]) {
    uint8_t r[16];
    if (plg_random(r, 16) != 0) memset(r, 0x5A, 16);
    r[6] = (uint8_t)((r[6] & 0x0F) | 0x40);
    r[8] = (uint8_t)((r[8] & 0x3F) | 0x80);
    snprintf(out, 40, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
             r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
             r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]);
}

ATV_AP2_FN void ap2_nonce_label(uint8_t nonce[12], const char *label) {
    memset(nonce, 0, 12);
    size_t n = strlen(label);
    if (n > 8) n = 8;
    memcpy(nonce + 4, label, n);
}

/* ---- HAP 1024-byte ChaCha20-Poly1305 framing ---- */

ATV_AP2_FN void hap_nonce(uint8_t nonce[12], uint64_t ctr) {
    nonce[0] = nonce[1] = nonce[2] = nonce[3] = 0;
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(ctr >> (8 * i));
}

ATV_AP2_FN void hap_stream_init(hap_stream *s) {
    memset(s, 0, sizeof *s);
}

ATV_AP2_FN void hap_stream_enable(hap_stream *s, const uint8_t out_key[32], const uint8_t in_key[32]) {
    memcpy(s->out_key, out_key, 32);
    memcpy(s->in_key, in_key, 32);
    s->out_ctr = 0;
    s->in_ctr = 0;
    s->enabled = 1;
}

ATV_AP2_FN void hap_stream_free(hap_stream *s) {
    free(s->enc_rx);
    free(s->plain_rx);
    memset(s->out_key, 0, sizeof s->out_key);
    memset(s->in_key, 0, sizeof s->in_key);
    memset(s, 0, sizeof *s);
}

ATV_AP2_FN int ap2_grow_append(uint8_t **p, size_t *len, size_t *cap, const uint8_t *src, size_t n) {
    if (!n) return 0;
    if (*len + n > AP2_MAX_BUF) return -1;
    if (*cap < *len + n) {
        size_t nc = *cap ? *cap * 2 : 4096;
        while (nc < *len + n) nc *= 2;
        uint8_t *np = (uint8_t *)realloc(*p, nc);
        if (!np) return -1;
        *p = np;
        *cap = nc;
    }
    memcpy(*p + *len, src, n);
    *len += n;
    return 0;
}

ATV_AP2_FN int hap_stream_encrypt(hap_stream *s, const uint8_t *pt, size_t len, atv_buf_t *out) {
    if (!s->enabled) {
        atv_buf_put(out, pt, len);
        return out->oom ? -1 : 0;
    }
    size_t pos = 0;
    while (pos < len) {
        size_t blk = len - pos;
        if (blk > HAP_MAX_BLOCK) blk = HAP_MAX_BLOCK;
        uint8_t aad[2] = { (uint8_t)(blk & 0xFF), (uint8_t)((blk >> 8) & 0xFF) };
        uint8_t nonce[12], ct[HAP_MAX_BLOCK], tag[HAP_TAG_LEN];
        hap_nonce(nonce, s->out_ctr++);
        atv_aead_seal(s->out_key, nonce, aad, 2, pt + pos, blk, ct, tag);
        atv_buf_put(out, aad, 2);
        atv_buf_put(out, ct, blk);
        atv_buf_put(out, tag, HAP_TAG_LEN);
        pos += blk;
    }
    return out->oom ? -1 : 0;
}

ATV_AP2_FN int hap_stream_decrypt_feed(hap_stream *s, const uint8_t *ct, size_t len) {
    if (!s->enabled) {
        return ap2_grow_append(&s->plain_rx, &s->plain_rx_len, &s->plain_rx_cap, ct, len);
    }
    if (ap2_grow_append(&s->enc_rx, &s->enc_rx_len, &s->enc_rx_cap, ct, len) < 0) return -1;
    while (s->enc_rx_len >= 2) {
        uint16_t blk = (uint16_t)s->enc_rx[0] | ((uint16_t)s->enc_rx[1] << 8);
        size_t frame = 2u + (size_t)blk + HAP_TAG_LEN;
        if (s->enc_rx_len < frame) break;
        if (blk > 16384) return -1;
        uint8_t nonce[12];
        hap_nonce(nonce, s->in_ctr++);
        uint8_t *pt = (uint8_t *)malloc(blk ? blk : 1);
        if (!pt) return -1;
        if (atv_aead_open(s->in_key, nonce, s->enc_rx, 2, s->enc_rx + 2, blk,
                          s->enc_rx + 2 + blk, pt) != 0) {
            free(pt);
            return -1;
        }
        int gr = ap2_grow_append(&s->plain_rx, &s->plain_rx_len, &s->plain_rx_cap, pt, blk);
        free(pt);
        if (gr < 0) return -1;
        memmove(s->enc_rx, s->enc_rx + frame, s->enc_rx_len - frame);
        s->enc_rx_len -= frame;
    }
    return 0;
}

ATV_AP2_FN void ap2_plain_consume(hap_stream *s, size_t n) {
    if (n >= s->plain_rx_len) { s->plain_rx_len = 0; return; }
    memmove(s->plain_rx, s->plain_rx + n, s->plain_rx_len - n);
    s->plain_rx_len -= n;
}

/* ---- DataStream 32-byte big-endian framing ---- */

ATV_AP2_FN void ap2_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
ATV_AP2_FN void ap2_put_be64(uint8_t *p, uint64_t v) {
    ap2_put_be32(p, (uint32_t)(v >> 32));
    ap2_put_be32(p + 4, (uint32_t)v);
}
ATV_AP2_FN uint32_t ap2_get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
ATV_AP2_FN uint64_t ap2_get_be64(const uint8_t *p) {
    return ((uint64_t)ap2_get_be32(p) << 32) | ap2_get_be32(p + 4);
}

ATV_AP2_FN void ap2_ds_encode(atv_buf_t *out, const char type4[4], const char cmd4[4],
                              uint64_t seqno, const uint8_t *payload, size_t plen) {
    uint8_t hdr[AP2_DS_HDR_LEN];
    memset(hdr, 0, sizeof hdr);
    ap2_put_be32(hdr, (uint32_t)(AP2_DS_HDR_LEN + plen));
    if (type4) memcpy(hdr + 4, type4, 4);
    if (cmd4) memcpy(hdr + 16, cmd4, 4);
    ap2_put_be64(hdr + 20, seqno);
    atv_buf_put(out, hdr, sizeof hdr);
    if (plen) atv_buf_put(out, payload, plen);
}

ATV_AP2_FN int ap2_ds_decode(const uint8_t *in, size_t len,
                             uint32_t *out_size, char out_type[5], char out_cmd[5],
                             uint64_t *out_seqno, const uint8_t **out_payload, size_t *out_plen) {
    if (len < AP2_DS_HDR_LEN) return 0;
    uint32_t sz = ap2_get_be32(in);
    if (sz < AP2_DS_HDR_LEN || sz > AP2_MAX_BUF) return -1;
    if (len < sz) return 0;
    *out_size = sz;
    memcpy(out_type, in + 4, 4); out_type[4] = '\0';
    memcpy(out_cmd, in + 16, 4); out_cmd[4] = '\0';
    *out_seqno = ap2_get_be64(in + 20);
    *out_payload = in + AP2_DS_HDR_LEN;
    *out_plen = sz - AP2_DS_HDR_LEN;
    return 1;
}

/* ---- Socket & RTSP helpers ---- */

ATV_AP2_FN int ap2_hap_send(int fd, hap_stream *s, const uint8_t *pt, size_t len) {
    atv_buf_t out = {0};
    if (hap_stream_encrypt(s, pt, len, &out) < 0) { atv_buf_free(&out); return -1; }
    int r = plg_send_all(fd, out.p, out.len);
    atv_buf_free(&out);
    return r;
}

ATV_AP2_FN int ap2_hap_recv_nb(int fd, hap_stream *s) {
    uint8_t tmp[4096];
    for (;;) {
        ssize_t n = recv(fd, tmp, sizeof tmp, MSG_DONTWAIT);
        if (n > 0) {
            if (hap_stream_decrypt_feed(s, tmp, (size_t)n) < 0) return -1;
        } else if (n == 0) {
            return -1;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
            if (errno == EINTR) continue;
            return -1;
        }
    }
}

ATV_AP2_FN int ap2_parse_http_resp(hap_stream *s, int *status, uint8_t **body, size_t *body_len) {
    size_t hdr_end = 0;
    for (size_t i = 0; i + 3 < s->plain_rx_len; i++) {
        if (s->plain_rx[i] == '\r' && s->plain_rx[i + 1] == '\n' &&
            s->plain_rx[i + 2] == '\r' && s->plain_rx[i + 3] == '\n') {
            hdr_end = i + 4;
            break;
        }
    }
    if (!hdr_end) return 0;

    char *hdr = (char *)malloc(hdr_end + 1);
    if (!hdr) return -1;
    memcpy(hdr, s->plain_rx, hdr_end);
    hdr[hdr_end] = '\0';

    int code = 0;
    const char *sp = strchr(hdr, ' ');
    if (sp) code = atoi(sp + 1);

    size_t clen = 0;
    const char *p = hdr;
    while ((p = strchr(p, '\n')) != NULL) {
        p++;
        if (!strncasecmp(p, "Content-Length:", 15)) {
            clen = (size_t)strtoul(p + 15, NULL, 10);
            break;
        }
    }
    free(hdr);

    if (s->plain_rx_len < hdr_end + clen) return 0;
    *status = code;
    *body = NULL;
    *body_len = clen;
    if (clen) {
        *body = (uint8_t *)malloc(clen + 1);
        if (!*body) return -1;
        memcpy(*body, s->plain_rx + hdr_end, clen);
        (*body)[clen] = '\0';
    }
    ap2_plain_consume(s, hdr_end + clen);
    return 1;
}

ATV_AP2_FN int ap2_http_roundtrip(ap2_mrp_conn *c, const char *method, const char *path,
                                  const char *ctype, int rtsp, const uint8_t *req_body, size_t req_len,
                                  int *status, uint8_t **resp_body, size_t *resp_len, int timeout_ms) {
    char hdr[512];
    int hl;
    if (rtsp) {
        hl = snprintf(hdr, sizeof hdr,
                      "%s %s RTSP/1.0\r\nCSeq: %u\r\nUser-Agent: AirPlay/320.20\r\n"
                      "%s%s%sContent-Length: %zu\r\n\r\n",
                      method, path, c->cseq++,
                      ctype ? "Content-Type: " : "", ctype ? ctype : "", ctype ? "\r\n" : "",
                      req_len);
    } else {
        hl = snprintf(hdr, sizeof hdr,
                      "%s %s HTTP/1.1\r\nUser-Agent: AirPlay/320.20\r\nConnection: keep-alive\r\n"
                      "X-Apple-HKP: 3\r\n%s%s%sContent-Length: %zu\r\n\r\n",
                      method, path,
                      ctype ? "Content-Type: " : "", ctype ? ctype : "", ctype ? "\r\n" : "",
                      req_len);
    }
    if (hl <= 0 || hl >= (int)sizeof hdr) return ap2_fail(c, "header overflow");
    atv_buf_t req = {0};
    atv_buf_put(&req, hdr, (size_t)hl);
    if (req_len) atv_buf_put(&req, req_body, req_len);
    int sr = ap2_hap_send(c->ctrl_fd, &c->ctrl_hap, req.p, req.len);
    atv_buf_free(&req);
    if (sr < 0) return ap2_fail(c, "%s %s send failed", method, path);

    uint64_t deadline = plg_mono_ms() + (uint64_t)timeout_ms;
    for (;;) {
        int pr = ap2_parse_http_resp(&c->ctrl_hap, status, resp_body, resp_len);
        if (pr == 1) return 0;
        if (pr < 0) return ap2_fail(c, "%s %s bad response", method, path);
        uint64_t now = plg_mono_ms();
        if (now >= deadline) return ap2_fail(c, "%s %s timed out", method, path);
        struct pollfd p = { c->ctrl_fd, POLLIN, 0 };
        int r = poll(&p, 1, (int)(deadline - now));
        if (r < 0 && errno != EINTR) return ap2_fail(c, "poll failed");
        if (r > 0 && ap2_hap_recv_nb(c->ctrl_fd, &c->ctrl_hap) < 0)
            return ap2_fail(c, "%s %s connection closed", method, path);
    }
}

/* ---- HAP pair-verify using existing Companion/AirPlay Ed25519 identity ---- */

ATV_AP2_FN int ap2_pair_verify(ap2_mrp_conn *c, const char *client_id,
                               const uint8_t client_ltsk[32], const uint8_t client_ltpk[32],
                               const uint8_t atv_ltpk[32], int timeout_ms) {
    uint8_t ephem_priv[32], ephem_pub[32];
    if (plg_random(ephem_priv, 32) != 0) return ap2_fail(c, "no randomness");
    atv_x25519_pub(ephem_pub, ephem_priv);

    tlv_buf_t m1;
    tlv_init(&m1);
    tlv_add_u8(&m1, TLV_STATE, 1);
    tlv_add(&m1, TLV_PUBLIC_KEY, ephem_pub, 32);

    int status = 0;
    uint8_t *rb = NULL;
    size_t rl = 0;
    int r = ap2_http_roundtrip(c, "POST", "/pair-verify", "application/octet-stream", 0,
                               m1.buf, m1.len, &status, &rb, &rl, timeout_ms);
    if (r < 0) return -1;
    if (status != 200) {
        free(rb);
        return ap2_fail(c, "AirPlay pair-verify HTTP %d", status);
    }

    uint8_t err_v[8];
    if (tlv_get(rb, rl, TLV_ERROR, err_v, sizeof err_v) >= 0) {
        int code = err_v[0];
        free(rb);
        return ap2_fail(c, "AirPlay pair-verify refused (error %d)", code);
    }

    uint8_t atv_pub[32], enc[512];
    int apl = tlv_get(rb, rl, TLV_PUBLIC_KEY, atv_pub, sizeof atv_pub);
    int encl = tlv_get(rb, rl, TLV_ENCRYPTED_DATA, enc, sizeof enc);
    free(rb);
    if (apl != 32 || encl <= 16) {
        return ap2_fail(c, "AirPlay pair-verify M2 invalid");
    }

    atv_x25519(c->shared_secret, ephem_priv, atv_pub);
    memset(ephem_priv, 0, sizeof ephem_priv);

    uint8_t pv_key[32], nonce[12], pt[512];
    atv_hkdf_sha512(c->shared_secret, 32, "Pair-Verify-Encrypt-Salt", 24,
                    "Pair-Verify-Encrypt-Info", 24, pv_key, 32);
    ap2_nonce_label(nonce, "PV-Msg02");

    size_t ptl = (size_t)encl - 16;
    if (atv_aead_open(pv_key, nonce, NULL, 0, enc, ptl, enc + ptl, pt) != 0) {
        memset(pv_key, 0, sizeof pv_key);
        return ap2_fail(c, "AirPlay pair-verify M2 decrypt failed");
    }

    uint8_t id[128], sig[64];
    int idl = tlv_get(pt, ptl, TLV_IDENTIFIER, id, sizeof id);
    int sigl = tlv_get(pt, ptl, TLV_SIGNATURE, sig, sizeof sig);
    if (idl <= 0 || sigl != 64) {
        memset(pv_key, 0, sizeof pv_key);
        return ap2_fail(c, "AirPlay pair-verify M2 missing identity");
    }

    atv_buf_t signed_info = {0};
    atv_buf_put(&signed_info, atv_pub, 32);
    atv_buf_put(&signed_info, id, (size_t)idl);
    atv_buf_put(&signed_info, ephem_pub, 32);
    int vok = atv_ed25519_verify(sig, signed_info.p, signed_info.len, atv_ltpk);
    atv_buf_free(&signed_info);
    if (vok != 0) {
        memset(pv_key, 0, sizeof pv_key);
        return ap2_fail(c, "AirPlay pair-verify: Apple TV key mismatch (needs AirPlay pairing?)");
    }

    size_t cidl = strlen(client_id);
    atv_buf_t our_info = {0};
    atv_buf_put(&our_info, ephem_pub, 32);
    atv_buf_put(&our_info, client_id, cidl);
    atv_buf_put(&our_info, atv_pub, 32);
    uint8_t our_sig[64];
    atv_ed25519_sign(our_sig, our_info.p, our_info.len, client_ltsk, client_ltpk);
    atv_buf_free(&our_info);

    tlv_buf_t sub;
    tlv_init(&sub);
    tlv_add(&sub, TLV_IDENTIFIER, client_id, cidl);
    tlv_add(&sub, TLV_SIGNATURE, our_sig, 64);

    uint8_t m3_ct[512], m3_tag[16];
    ap2_nonce_label(nonce, "PV-Msg03");
    atv_aead_seal(pv_key, nonce, NULL, 0, sub.buf, sub.len, m3_ct, m3_tag);
    memset(pv_key, 0, sizeof pv_key);

    uint8_t m3_enc[528];
    memcpy(m3_enc, m3_ct, sub.len);
    memcpy(m3_enc + sub.len, m3_tag, 16);

    tlv_buf_t m3;
    tlv_init(&m3);
    tlv_add_u8(&m3, TLV_STATE, 3);
    tlv_add(&m3, TLV_ENCRYPTED_DATA, m3_enc, sub.len + 16);

    rb = NULL; rl = 0;
    r = ap2_http_roundtrip(c, "POST", "/pair-verify", "application/octet-stream", 0,
                           m3.buf, m3.len, &status, &rb, &rl, timeout_ms);
    if (r < 0) return -1;
    if (status != 200) {
        free(rb);
        return ap2_fail(c, "AirPlay pair-verify M3 HTTP %d", status);
    }
    if (tlv_get(rb, rl, TLV_ERROR, err_v, sizeof err_v) >= 0) {
        int code = err_v[0];
        free(rb);
        return ap2_fail(c, "AirPlay pair-verify M3 refused (error %d)", code);
    }
    free(rb);

    uint8_t wkey[32], rkey[32];
    atv_hkdf_sha512(c->shared_secret, 32, "Control-Salt", 12,
                    "Control-Write-Encryption-Key", 28, wkey, 32);
    atv_hkdf_sha512(c->shared_secret, 32, "Control-Salt", 12,
                    "Control-Read-Encryption-Key", 27, rkey, 32);
    hap_stream_enable(&c->ctrl_hap, wkey, rkey);
    memset(wkey, 0, sizeof wkey);
    memset(rkey, 0, sizeof rkey);
    return 0;
}

/* ---- DataStream MRP send/receive ---- */

ATV_AP2_FN int ap2_ds_send_pb(ap2_mrp_conn *c, const atv_buf_t *pb_msg) {
    atv_buf_t wrapped = {0};
    mrp_wrap_varint(&wrapped, pb_msg->p, pb_msg->len);

    bp_writer w;
    bpw_init(&w);
    int k_data = bpw_str(&w, "data");
    int v_data = bpw_data(&w, wrapped.p, wrapped.len);
    int v_params = bpw_dict(&w, &k_data, &v_data, 1);
    int k_params = bpw_str(&w, "params");
    int root = bpw_dict(&w, &k_params, &v_params, 1);
    atv_buf_free(&wrapped);

    atv_buf_t plist = {0};
    int ok = bpw_finish(&w, root, &plist);
    bpw_free(&w);
    if (ok < 0) { atv_buf_free(&plist); return ap2_fail(c, "bplist encode failed"); }

    atv_buf_t frame = {0};
    ap2_ds_encode(&frame, "sync", "comm", c->data_seqno++, plist.p, plist.len);
    atv_buf_free(&plist);

    int r = ap2_hap_send(c->data_fd, &c->data_hap, frame.p, frame.len);
    atv_buf_free(&frame);
    return r;
}

ATV_AP2_FN void ap2_handle_event_channel(ap2_mrp_conn *c) {
    while (c->event_hap.plain_rx_len) {
        size_t hdr_end = 0;
        for (size_t i = 0; i + 3 < c->event_hap.plain_rx_len; i++) {
            if (c->event_hap.plain_rx[i] == '\r' && c->event_hap.plain_rx[i + 1] == '\n' &&
                c->event_hap.plain_rx[i + 2] == '\r' && c->event_hap.plain_rx[i + 3] == '\n') {
                hdr_end = i + 4;
                break;
            }
        }
        if (!hdr_end) break;

        char *hdr = (char *)malloc(hdr_end + 1);
        if (!hdr) break;
        memcpy(hdr, c->event_hap.plain_rx, hdr_end);
        hdr[hdr_end] = '\0';

        size_t clen = 0;
        char cseq[32] = {0};
        const char *p = hdr;
        while ((p = strchr(p, '\n')) != NULL) {
            p++;
            if (!strncasecmp(p, "Content-Length:", 15)) clen = (size_t)strtoul(p + 15, NULL, 10);
            else if (!strncasecmp(p, "CSeq:", 5)) {
                size_t k = 0;
                const char *q = p + 5;
                while (*q == ' ') q++;
                while (*q && *q != '\r' && *q != '\n' && k + 1 < sizeof cseq) cseq[k++] = *q++;
                cseq[k] = '\0';
            }
        }
        free(hdr);

        if (c->event_hap.plain_rx_len < hdr_end + clen) break;
        ap2_plain_consume(&c->event_hap, hdr_end + clen);

        char resp[160];
        int rl = snprintf(resp, sizeof resp,
                          "RTSP/1.0 200 OK\r\n%s%s%sAudio-Latency: 0\r\nContent-Length: 0\r\n\r\n",
                          cseq[0] ? "CSeq: " : "", cseq[0] ? cseq : "", cseq[0] ? "\r\n" : "");
        if (rl > 0) (void)ap2_hap_send(c->event_fd, &c->event_hap, (const uint8_t *)resp, (size_t)rl);
    }
}

ATV_AP2_FN void ap2_handle_data_channel(ap2_mrp_conn *c) {
    while (c->data_hap.plain_rx_len >= AP2_DS_HDR_LEN) {
        uint32_t sz = 0;
        char type[5], cmd[5];
        uint64_t seqno = 0;
        const uint8_t *payload = NULL;
        size_t plen = 0;
        int d = ap2_ds_decode(c->data_hap.plain_rx, c->data_hap.plain_rx_len,
                              &sz, type, cmd, &seqno, &payload, &plen);
        if (d <= 0) break;

        if (plen > 0) {
            bp_arena a;
            bp_val *root = bp_parse(&a, payload, plen);
            const bp_val *params = root ? bp_get(root, "params") : NULL;
            size_t dl = 0;
            const uint8_t *data = params ? bp_get_data(params, "data", &dl) : NULL;
            if (data && dl > 0) {
                uint32_t before = c->mrp.rx_total;
                c->mrp.np.changed = 0;
                mrp_parse_stream_ex(&c->mrp, data, dl);
                if (c->mrp.rx_total != before) {
                    if (c->debug || c->mrp.rx_total <= 20) {
                        printf("[mrp] rx #%u type=%llu id=%s err=%llu active=%s state=%s title=%s\n",
                               (unsigned)c->mrp.rx_total,
                               (unsigned long long)c->mrp.last_type,
                               c->mrp.last_id[0] ? c->mrp.last_id : "-",
                               (unsigned long long)c->mrp.last_err,
                               c->mrp.active_bundle[0] ? c->mrp.active_bundle : "-",
                               mrp_state_str(c->mrp.np.state),
                               c->mrp.np.title[0] ? c->mrp.np.title : "-");
                        fflush(stdout);
                    }
                    if ((c->wait_id[0] && strcmp(c->mrp.last_id, c->wait_id) == 0) ||
                        (c->wait_type && c->mrp.last_type == c->wait_type)) {
                        c->wait_matched = 1;
                    }
                }
                if (c->mrp.np.changed && c->on_np) {
                    c->on_np(&c->mrp.np, c->cb_user);
                    c->mrp.np.changed = 0;
                }
            }
            bp_free(&a);
        }

        if (strcmp(type, "sync") == 0) {
            atv_buf_t rply = {0};
            ap2_ds_encode(&rply, "rply", "\0\0\0\0", seqno, NULL, 0);
            (void)ap2_hap_send(c->data_fd, &c->data_hap, rply.p, rply.len);
            atv_buf_free(&rply);
        }

        ap2_plain_consume(&c->data_hap, sz);
    }
}

/* ---- Public API ---- */

ATV_AP2_FN void ap2_mrp_init(ap2_mrp_conn *c, ap2_np_cb cb, void *user) {
    memset(c, 0, sizeof *c);
    c->ctrl_fd = c->event_fd = c->data_fd = -1;
    c->cseq = 1;
    c->on_np = cb;
    c->cb_user = user;
    hap_stream_init(&c->ctrl_hap);
    hap_stream_init(&c->event_hap);
    hap_stream_init(&c->data_hap);
}

ATV_AP2_FN void ap2_mrp_close(ap2_mrp_conn *c) {
    if (c->ctrl_fd >= 0) close(c->ctrl_fd);
    if (c->event_fd >= 0) close(c->event_fd);
    if (c->data_fd >= 0) close(c->data_fd);
    c->ctrl_fd = c->event_fd = c->data_fd = -1;
    hap_stream_free(&c->ctrl_hap);
    hap_stream_free(&c->event_hap);
    hap_stream_free(&c->data_hap);
    memset(c->shared_secret, 0, sizeof c->shared_secret);
    c->connected = 0;
}

ATV_AP2_FN int ap2_wait_mrp_reply(ap2_mrp_conn *c, const char *want_id, uint64_t want_type, int timeout_ms) {
    c->wait_matched = 0;
    c->wait_type = want_type;
    if (want_id && want_id[0]) snprintf(c->wait_id, sizeof c->wait_id, "%s", want_id);
    else c->wait_id[0] = '\0';

    uint64_t deadline = plg_mono_ms() + (uint64_t)timeout_ms;
    int rc = 1; /* timeout */
    for (;;) {
        if (c->wait_matched) { rc = 0; break; }
        uint64_t now = plg_mono_ms();
        if (now >= deadline) break;
        struct pollfd pfds[3];
        pfds[0].fd = c->ctrl_fd;  pfds[0].events = POLLIN;
        pfds[1].fd = c->event_fd; pfds[1].events = POLLIN;
        pfds[2].fd = c->data_fd;  pfds[2].events = POLLIN;
        int pr = poll(pfds, 3, (int)(deadline - now));
        if (pr < 0) {
            if (errno == EINTR) continue;
            rc = ap2_fail(c, "MRP poll failed");
            break;
        }
        if (pr == 0) break;
        if (pfds[0].revents & (POLLIN | POLLERR | POLLHUP)) {
            if (ap2_hap_recv_nb(c->ctrl_fd, &c->ctrl_hap) < 0) { rc = ap2_fail(c, "AirPlay control closed"); break; }
            int status = 0; uint8_t *rb = NULL; size_t rl = 0;
            while (ap2_parse_http_resp(&c->ctrl_hap, &status, &rb, &rl) == 1) free(rb);
        }
        if (pfds[1].revents & (POLLIN | POLLERR | POLLHUP)) {
            if (ap2_hap_recv_nb(c->event_fd, &c->event_hap) < 0) { rc = ap2_fail(c, "AirPlay event closed"); break; }
            ap2_handle_event_channel(c);
        }
        if (pfds[2].revents & (POLLIN | POLLERR | POLLHUP)) {
            if (ap2_hap_recv_nb(c->data_fd, &c->data_hap) < 0) { rc = ap2_fail(c, "AirPlay data closed"); break; }
            ap2_handle_data_channel(c);
        }
    }
    c->wait_id[0] = '\0';
    c->wait_type = 0;
    return rc;
}

ATV_AP2_FN int ap2_mrp_connect(ap2_mrp_conn *c, const char *host, int port,
                               const char *client_id, const uint8_t client_ltsk[32],
                               const uint8_t client_ltpk[32], const uint8_t atv_ltpk[32],
                               const char *name, int timeout_ms) {
    ap2_mrp_close(c);
    if (port <= 0) port = AP2_DEFAULT_PORT;
    snprintf(c->host, sizeof c->host, "%s", host);
    c->port = port;
    c->cseq = 1;
    c->err[0] = '\0';
    mrp_tracker_init(&c->mrp);

    uint8_t sq[4];
    if (plg_random(sq, 4) != 0) memset(sq, 0x33, 4);
    c->data_seqno = 0x100000000ULL | ((uint64_t)sq[0] << 24) | ((uint64_t)sq[1] << 16)
                  | ((uint64_t)sq[2] << 8) | sq[3];

    c->ctrl_fd = plg_tcp_connect(host, port, timeout_ms);
    if (c->ctrl_fd < 0) return ap2_fail(c, "TCP connect %s:%d failed", host, port);

    if (ap2_pair_verify(c, client_id, client_ltsk, client_ltpk, atv_ltpk, timeout_ms) < 0) {
        ap2_mrp_close(c);
        return -1;
    }

    char session_uuid[40];
    ap2_make_uuid_upper(session_uuid);
    bp_writer w1;
    bpw_init(&w1);
    int k1[11], v1[11], i = 0;
    k1[i] = bpw_str(&w1, "isRemoteControlOnly"); v1[i++] = bpw_bool(&w1, 1);
    k1[i] = bpw_str(&w1, "osName");              v1[i++] = bpw_str(&w1, "Linux");
    k1[i] = bpw_str(&w1, "sourceVersion");       v1[i++] = bpw_str(&w1, "550.10");
    k1[i] = bpw_str(&w1, "timingProtocol");      v1[i++] = bpw_str(&w1, "None");
    k1[i] = bpw_str(&w1, "model");               v1[i++] = bpw_str(&w1, "HarmonyNG");
    k1[i] = bpw_str(&w1, "deviceID");            v1[i++] = bpw_str(&w1, "C2:0F:FE:00:00:01");
    k1[i] = bpw_str(&w1, "osVersion");           v1[i++] = bpw_str(&w1, "6.18");
    k1[i] = bpw_str(&w1, "osBuildVersion");      v1[i++] = bpw_str(&w1, "20H19");
    k1[i] = bpw_str(&w1, "macAddress");          v1[i++] = bpw_str(&w1, "C2:0F:FE:00:00:01");
    k1[i] = bpw_str(&w1, "sessionUUID");         v1[i++] = bpw_str(&w1, session_uuid);
    k1[i] = bpw_str(&w1, "name");                v1[i++] = bpw_str(&w1, name && name[0] ? name : "Harmony-NG Hub");
    int root1 = bpw_dict(&w1, k1, v1, (size_t)i);
    atv_buf_t bp1 = {0};
    if (bpw_finish(&w1, root1, &bp1) < 0) {
        bpw_free(&w1); atv_buf_free(&bp1); ap2_mrp_close(c);
        return ap2_fail(c, "setup1 encode");
    }
    bpw_free(&w1);

    int status = 0;
    uint8_t *rb = NULL;
    size_t rl = 0;
    char rtsp_url[192];
    snprintf(rtsp_url, sizeof rtsp_url, "rtsp://%s/%u", host, 123456789u);
    int r = ap2_http_roundtrip(c, "SETUP", rtsp_url, "application/x-apple-binary-plist", 1,
                               bp1.p, bp1.len, &status, &rb, &rl, timeout_ms);
    atv_buf_free(&bp1);
    if (r < 0 || status != 200) {
        free(rb);
        if (r == 0) ap2_fail(c, "SETUP1 HTTP %d", status);
        ap2_mrp_close(c);
        return -1;
    }

    bp_arena a1;
    bp_val *r1 = bp_parse(&a1, rb, rl);
    uint64_t event_port = 0;
    int ep_ok = r1 && bp_get_uint(r1, "eventPort", &event_port) == 0;
    bp_free(&a1);
    free(rb);
    if (!ep_ok || event_port == 0 || event_port > 65535) {
        ap2_mrp_close(c);
        return ap2_fail(c, "SETUP1 missing eventPort");
    }

    c->event_fd = plg_tcp_connect(host, (int)event_port, timeout_ms);
    if (c->event_fd < 0) { ap2_mrp_close(c); return ap2_fail(c, "event connect failed"); }
    {
        uint8_t eout[32], ein[32];
        atv_hkdf_sha512(c->shared_secret, 32, "Events-Salt", 11,
                        "Events-Read-Encryption-Key", 26, eout, 32);
        atv_hkdf_sha512(c->shared_secret, 32, "Events-Salt", 11,
                        "Events-Write-Encryption-Key", 27, ein, 32);
        hap_stream_enable(&c->event_hap, eout, ein);
        memset(eout, 0, sizeof eout);
        memset(ein, 0, sizeof ein);
    }

    rb = NULL; rl = 0;
    r = ap2_http_roundtrip(c, "RECORD", rtsp_url, NULL, 1, NULL, 0, &status, &rb, &rl, timeout_ms);
    free(rb);
    if (r < 0 || status != 200) {
        if (r == 0) ap2_fail(c, "RECORD HTTP %d", status);
        ap2_mrp_close(c);
        return -1;
    }

    uint8_t seed_bytes[8];
    if (plg_random(seed_bytes, 8) != 0) memset(seed_bytes, 0x77, 8);
    uint64_t seed = 0;
    for (int b = 0; b < 8; b++) seed = (seed << 8) | seed_bytes[b];
    char chan_uuid[40], cli_uuid[40];
    ap2_make_uuid_upper(chan_uuid);
    ap2_make_uuid_upper(cli_uuid);

    bp_writer w2;
    bpw_init(&w2);
    int sk[7], sv[7];
    i = 0;
    sk[i] = bpw_str(&w2, "controlType");          sv[i++] = bpw_uint(&w2, 2);
    sk[i] = bpw_str(&w2, "channelID");            sv[i++] = bpw_str(&w2, chan_uuid);
    sk[i] = bpw_str(&w2, "seed");                 sv[i++] = bpw_uint(&w2, seed);
    sk[i] = bpw_str(&w2, "clientUUID");           sv[i++] = bpw_str(&w2, cli_uuid);
    sk[i] = bpw_str(&w2, "type");                 sv[i++] = bpw_uint(&w2, 130);
    sk[i] = bpw_str(&w2, "wantsDedicatedSocket"); sv[i++] = bpw_bool(&w2, 1);
    sk[i] = bpw_str(&w2, "clientTypeUUID");       sv[i++] = bpw_str(&w2, "1910A70F-DBC0-4242-AF95-115DB30604E1");
    int s_dict = bpw_dict(&w2, sk, sv, (size_t)i);
    int s_arr = bpw_array(&w2, &s_dict, 1);
    int rk = bpw_str(&w2, "streams");
    int root2 = bpw_dict(&w2, &rk, &s_arr, 1);
    atv_buf_t bp2 = {0};
    if (bpw_finish(&w2, root2, &bp2) < 0) {
        bpw_free(&w2); atv_buf_free(&bp2); ap2_mrp_close(c);
        return ap2_fail(c, "setup2 encode");
    }
    bpw_free(&w2);

    rb = NULL; rl = 0;
    r = ap2_http_roundtrip(c, "SETUP", rtsp_url, "application/x-apple-binary-plist", 1,
                           bp2.p, bp2.len, &status, &rb, &rl, timeout_ms);
    atv_buf_free(&bp2);
    if (r < 0 || status != 200) {
        free(rb);
        if (r == 0) ap2_fail(c, "SETUP2 HTTP %d", status);
        ap2_mrp_close(c);
        return -1;
    }

    bp_arena a2;
    bp_val *r2 = bp_parse(&a2, rb, rl);
    const bp_val *streams = r2 ? bp_get(r2, "streams") : NULL;
    const bp_val *s0 = streams ? bp_idx(streams, 0) : NULL;
    uint64_t data_port = 0;
    int dp_ok = s0 && bp_get_uint(s0, "dataPort", &data_port) == 0;
    bp_free(&a2);
    free(rb);
    if (!dp_ok || data_port == 0 || data_port > 65535) {
        ap2_mrp_close(c);
        return ap2_fail(c, "SETUP2 missing dataPort");
    }

    c->data_fd = plg_tcp_connect(host, (int)data_port, timeout_ms);
    if (c->data_fd < 0) { ap2_mrp_close(c); return ap2_fail(c, "data connect failed"); }
    {
        char ds_salt[48];
        int slen = snprintf(ds_salt, sizeof ds_salt, "DataStream-Salt%llu", (unsigned long long)seed);
        uint8_t dout[32], din[32];
        atv_hkdf_sha512(c->shared_secret, 32, ds_salt, (size_t)slen,
                        "DataStream-Output-Encryption-Key", 32, dout, 32);
        atv_hkdf_sha512(c->shared_secret, 32, ds_salt, (size_t)slen,
                        "DataStream-Input-Encryption-Key", 31, din, 32);
        hap_stream_enable(&c->data_hap, dout, din);
        memset(dout, 0, sizeof dout);
        memset(din, 0, sizeof din);
    }

    c->connected = 1;
    c->last_feedback_ms = plg_mono_ms();

    char req1[40], uid1[40], uid2[40], req2[40], uid3[40], req3[40], uid4[40];
    ap2_make_uuid_upper(req1); ap2_make_uuid_upper(uid1);
    ap2_make_uuid_upper(uid2);
    ap2_make_uuid_upper(req2); ap2_make_uuid_upper(uid3);
    ap2_make_uuid_upper(req3); ap2_make_uuid_upper(uid4);

    /* Step A: DEVICE_INFO (wait for reply before sending subsequent MRP messages) */
    atv_buf_t pb = {0};
    mrp_build_device_info(&pb, client_id, name, req1, uid1);
    r = ap2_ds_send_pb(c, &pb);
    atv_buf_free(&pb);
    if (r < 0) { ap2_mrp_close(c); return ap2_fail(c, "MRP DEVICE_INFO send failed"); }

    int wr = ap2_wait_mrp_reply(c, req1, MRP_DEVICE_INFO, timeout_ms);
    if (wr < 0) { ap2_mrp_close(c); return -1; }
    if (wr == 1) {
        printf("[mrp] DEVICE_INFO reply timed out after %d ms (continuing)\n", timeout_ms);
        fflush(stdout);
    }

    /* Step B: SET_CONNECTION_STATE (Connected=2) */
    memset(&pb, 0, sizeof pb);
    mrp_build_set_connection_state(&pb, uid2);
    r = ap2_ds_send_pb(c, &pb);
    atv_buf_free(&pb);
    if (r < 0) { ap2_mrp_close(c); return ap2_fail(c, "MRP SET_CONNECTION_STATE send failed"); }

    /* Step C: CLIENT_UPDATES_CONFIG (pyatv field polarity: field 1=1, field 2=0 subscribes to Now Playing without raw artwork) */
    memset(&pb, 0, sizeof pb);
    mrp_build_client_updates_config(&pb, 0, 1, req2, uid3);
    r = ap2_ds_send_pb(c, &pb);
    atv_buf_free(&pb);
    if (r < 0) { ap2_mrp_close(c); return ap2_fail(c, "MRP CLIENT_UPDATES_CONFIG send failed"); }

    wr = ap2_wait_mrp_reply(c, req2, 0, timeout_ms);
    if (wr < 0) { ap2_mrp_close(c); return -1; }

    /* Step D: GET_KEYBOARD_SESSION + brief drain for initial SET_STATE burst */
    memset(&pb, 0, sizeof pb);
    mrp_build_get_keyboard_session(&pb, req3, uid4);
    r = ap2_ds_send_pb(c, &pb);
    atv_buf_free(&pb);
    if (r < 0) { ap2_mrp_close(c); return ap2_fail(c, "MRP GET_KEYBOARD_SESSION send failed"); }

    wr = ap2_wait_mrp_reply(c, req3, 0, 1200);
    if (wr < 0) { ap2_mrp_close(c); return -1; }

    if (ap2_wait_mrp_reply(c, NULL, 0, 250) < 0) { ap2_mrp_close(c); return -1; }

    c->last_feedback_ms = plg_mono_ms();
    return 0;
}

ATV_AP2_FN int ap2_mrp_get_fds(ap2_mrp_conn *c, int fds[3]) {
    fds[0] = c->connected ? c->ctrl_fd : -1;
    fds[1] = c->connected ? c->event_fd : -1;
    fds[2] = c->connected ? c->data_fd : -1;
    return 3;
}

ATV_AP2_FN int ap2_mrp_service(ap2_mrp_conn *c, uint64_t now_ms) {
    if (!c->connected) return -1;

    if (c->ctrl_fd >= 0) {
        if (ap2_hap_recv_nb(c->ctrl_fd, &c->ctrl_hap) < 0) {
            ap2_fail(c, "AirPlay control closed");
            return -1;
        }
        int status = 0; uint8_t *rb = NULL; size_t rl = 0;
        while (ap2_parse_http_resp(&c->ctrl_hap, &status, &rb, &rl) == 1) free(rb);
    }
    if (c->event_fd >= 0) {
        if (ap2_hap_recv_nb(c->event_fd, &c->event_hap) < 0) {
            ap2_fail(c, "AirPlay event closed");
            return -1;
        }
        ap2_handle_event_channel(c);
    }
    if (c->data_fd >= 0) {
        if (ap2_hap_recv_nb(c->data_fd, &c->data_hap) < 0) {
            ap2_fail(c, "AirPlay data closed");
            return -1;
        }
        ap2_handle_data_channel(c);
    }

    if (now_ms - c->last_feedback_ms >= AP2_FEEDBACK_INTERVAL_MS) {
        c->last_feedback_ms = now_ms;
        char req[128];
        int hl = snprintf(req, sizeof req,
                          "POST /feedback RTSP/1.0\r\nCSeq: %u\r\nUser-Agent: AirPlay/320.20\r\n"
                          "Content-Length: 0\r\n\r\n", c->cseq++);
        if (hl > 0 && ap2_hap_send(c->ctrl_fd, &c->ctrl_hap, (const uint8_t *)req, (size_t)hl) < 0) {
            ap2_fail(c, "AirPlay feedback failed");
            return -1;
        }
    }
    return 0;
}

#endif
