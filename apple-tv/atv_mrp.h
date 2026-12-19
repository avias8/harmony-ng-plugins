/* Minimal Apple MediaRemoteProtocol (MRP) protobuf codec for Now Playing state.
 * Header-only, zero libm dependency. */
#ifndef ATV_MRP_H
#define ATV_MRP_H

#include "atv_bplist.h"
#include <stdio.h>
#include <string.h>

#define ATV_MRP_FN static __attribute__((unused))
#define MRP_MAX_CLIENTS 12

enum {
    MRP_SET_STATE = 4,
    MRP_DEVICE_INFO = 15,
    MRP_CLIENT_UPDATES_CONFIG = 16,
    MRP_GET_KEYBOARD_SESSION = 24,
    MRP_PLAYBACK_QUEUE_REQUEST = 32,
    MRP_SET_CONNECTION_STATE = 38,
    MRP_SET_NOW_PLAYING_CLIENT = 46,
    MRP_SET_NOW_PLAYING_PLAYER = 47,
    MRP_REMOVE_CLIENT = 53,
    MRP_REMOVE_PLAYER = 54,
    MRP_UPDATE_CLIENT = 55,
    MRP_UPDATE_CONTENT_ITEM = 56,
    MRP_UPDATE_ACTIVE_SYSTEM_ENDPOINT = 77,
    MRP_CONFIGURE_CONNECTION = 120
};

enum {
    NP_STATE_STOPPED = 0,
    NP_STATE_PLAYING = 1,
    NP_STATE_PAUSED  = 2,
    NP_STATE_LOADING = 3
};

typedef struct {
    int state;
    char title[128];
    char artist[128];
    char album[128];
    char app[64];
    char bundle_id[96];
    double duration_s;
    double elapsed_s;
    int changed;
} mrp_now_playing_t;

typedef struct {
    int used;
    char bundle_id[96];
    char app[64];
    char item_id[96];
    int state;
    char title[128];
    char artist[128];
    char album[128];
    double duration_s;
    double elapsed_s;
    uint64_t seq;
} mrp_client_slot_t;

typedef struct {
    mrp_client_slot_t clients[MRP_MAX_CLIENTS];
    char active_bundle[96];
    int saw_now_playing_client;
    uint64_t tick;
    mrp_now_playing_t np;
    uint64_t last_type;
    uint64_t last_err;
    char last_id[64];
    uint32_t rx_total;
} mrp_tracker_t;

ATV_MRP_FN const char *mrp_state_str(int st) {
    switch (st) {
    case NP_STATE_PLAYING: return "playing";
    case NP_STATE_PAUSED:  return "paused";
    case NP_STATE_LOADING: return "loading";
    default:               return "stopped";
    }
}

ATV_MRP_FN void mrp_pb_varint(atv_buf_t *b, uint64_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7F);
        v >>= 7;
        if (v) byte |= 0x80;
        atv_buf_byte(b, byte);
    } while (v);
}

ATV_MRP_FN void mrp_pb_tag(atv_buf_t *b, uint32_t field, uint32_t wire) {
    mrp_pb_varint(b, ((uint64_t)field << 3) | wire);
}

ATV_MRP_FN void mrp_pb_uint(atv_buf_t *b, uint32_t field, uint64_t v) {
    mrp_pb_tag(b, field, 0);
    mrp_pb_varint(b, v);
}

ATV_MRP_FN void mrp_pb_str(atv_buf_t *b, uint32_t field, const char *s) {
    size_t n = strlen(s);
    mrp_pb_tag(b, field, 2);
    mrp_pb_varint(b, n);
    atv_buf_put(b, s, n);
}

ATV_MRP_FN void mrp_pb_msg(atv_buf_t *b, uint32_t field, const atv_buf_t *sub) {
    mrp_pb_tag(b, field, 2);
    mrp_pb_varint(b, sub->len);
    if (sub->len) atv_buf_put(b, sub->p, sub->len);
}

/* Encode a ProtocolMessage envelope in strict ascending field-number order:
 * 1: type, [2: identifier], 4: errorCode=0, [ext_field: ext_body], 85: uniqueIdentifier. */
ATV_MRP_FN void mrp_pb_envelope(atv_buf_t *out, uint32_t type, const char *req_id,
                                uint32_t ext_field, const atv_buf_t *ext_body,
                                const char *unique_id) {
    mrp_pb_uint(out, 1, type);
    if (req_id && req_id[0]) mrp_pb_str(out, 2, req_id);
    mrp_pb_uint(out, 4, 0);
    if (ext_field > 0 && ext_body) mrp_pb_msg(out, ext_field, ext_body);
    if (unique_id && unique_id[0]) mrp_pb_str(out, 85, unique_id);
}

typedef struct {
    const uint8_t *p;
    size_t len, pos;
} mrp_pbr_t;

ATV_MRP_FN int mrp_pbr_varint(mrp_pbr_t *r, uint64_t *out) {
    uint64_t v = 0;
    int shift = 0;
    while (r->pos < r->len) {
        uint8_t b = r->p[r->pos++];
        v |= (uint64_t)(b & 0x7F) << shift;
        if (!(b & 0x80)) { *out = v; return 0; }
        shift += 7;
        if (shift >= 70) return -1;
    }
    return -1;
}

ATV_MRP_FN int mrp_pbr_next(mrp_pbr_t *r, uint32_t *field, uint32_t *wire, uint64_t *u,
                            const uint8_t **bytes, size_t *blen) {
    if (r->pos >= r->len) return 0;
    uint64_t tag = 0;
    if (mrp_pbr_varint(r, &tag) < 0) return -1;
    *field = (uint32_t)(tag >> 3);
    *wire = (uint32_t)(tag & 7);
    *u = 0;
    *bytes = NULL;
    *blen = 0;
    switch (*wire) {
    case 0:
        return mrp_pbr_varint(r, u) < 0 ? -1 : 1;
    case 1:
        if (r->pos + 8 > r->len) return -1;
        *u = (uint64_t)r->p[r->pos]
           | ((uint64_t)r->p[r->pos + 1] << 8)
           | ((uint64_t)r->p[r->pos + 2] << 16)
           | ((uint64_t)r->p[r->pos + 3] << 24)
           | ((uint64_t)r->p[r->pos + 4] << 32)
           | ((uint64_t)r->p[r->pos + 5] << 40)
           | ((uint64_t)r->p[r->pos + 6] << 48)
           | ((uint64_t)r->p[r->pos + 7] << 56);
        r->pos += 8;
        return 1;
    case 2: {
        uint64_t n = 0;
        if (mrp_pbr_varint(r, &n) < 0 || n > r->len - r->pos) return -1;
        *bytes = r->p + r->pos;
        *blen = (size_t)n;
        r->pos += (size_t)n;
        return 1;
    }
    case 5:
        if (r->pos + 4 > r->len) return -1;
        *u = (uint64_t)r->p[r->pos]
           | ((uint64_t)r->p[r->pos + 1] << 8)
           | ((uint64_t)r->p[r->pos + 2] << 16)
           | ((uint64_t)r->p[r->pos + 3] << 24);
        r->pos += 4;
        return 1;
    default:
        return -1;
    }
}

ATV_MRP_FN double mrp_u64_to_double(uint64_t u) {
    double d;
    memcpy(&d, &u, 8);
    return d;
}

ATV_MRP_FN float mrp_u32_to_float(uint32_t u) {
    float f;
    memcpy(&f, &u, 4);
    return f;
}

ATV_MRP_FN void mrp_copy_str(char *dst, size_t dst_sz, const uint8_t *src, size_t len) {
    char tmp[128];
    size_t n = len < dst_sz - 1 ? len : dst_sz - 1;
    if (n >= sizeof(tmp)) n = sizeof(tmp) - 1;
    if (n) memcpy(tmp, src, n);
    tmp[n] = '\0';
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)tmp[i] < 0x20 || tmp[i] == 0x7f) tmp[i] = ' ';
    }
    strncpy(dst, tmp, dst_sz - 1);
    dst[dst_sz - 1] = '\0';
}

ATV_MRP_FN void mrp_set_str(char *dst, size_t dst_sz, const char *s) {
    if (!s) s = "";
    strncpy(dst, s, dst_sz - 1);
    dst[dst_sz - 1] = '\0';
}

ATV_MRP_FN void mrp_np_clear(mrp_now_playing_t *np) {
    memset(np, 0, sizeof *np);
}

ATV_MRP_FN void mrp_tracker_init(mrp_tracker_t *tr) {
    memset(tr, 0, sizeof *tr);
}

ATV_MRP_FN const char *mrp_friendly_app(const char *bid) {
    if (!bid || !bid[0]) return "";
    if (!strcmp(bid, "com.apple.TVWatchList") || !strcmp(bid, "com.apple.TVShows") || !strcmp(bid, "com.apple.TVMovies")) return "Apple TV";
    if (!strcmp(bid, "com.apple.TVMusic")) return "Music";
    if (!strcmp(bid, "com.apple.podcasts")) return "Podcasts";
    if (!strcmp(bid, "com.netflix.Netflix")) return "Netflix";
    if (!strcmp(bid, "com.google.ios.youtube")) return "YouTube";
    if (!strcmp(bid, "com.google.ios.youtubemusic")) return "YouTube Music";
    if (!strcmp(bid, "com.disney.disneyplus")) return "Disney+";
    if (!strcmp(bid, "com.amazon.aiv.AIVApp")) return "Prime Video";
    if (!strcmp(bid, "com.hbo.hbonow") || !strcmp(bid, "com.wbd.stream")) return "Max";
    if (!strcmp(bid, "com.plexapp.plex")) return "Plex";
    if (!strcmp(bid, "com.spotify.client")) return "Spotify";
    if (!strcmp(bid, "com.hulu.plus")) return "Hulu";
    if (!strcmp(bid, "com.peacocktv.peacock")) return "Peacock";
    if (!strcmp(bid, "com.cbs.ott")) return "Paramount+";
    if (!strcmp(bid, "tv.twitch")) return "Twitch";
    if (!strcmp(bid, "org.xbmc.kodi-tvos")) return "Kodi";
    if (!strcmp(bid, "com.firecore.infuse")) return "Infuse";
    if (!strcmp(bid, "com.crunchyroll.iphone")) return "Crunchyroll";
    return bid;
}

ATV_MRP_FN void mrp_build_device_info(atv_buf_t *out, const char *client_id, const char *name,
                                      const char *req_id, const char *unique_id) {
    atv_buf_t info = {0};
    mrp_pb_str(&info, 1, client_id);
    mrp_pb_str(&info, 2, name && name[0] ? name : "Harmony-NG Hub");
    mrp_pb_str(&info, 3, "iPhone");
    mrp_pb_str(&info, 4, "20H19");
    mrp_pb_str(&info, 5, "com.apple.TVRemote");
    mrp_pb_str(&info, 6, "344.28");
    mrp_pb_uint(&info, 7, 1);
    mrp_pb_uint(&info, 8, 108);
    mrp_pb_uint(&info, 9, 1);
    mrp_pb_uint(&info, 10, 1);
    mrp_pb_uint(&info, 11, 1);
    mrp_pb_str(&info, 12, "com.apple.TVMusic");
    mrp_pb_uint(&info, 13, 1);
    mrp_pb_uint(&info, 14, 1);
    mrp_pb_uint(&info, 15, 1);
    mrp_pb_uint(&info, 17, 2);
    mrp_pb_uint(&info, 21, 1);
    mrp_pb_uint(&info, 22, 1);

    mrp_pb_envelope(out, MRP_DEVICE_INFO, req_id, 20, &info, unique_id);
    atv_buf_free(&info);
}

ATV_MRP_FN void mrp_build_set_connection_state(atv_buf_t *out, const char *unique_id) {
    atv_buf_t sub = {0};
    mrp_pb_uint(&sub, 1, 2);
    mrp_pb_envelope(out, MRP_SET_CONNECTION_STATE, NULL, 42, &sub, unique_id);
    atv_buf_free(&sub);
}

ATV_MRP_FN void mrp_build_client_updates_config(atv_buf_t *out, int now_playing, int artwork,
                                                const char *req_id, const char *unique_id) {
    atv_buf_t sub = {0};
    mrp_pb_uint(&sub, 1, (uint64_t)(artwork ? 1 : 0));
    mrp_pb_uint(&sub, 2, (uint64_t)(now_playing ? 1 : 0));
    mrp_pb_uint(&sub, 3, 1);
    mrp_pb_uint(&sub, 4, 1);
    mrp_pb_uint(&sub, 5, 1);
    mrp_pb_envelope(out, MRP_CLIENT_UPDATES_CONFIG, req_id, 21, &sub, unique_id);
    atv_buf_free(&sub);
}

ATV_MRP_FN void mrp_build_get_keyboard_session(atv_buf_t *out, const char *req_id,
                                               const char *unique_id) {
    mrp_pb_envelope(out, MRP_GET_KEYBOARD_SESSION, req_id, 0, NULL, unique_id);
}

ATV_MRP_FN void mrp_wrap_varint(atv_buf_t *out, const uint8_t *pb, size_t len) {
    mrp_pb_varint(out, len);
    if (len) atv_buf_put(out, pb, len);
}

ATV_MRP_FN mrp_client_slot_t *mrp_find_slot(mrp_tracker_t *tr, const char *bundle_id, int create) {
    const char *key = (bundle_id && bundle_id[0]) ? bundle_id : "_default";
    for (int i = 0; i < MRP_MAX_CLIENTS; i++) {
        if (tr->clients[i].used && strcmp(tr->clients[i].bundle_id, key) == 0)
            return &tr->clients[i];
    }
    if (!create) return NULL;

    int best = -1;
    uint64_t oldest = UINT64_MAX;
    for (int i = 0; i < MRP_MAX_CLIENTS; i++) {
        if (!tr->clients[i].used) { best = i; break; }
        /* Never evict active_bundle if avoidable */
        if (tr->active_bundle[0] && strcmp(tr->clients[i].bundle_id, tr->active_bundle) == 0)
            continue;
        if (tr->clients[i].seq < oldest) {
            oldest = tr->clients[i].seq;
            best = i;
        }
    }
    if (best < 0) best = 0;
    mrp_client_slot_t *s = &tr->clients[best];
    memset(s, 0, sizeof *s);
    s->used = 1;
    mrp_set_str(s->bundle_id, sizeof s->bundle_id, key);
    if (bundle_id && bundle_id[0]) {
        mrp_set_str(s->app, sizeof s->app, mrp_friendly_app(bundle_id));
    }
    return s;
}

ATV_MRP_FN void mrp_slot_clear_meta(mrp_client_slot_t *s) {
    s->item_id[0] = '\0';
    s->title[0] = '\0';
    s->artist[0] = '\0';
    s->album[0] = '\0';
    s->duration_s = 0;
    s->elapsed_s = 0;
}

ATV_MRP_FN void mrp_read_client_fields(const uint8_t *d, size_t len, char bid[96], char disp[64]) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 2 && bl > 0) mrp_copy_str(bid, 96, b, bl);
        else if (w == 2 && f == 7 && bl > 0) mrp_copy_str(disp, 64, b, bl);
    }
}

ATV_MRP_FN void mrp_read_player_path_fields(const uint8_t *d, size_t len, char bid[96], char disp[64]) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 2) mrp_read_client_fields(b, bl, bid, disp);
    }
}

ATV_MRP_FN void mrp_slot_apply_app(mrp_client_slot_t *s, const char *bid, const char *disp) {
    if (disp && disp[0]) {
        mrp_set_str(s->app, sizeof s->app, disp);
    } else if (bid && bid[0] && (!s->app[0] || strcmp(s->app, bid) == 0)) {
        mrp_set_str(s->app, sizeof s->app, mrp_friendly_app(bid));
    }
}

ATV_MRP_FN void mrp_parse_content_metadata(mrp_client_slot_t *s, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    int got_artist = 0;
    char subtitle[128] = {0}, series[128] = {0};
    int season = 0, episode = 0;

    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 1) mrp_copy_str(s->title, sizeof s->title, b, bl);
        else if (w == 2 && f == 2) mrp_copy_str(subtitle, sizeof subtitle, b, bl);
        else if (w == 2 && f == 6) mrp_copy_str(s->album, sizeof s->album, b, bl);
        else if (w == 2 && f == 7) { mrp_copy_str(s->artist, sizeof s->artist, b, bl); got_artist = 1; }
        else if (w == 2 && f == 8 && !got_artist) { mrp_copy_str(s->artist, sizeof s->artist, b, bl); got_artist = 1; }
        else if (w == 0 && f == 10) season = (int)u;
        else if (w == 0 && f == 11) episode = (int)u;
        else if (w == 1 && f == 14) {
            double dur = mrp_u64_to_double(u);
            if (dur >= 0) s->duration_s = dur;
        } else if (w == 1 && f == 35) {
            double el = mrp_u64_to_double(u);
            if (el >= 0) s->elapsed_s = el;
        } else if (w == 2 && f == 63) mrp_copy_str(series, sizeof series, b, bl);
    }
    if (!got_artist && !s->artist[0]) {
        if (series[0]) {
            char buf_s[128];
            if (season > 0 && episode > 0) snprintf(buf_s, sizeof buf_s, "%s S%dE%d", series, season, episode);
            else snprintf(buf_s, sizeof buf_s, "%s", series);
            mrp_set_str(s->artist, sizeof s->artist, buf_s);
        } else if (subtitle[0]) {
            mrp_set_str(s->artist, sizeof s->artist, subtitle);
        }
    }
}

ATV_MRP_FN void mrp_parse_content_item(mrp_client_slot_t *s, const uint8_t *d, size_t len, int is_update) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    char iid[96] = {0};
    const uint8_t *meta = NULL;
    size_t meta_len = 0;

    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 1) mrp_copy_str(iid, sizeof iid, b, bl);
        else if (w == 2 && f == 2) { meta = b; meta_len = bl; }
    }

    if (is_update) {
        /* Merge only when item id matches (or when no item id is currently tracked) */
        if (s->item_id[0] && iid[0] && strcmp(s->item_id, iid) != 0) return;
        if (!s->item_id[0] && iid[0]) mrp_set_str(s->item_id, sizeof s->item_id, iid);
    } else {
        if (iid[0] && s->item_id[0] && strcmp(s->item_id, iid) != 0) {
            mrp_slot_clear_meta(s);
        }
        if (iid[0]) mrp_set_str(s->item_id, sizeof s->item_id, iid);
    }
    if (meta && meta_len > 0) mrp_parse_content_metadata(s, meta, meta_len);
}

ATV_MRP_FN void mrp_parse_playback_queue(mrp_client_slot_t *s, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    int location = 0;
    int item_count = 0;

    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 0 && f == 1) location = (int)u;
        else if (w == 2 && f == 2) item_count++;
    }
    if (item_count == 0) {
        mrp_slot_clear_meta(s);
        return;
    }
    if (location < 0 || location >= item_count) location = 0;

    r.pos = 0;
    int idx = 0;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 2) {
            if (idx == location) {
                mrp_parse_content_item(s, b, bl, 0);
                break;
            }
            idx++;
        }
    }
}

ATV_MRP_FN void mrp_parse_now_playing_info(mrp_client_slot_t *s, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 1) mrp_copy_str(s->album, sizeof s->album, b, bl);
        else if (w == 2 && f == 2) mrp_copy_str(s->artist, sizeof s->artist, b, bl);
        else if (w == 1 && f == 3) {
            double dur = mrp_u64_to_double(u);
            if (dur >= 0) s->duration_s = dur;
        } else if (w == 1 && f == 4) {
            double el = mrp_u64_to_double(u);
            if (el >= 0) s->elapsed_s = el;
        } else if (w == 2 && f == 9) mrp_copy_str(s->title, sizeof s->title, b, bl);
    }
}

ATV_MRP_FN int mrp_map_playback_state(uint64_t mrp_state) {
    switch (mrp_state) {
    case 1: return NP_STATE_PLAYING;
    case 2: return NP_STATE_PAUSED;
    case 5: return NP_STATE_LOADING;
    case 3:
    case 4:
    default:
        return NP_STATE_STOPPED;
    }
}

ATV_MRP_FN void mrp_parse_set_state(mrp_tracker_t *tr, const uint8_t *d, size_t len) {
    mrp_pbr_t r = { d, len, 0 };
    uint32_t f, w;
    uint64_t u;
    const uint8_t *b;
    size_t bl;

    char bid[96] = {0}, disp[64] = {0}, ss_disp[64] = {0};
    /* Pre-scan playerPath (and PlaybackQueue.playerPath fallback) so we bind to the right client */
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 9) mrp_read_player_path_fields(b, bl, bid, disp);
        else if (w == 2 && f == 5 && bl > 0) mrp_copy_str(ss_disp, sizeof ss_disp, b, bl);
        else if (w == 2 && f == 3 && !bid[0]) {
            mrp_pbr_t qr = { b, bl, 0 };
            uint32_t qf, qw; uint64_t qu; const uint8_t *qb; size_t qbl;
            while (mrp_pbr_next(&qr, &qf, &qw, &qu, &qb, &qbl) > 0) {
                if (qw == 2 && qf == 5) mrp_read_player_path_fields(qb, qbl, bid, disp);
            }
        }
    }

    mrp_client_slot_t *s = mrp_find_slot(tr, bid, 1);
    mrp_slot_apply_app(s, bid, disp[0] ? disp : ss_disp);

    r.pos = 0;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (w == 2 && f == 1) mrp_parse_now_playing_info(s, b, bl);
        else if (w == 2 && f == 3) mrp_parse_playback_queue(s, b, bl);
        else if (w == 0 && f == 6) s->state = mrp_map_playback_state(u);
    }
    s->seq = ++tr->tick;
}

ATV_MRP_FN int mrp_slot_is_active(const mrp_client_slot_t *s) {
    if (!s || !s->used) return 0;
    if (s->state == NP_STATE_PLAYING) return 1;
    if (s->state == NP_STATE_PAUSED && s->title[0]) return 1;
    if (s->state == NP_STATE_LOADING && (s->title[0] || s->app[0])) return 1;
    return 0;
}

ATV_MRP_FN void mrp_resolve_effective(mrp_tracker_t *tr) {
    int prev_changed = tr->np.changed;
    const mrp_client_slot_t *best = NULL;

    /* 1. Prefer active_bundle when it is actively playing/paused-with-title/loading */
    if (tr->active_bundle[0]) {
        const mrp_client_slot_t *act = mrp_find_slot(tr, tr->active_bundle, 0);
        if (mrp_slot_is_active(act)) best = act;
    }

    /* 2. Fallback: most-recently-updated PLAYING slot */
    if (!best) {
        uint64_t best_seq = 0;
        for (int i = 0; i < MRP_MAX_CLIENTS; i++) {
            const mrp_client_slot_t *c = &tr->clients[i];
            if (c->used && c->state == NP_STATE_PLAYING && c->seq >= best_seq) {
                best = c; best_seq = c->seq;
            }
        }
    }

    /* 3. Only when active_bundle is unknown: allow PAUSED/LOADING fallbacks.
     * When active_bundle IS known and idle/stopped, do not leak suspended background apps. */
    if (!best && !tr->active_bundle[0]) {
        uint64_t best_seq = 0;
        for (int i = 0; i < MRP_MAX_CLIENTS; i++) {
            const mrp_client_slot_t *c = &tr->clients[i];
            if (c->used && c->state == NP_STATE_PAUSED && c->title[0] && c->seq >= best_seq) {
                best = c; best_seq = c->seq;
            }
        }
    }

    if (!best && !tr->active_bundle[0]) {
        uint64_t best_seq = 0;
        for (int i = 0; i < MRP_MAX_CLIENTS; i++) {
            const mrp_client_slot_t *c = &tr->clients[i];
            if (c->used && c->state == NP_STATE_LOADING && c->title[0] && c->seq >= best_seq) {
                best = c; best_seq = c->seq;
            }
        }
    }

    mrp_now_playing_t eff;
    memset(&eff, 0, sizeof eff);
    if (best) {
        eff.state = best->state;
        mrp_set_str(eff.title, sizeof eff.title, best->title);
        mrp_set_str(eff.artist, sizeof eff.artist, best->artist);
        mrp_set_str(eff.album, sizeof eff.album, best->album);
        mrp_set_str(eff.app, sizeof eff.app, best->app);
        mrp_set_str(eff.bundle_id, sizeof eff.bundle_id, best->bundle_id);
        eff.duration_s = best->duration_s;
        eff.elapsed_s = best->elapsed_s;
        /* Remote UI requires non-empty title; synthesize app name only while actively PLAYING */
        if (eff.state == NP_STATE_PLAYING && !eff.title[0] && eff.app[0]) {
            mrp_set_str(eff.title, sizeof eff.title, eff.app);
        }
    }

    int changed = (eff.state != tr->np.state) ||
                  strcmp(eff.title, tr->np.title) != 0 ||
                  strcmp(eff.artist, tr->np.artist) != 0 ||
                  strcmp(eff.album, tr->np.album) != 0 ||
                  strcmp(eff.app, tr->np.app) != 0 ||
                  strcmp(eff.bundle_id, tr->np.bundle_id) != 0 ||
                  (int)eff.duration_s != (int)tr->np.duration_s;
    if (!changed && eff.state != NP_STATE_STOPPED) {
        int diff = (int)eff.elapsed_s - (int)tr->np.elapsed_s;
        if (diff < 0) diff = -diff;
        if (diff >= 3) changed = 1;
    }

    tr->np = eff;
    tr->np.changed = prev_changed || changed;
}

ATV_MRP_FN int mrp_parse_message_ex(mrp_tracker_t *tr, const uint8_t *msg, size_t len) {
    if (!tr || !msg || !len) return -1;
    mrp_pbr_t r = { msg, len, 0 };
    uint32_t f, w;
    uint64_t u, type = 0, err = 0;
    const uint8_t *b;
    size_t bl;
    const uint8_t *ext_p = NULL;
    size_t ext_len = 0;
    char req_id[64] = {0};

    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        if (f == 1 && w == 0) type = u;
        else if (f == 2 && w == 2) mrp_copy_str(req_id, sizeof req_id, b, bl);
        else if (f == 4 && w == 0) err = u;
        else if (w == 2 && f >= 6 && f != 78 && f != 85) {
            ext_p = b; ext_len = bl;
        }
    }

    tr->last_type = type;
    tr->last_err = err;
    mrp_set_str(tr->last_id, sizeof tr->last_id, req_id);
    tr->rx_total++;

    switch (type) {
    case MRP_SET_STATE:
        if (ext_p) mrp_parse_set_state(tr, ext_p, ext_len);
        mrp_resolve_effective(tr);
        return 1;
    case MRP_UPDATE_CONTENT_ITEM:
        if (ext_p) {
            mrp_pbr_t sr = { ext_p, ext_len, 0 };
            char bid[96] = {0}, disp[64] = {0};
            while (mrp_pbr_next(&sr, &f, &w, &u, &b, &bl) > 0) {
                if (w == 2 && f == 2) mrp_read_player_path_fields(b, bl, bid, disp);
            }
            const char *key = bid[0] ? bid : tr->active_bundle;
            mrp_client_slot_t *s = mrp_find_slot(tr, key, 1);
            mrp_slot_apply_app(s, key, disp);
            sr.pos = 0;
            while (mrp_pbr_next(&sr, &f, &w, &u, &b, &bl) > 0) {
                if (w == 2 && f == 1) mrp_parse_content_item(s, b, bl, 1);
            }
            s->seq = ++tr->tick;
        }
        mrp_resolve_effective(tr);
        return 1;
    case MRP_SET_NOW_PLAYING_CLIENT:
        tr->saw_now_playing_client = 1;
        if (ext_p) {
            mrp_pbr_t sr = { ext_p, ext_len, 0 };
            char bid[96] = {0}, disp[64] = {0};
            while (mrp_pbr_next(&sr, &f, &w, &u, &b, &bl) > 0) {
                if (w == 2 && f == 1) mrp_read_client_fields(b, bl, bid, disp);
            }
            mrp_set_str(tr->active_bundle, sizeof tr->active_bundle, bid);
            if (bid[0]) {
                mrp_client_slot_t *s = mrp_find_slot(tr, bid, 1);
                mrp_slot_apply_app(s, bid, disp);
                s->seq = ++tr->tick;
            }
        }
        mrp_resolve_effective(tr);
        return 1;
    case MRP_SET_NOW_PLAYING_PLAYER:
        if (ext_p) {
            mrp_pbr_t sr = { ext_p, ext_len, 0 };
            char bid[96] = {0}, disp[64] = {0};
            while (mrp_pbr_next(&sr, &f, &w, &u, &b, &bl) > 0) {
                if (w == 2 && f == 1) mrp_read_player_path_fields(b, bl, bid, disp);
            }
            if (bid[0]) {
                if (!tr->saw_now_playing_client || !tr->active_bundle[0])
                    mrp_set_str(tr->active_bundle, sizeof tr->active_bundle, bid);
                mrp_client_slot_t *s = mrp_find_slot(tr, bid, 1);
                mrp_slot_apply_app(s, bid, disp);
                s->seq = ++tr->tick;
            }
        }
        mrp_resolve_effective(tr);
        return 1;
    case MRP_UPDATE_CLIENT:
        if (ext_p) {
            mrp_pbr_t sr = { ext_p, ext_len, 0 };
            char bid[96] = {0}, disp[64] = {0};
            while (mrp_pbr_next(&sr, &f, &w, &u, &b, &bl) > 0) {
                if (w == 2 && f == 1) mrp_read_client_fields(b, bl, bid, disp);
            }
            if (bid[0]) {
                mrp_client_slot_t *s = mrp_find_slot(tr, bid, 1);
                mrp_slot_apply_app(s, bid, disp);
                s->seq = ++tr->tick;
            }
        }
        mrp_resolve_effective(tr);
        return 1;
    case MRP_REMOVE_CLIENT:
        if (ext_p) {
            mrp_pbr_t sr = { ext_p, ext_len, 0 };
            char bid[96] = {0}, disp[64] = {0};
            while (mrp_pbr_next(&sr, &f, &w, &u, &b, &bl) > 0) {
                if (w == 2 && f == 1) mrp_read_client_fields(b, bl, bid, disp);
            }
            if (bid[0]) {
                mrp_client_slot_t *s = mrp_find_slot(tr, bid, 0);
                if (s) memset(s, 0, sizeof *s);
                if (strcmp(tr->active_bundle, bid) == 0) tr->active_bundle[0] = '\0';
            }
        }
        mrp_resolve_effective(tr);
        return 1;
    case MRP_REMOVE_PLAYER:
        if (ext_p) {
            mrp_pbr_t sr = { ext_p, ext_len, 0 };
            char bid[96] = {0}, disp[64] = {0};
            while (mrp_pbr_next(&sr, &f, &w, &u, &b, &bl) > 0) {
                if (w == 2 && f == 1) mrp_read_player_path_fields(b, bl, bid, disp);
            }
            if (bid[0]) {
                mrp_client_slot_t *s = mrp_find_slot(tr, bid, 0);
                if (s) {
                    s->state = NP_STATE_STOPPED;
                    mrp_slot_clear_meta(s);
                    s->seq = ++tr->tick;
                }
            }
        }
        mrp_resolve_effective(tr);
        return 1;
    default:
        return 0;
    }
}

ATV_MRP_FN int mrp_parse_stream_ex(mrp_tracker_t *tr, const uint8_t *data, size_t len) {
    size_t pos = 0;
    int count = 0;
    while (pos < len) {
        if (data[pos] == 0x08) {
            if (mrp_parse_message_ex(tr, data + pos, len - pos) < 0) return -1;
            count++;
            break;
        }
        mrp_pbr_t r = { data + pos, len - pos, 0 };
        uint64_t mlen = 0;
        if (mrp_pbr_varint(&r, &mlen) < 0 || mlen == 0 || mlen > r.len - r.pos) return -1;
        if (mrp_parse_message_ex(tr, data + pos + r.pos, (size_t)mlen) < 0) return -1;
        pos += r.pos + (size_t)mlen;
        count++;
    }
    return count;
}

#endif
