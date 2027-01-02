/* Host self-check for apple-tv:
 * - RFC 7748 X25519 test vector
 * - RFC 8032 Ed25519 test vector (keygen, sign, verify, tamper rejection)
 * - BearSSL ChaCha20-Poly1305 AEAD seal/open + tag tamper rejection
 * - 3072-bit SRP-6a client/server proof exchange (valid PIN + wrong PIN)
 * - TLV8 fragmented (>255B) encode/decode
 * - OPACK encode/decode + nested dict + back-reference lookup
 * - mDNS (_companion-link._tcp.local.) compressed response parser
 * - Command & app alias mapping
 */
#include <assert.h>
#define main apple_tv_main
#include "apple_tv.c"
#undef main

static void test_x25519(void) {
    uint8_t alice_sk[32], alice_pk[32], expect_pk[32];
    assert(hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", alice_sk, 32) == 0);
    assert(hex_decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", expect_pk, 32) == 0);
    atv_x25519_pub(alice_pk, alice_sk);
    assert(memcmp(alice_pk, expect_pk, 32) == 0);
}

static void test_ed25519(void) {
    uint8_t sk[32], pk[32], expect_pk[32], sig[64], expect_sig[64];
    assert(hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", sk, 32) == 0);
    assert(hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", expect_pk, 32) == 0);
    assert(hex_decode("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", expect_sig, 64) == 0);

    atv_ed25519_pubkey(pk, sk);
    assert(memcmp(pk, expect_pk, 32) == 0);

    atv_ed25519_sign(sig, (const uint8_t *)"", 0, sk, pk);
    assert(memcmp(sig, expect_sig, 64) == 0);
    assert(atv_ed25519_verify(sig, (const uint8_t *)"", 0, pk) == 0);

    /* Non-empty message round-trip and negative checks */
    const uint8_t msg[] = "harmony-ng-apple-tv";
    atv_ed25519_sign(sig, msg, sizeof(msg) - 1, sk, pk);
    assert(atv_ed25519_verify(sig, msg, sizeof(msg) - 1, pk) == 0);
    sig[10] ^= 0x01;
    assert(atv_ed25519_verify(sig, msg, sizeof(msg) - 1, pk) != 0);
    sig[10] ^= 0x01;
    uint8_t bad_msg[] = "harmony-ng-apple-tw";
    assert(atv_ed25519_verify(sig, bad_msg, sizeof(bad_msg) - 1, pk) != 0);
}

static void test_aead(void) {
    uint8_t key[32], nonce[12], aad[4] = {0x08, 0x00, 0x00, 0x1B};
    memset(key, 0xA5, sizeof(key));
    nonce_from_u64(nonce, 7);
    const uint8_t pt[] = "CompanionOPACK";
    uint8_t ct[sizeof(pt)], tag[16], dec[sizeof(pt)];
    atv_aead_seal(key, nonce, aad, sizeof(aad), pt, sizeof(pt), ct, tag);
    assert(atv_aead_open(key, nonce, aad, sizeof(aad), ct, sizeof(pt), tag, dec) == 0);
    assert(memcmp(dec, pt, sizeof(pt)) == 0);
    tag[0] ^= 0x80;
    assert(atv_aead_open(key, nonce, aad, sizeof(aad), ct, sizeof(pt), tag, dec) != 0);
}

static void test_srp(void) {
    srp_init();
    uint8_t salt[16];
    for (int i = 0; i < 16; i++) salt[i] = (uint8_t)(0x10 + i);

    /* Server computes x, v = g^x mod N, b, B = (k*v + g^b) mod N */
    br_sha512_context sc;
    uint8_t up[64], xh[64];
    br_sha512_init(&sc);
    br_sha512_update(&sc, "Pair-Setup:1234", 15);
    br_sha512_out(&sc, up);
    br_sha512_init(&sc);
    br_sha512_update(&sc, salt, 16);
    br_sha512_update(&sc, up, 64);
    br_sha512_out(&sc, xh);

    srp_bn_t bn_g, bn_x, bn_v, bn_b, bn_gb, bn_k, bn_kv, bn_B;
    srp_bn_zero(&bn_g); bn_g.w[0] = 5;
    srp_bn_from_be(&bn_x, xh, 64);
    srp_mod_exp(&bn_v, &bn_g, &bn_x);

    uint8_t b_priv[32];
    for (int i = 0; i < 32; i++) b_priv[i] = (uint8_t)(0x21 + i);
    srp_bn_from_be(&bn_b, b_priv, 32);
    srp_mod_exp(&bn_gb, &bn_g, &bn_b);

    uint8_t g_pad[SRP_BYTES], kh[64];
    memset(g_pad, 0, sizeof(g_pad));
    g_pad[SRP_BYTES - 1] = 5;
    br_sha512_init(&sc);
    br_sha512_update(&sc, s_srp_n_bytes, SRP_BYTES);
    br_sha512_update(&sc, g_pad, SRP_BYTES);
    br_sha512_out(&sc, kh);
    srp_bn_from_be(&bn_k, kh, 64);
    srp_mod_mul(&bn_kv, &bn_k, &bn_v);
    srp_bn_mod_add(&bn_B, &bn_kv, &bn_gb);

    uint8_t B_bytes[SRP_BYTES];
    srp_bn_to_be(&bn_B, B_bytes);

    atv_srp_client_t cli;
    memset(&cli, 0, sizeof(cli));
    for (int i = 0; i < 32; i++) cli.a_priv[i] = (uint8_t)(0x41 + i);
    assert(atv_srp_client_step(&cli, salt, 16, B_bytes, SRP_BYTES, "Pair-Setup", "1234") == 0);

    /* Server computes S = (A * v^u)^b mod N and K = H(S) */
    uint8_t uh[64];
    br_sha512_init(&sc);
    br_sha512_update(&sc, cli.A, SRP_BYTES);
    br_sha512_update(&sc, B_bytes, SRP_BYTES);
    br_sha512_out(&sc, uh);
    srp_bn_t bn_A, bn_u, bn_vu, bn_base, bn_S;
    srp_bn_from_be(&bn_A, cli.A, SRP_BYTES);
    srp_bn_from_be(&bn_u, uh, 64);
    srp_mod_exp(&bn_vu, &bn_v, &bn_u);
    srp_mod_mul(&bn_base, &bn_A, &bn_vu);
    srp_mod_exp(&bn_S, &bn_base, &bn_b);

    uint8_t srv_S[SRP_BYTES], srv_K[64];
    srp_bn_to_be(&bn_S, srv_S);
    atv_sha512(srv_S, SRP_BYTES, srv_K);
    assert(memcmp(srv_K, cli.K, 64) == 0);

    /* Wrong PIN produces different M1 / K; zero B is rejected */
    atv_srp_client_t bad_cli;
    memset(&bad_cli, 0, sizeof(bad_cli));
    memcpy(bad_cli.a_priv, cli.a_priv, 32);
    assert(atv_srp_client_step(&bad_cli, salt, 16, B_bytes, SRP_BYTES, "Pair-Setup", "9999") == 0);
    assert(memcmp(bad_cli.M1, cli.M1, 64) != 0);

    uint8_t zero_B[SRP_BYTES];
    memset(zero_B, 0, sizeof(zero_B));
    assert(atv_srp_client_step(&bad_cli, salt, 16, zero_B, SRP_BYTES, "Pair-Setup", "1234") != 0);
}

static void test_tlv_and_opack(void) {
    uint8_t big[384], got[400];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i & 0xFF);
    tlv_buf_t tlv;
    tlv_init(&tlv);
    assert(tlv_add_u8(&tlv, TLV_STATE, 3) == 0);
    assert(tlv_add(&tlv, TLV_PUBLIC_KEY, big, sizeof(big)) == 0);
    uint8_t st = 0;
    assert(tlv_get(tlv.buf, tlv.len, TLV_STATE, &st, 1) == 1 && st == 3);
    assert(tlv_get(tlv.buf, tlv.len, TLV_PUBLIC_KEY, got, sizeof(got)) == 384);
    assert(memcmp(got, big, 384) == 0);

    opack_buf_t op;
    opack_init(&op);
    assert(opack_dict_start(&op, 4) == 0);
    assert(opack_str(&op, "_i") == 0);
    assert(opack_str(&op, "_hidC") == 0);
    assert(opack_str(&op, "_t") == 0);
    assert(opack_int(&op, COMP_MSG_REQUEST) == 0);
    assert(opack_str(&op, "_x") == 0);
    assert(opack_int(&op, 0x12345678LL) == 0);
    assert(opack_str(&op, "_c") == 0);
    assert(opack_dict_start(&op, 2) == 0);
    assert(opack_str(&op, "_hidC") == 0);
    assert(opack_int(&op, HID_SELECT) == 0);
    assert(opack_str(&op, "_sid") == 0);
    assert(opack_int(&op, 0x1122334455667788LL) == 0);

    opack_doc_t doc;
    int root = opack_parse(&doc, op.buf, op.len);
    assert(root >= 0);
    const opack_node_t *ni = opack_dict_get(&doc, root, "_i");
    assert(ni && ni->type == OPACK_STR && ni->len == 5 && memcmp(ni->ptr, "_hidC", 5) == 0);
    const opack_node_t *nx = opack_dict_get(&doc, root, "_x");
    assert(nx && nx->type == OPACK_INT && nx->ival == 0x12345678LL);
    int cidx = opack_dict_get_idx(&doc, root, "_c");
    const opack_node_t *nsid = opack_dict_get(&doc, cidx, "_sid");
    assert(nsid && nsid->type == OPACK_INT && (uint64_t)nsid->ival == 0x1122334455667788ULL);

    /* The numbers are signed: each takes the smallest size that keeps its sign, and 0x07 is -1 */
    static const struct { int64_t v; size_t n; uint8_t b[9]; } num[] = {
        {-1, 1, {0x07}}, {0, 1, {0x08}}, {39, 1, {0x2F}}, {40, 2, {0x30, 40}}, {127, 2, {0x30, 0x7F}},
        {128, 3, {0x31, 0x80, 0}}, {255, 3, {0x31, 0xFF, 0}}, {256, 3, {0x31, 0, 1}}, {32767, 3, {0x31, 0xFF, 0x7F}},
        {32768, 5, {0x32, 0, 0x80, 0, 0}}, {65408, 5, {0x32, 0x80, 0xFF, 0, 0}}, {65535, 5, {0x32, 0xFF, 0xFF, 0, 0}},
        {INT32_MAX, 5, {0x32, 0xFF, 0xFF, 0xFF, 0x7F}}, {1LL << 31, 9, {0x33, 0, 0, 0, 0x80, 0, 0, 0, 0}},
        {-2, 2, {0x30, 0xFE}}, {-128, 2, {0x30, 0x80}}, {-129, 3, {0x31, 0x7F, 0xFF}}, {-32769, 5, {0x32, 0xFF, 0x7F, 0xFF, 0xFF}},
        {INT64_MIN, 9, {0x33, 0, 0, 0, 0, 0, 0, 0, 0x80}},
    };
    for (size_t i = 0; i < sizeof(num) / sizeof(num[0]); i++) {
        opack_init(&op);
        assert(opack_int(&op, num[i].v) == 0 && op.len == num[i].n && memcmp(op.buf, num[i].b, op.len) == 0);
        root = opack_parse(&doc, op.buf, op.len);
        assert(root >= 0 && doc.nodes[root].type == OPACK_INT && doc.nodes[root].ival == num[i].v);
    }

    /* Back-reference test: {"a":"hello","b":ref("hello")} -> E2 41 'a' 45 "hello" 41 'b' A2 */
    const uint8_t backref[] = {
        0xE2, 0x41, 'a', 0x45, 'h', 'e', 'l', 'l', 'o', 0x41, 'b', 0xA2
    };
    root = opack_parse(&doc, backref, sizeof(backref));
    assert(root >= 0);
    const opack_node_t *nb = opack_dict_get(&doc, root, "b");
    assert(nb && nb->type == OPACK_STR && nb->len == 5 && memcmp(nb->ptr, "hello", 5) == 0);
}

static void test_mdns_and_maps(void) {
    /* Minimal mDNS reply: SRV (_companion-link._tcp.local -> atv.local:49155) + A (atv.local -> 192.168.1.50) */
    static const uint8_t pkt[] = {
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        /* Answer 1: living._companion-link._tcp.local SRV port 49155 target atv.local */
        6, 'l','i','v','i','n','g',
        15, '_','c','o','m','p','a','n','i','o','n','-','l','i','n','k',
        4, '_','t','c','p',
        5, 'l','o','c','a','l', 0,
        0x00, 33, 0x00, 0x01, 0x00, 0x00, 0x00, 120,
        0x00, 12, /* rdlen: 6 + 4 + 2 */
        0x00, 0x00, 0x00, 0x00, 0xC0, 0x03, /* prio=0, weight=0, port=49155 */
        3, 'a','t','v', 0xC0, 0x28, /* atv.local (ptr to offset 40 = 0x28: 5 'l' 'o' 'c' 'a' 'l' 0) */
        /* Answer 2: atv.local A 192.168.1.50 */
        3, 'a','t','v', 0xC0, 0x28,
        0x00, 1, 0x00, 0x01, 0x00, 0x00, 0x00, 120,
        0x00, 4, 192, 168, 1, 50
    };
    struct in_addr ip;
    assert(inet_pton(AF_INET, "192.168.1.50", &ip) == 1);
    assert(atv_mdns_parse_reply(pkt, sizeof(pkt), ip.s_addr, "192.168.1.50", 0) == 49155);
    assert(atv_mdns_parse_reply(pkt, sizeof(pkt), 0, "atv.local", 0) == 49155);
    assert(atv_mdns_parse_reply(pkt, sizeof(pkt), 0, "other.local", 0) == 0);

    /* The SRV alone (no A record), as a direct unicast reply may carry: accepted only when it
     * came from the Apple TV's address */
    uint8_t srv_only[sizeof(pkt) - 19];
    memcpy(srv_only, pkt, sizeof(srv_only));
    srv_only[7] = 1; /* ANCOUNT */
    assert(atv_mdns_parse_reply(srv_only, sizeof(srv_only), ip.s_addr, "192.168.1.50", 0) == 0);
    assert(atv_mdns_parse_reply(srv_only, sizeof(srv_only), ip.s_addr, "192.168.1.50", 1) == 49155);

    assert(atv_map_command("DirectionUp") == HID_UP);
    assert(atv_map_command("Select") == HID_SELECT);
    assert(atv_map_command("PlayPause") == HID_PLAY_PAUSE);
    assert(atv_map_command("Siri") == HID_SIRI);
    assert(atv_map_command("Guide") == HID_GUIDE);
    assert(atv_map_command("FastForward") == HID_UNKNOWN);
    assert(atv_map_command("Nonexistent") == HID_UNKNOWN);
    assert(atv_map_media("FastForward") && atv_map_media("FastForward")->mcc == MCC_SKIP_BY &&
           atv_map_media("FastForward")->skip_s == 10);
    assert(atv_map_command("Rewind") == HID_UNKNOWN);
    assert(atv_map_media("Rewind") && atv_map_media("Rewind")->mcc == MCC_SKIP_BY &&
           atv_map_media("Rewind")->skip_s == -10);
    assert(atv_map_command("Next") == HID_UNKNOWN);
    assert(atv_map_media("Next") && atv_map_media("Next")->mcc == MCC_NEXT_TRACK);
    assert(atv_map_command("Previous") == HID_UNKNOWN);
    assert(atv_map_media("Previous") && atv_map_media("Previous")->mcc == MCC_PREVIOUS_TRACK);
    assert(atv_map_command("Fwd") == HID_UNKNOWN);
    assert(atv_map_media("Fwd") && atv_map_media("Fwd")->mcc == MCC_SKIP_BY &&
           atv_map_media("Fwd")->skip_s == 10);
    assert(atv_map_command("Rev") == HID_UNKNOWN);
    assert(atv_map_media("Rev") && atv_map_media("Rev")->mcc == MCC_SKIP_BY &&
           atv_map_media("Rev")->skip_s == -10);
    assert(atv_map_command("Prev") == HID_UNKNOWN);
    assert(atv_map_media("Prev") && atv_map_media("Prev")->mcc == MCC_PREVIOUS_TRACK);
    assert(atv_map_command("PageUp") == HID_UNKNOWN);
    assert(atv_map_command("Mute") == HID_MUTE);
    assert(atv_map_command("PageDown") == HID_UNKNOWN);
    assert(atv_map_command("ControlCenter") == HID_CONTROL_CENTER);

    assert(strcmp(atv_resolve_app("netflix"), "com.netflix.Netflix") == 0);
    assert(strcmp(atv_resolve_app("YouTube"), "com.google.ios.youtube") == 0);
    assert(strcmp(atv_resolve_app("com.custom.app"), "com.custom.app") == 0);
    assert(atv_resolve_app("unknown") == NULL);
}

static void assert_mrp_envelope_order(const atv_buf_t *pb, uint32_t expect_type, int expect_req_id) {
    assert(pb->len >= 40);
    assert(pb->p[0] == 0x08);
    mrp_pbr_t r = { pb->p, pb->len, 0 };
    uint32_t f, w, prev_f = 0;
    uint64_t u;
    const uint8_t *b;
    size_t bl;
    int saw_type = 0, saw_req = 0, saw_err0 = 0, saw_uid = 0;
    while (mrp_pbr_next(&r, &f, &w, &u, &b, &bl) > 0) {
        assert(f > prev_f);
        prev_f = f;
        if (f == 1 && w == 0) { assert(u == expect_type); saw_type = 1; }
        else if (f == 2 && w == 2) { assert(bl > 0); saw_req = 1; }
        else if (f == 4 && w == 0) { assert(u == 0); saw_err0 = 1; }
        else if (f == 85 && w == 2) { assert(bl == 36); saw_uid = 1; }
    }
    assert(r.pos == r.len);
    assert(saw_type && saw_err0 && saw_uid);
    assert(saw_req == expect_req_id);
}

static void mrp_make_player_path(atv_buf_t *pp, const char *bundle_id, const char *display_name) {
    atv_buf_t cli = {0};
    mrp_pb_str(&cli, 2, bundle_id);
    if (display_name && display_name[0]) mrp_pb_str(&cli, 7, display_name);
    mrp_pb_msg(pp, 2, &cli);
    atv_buf_free(&cli);
}

static void test_bplist_mrp_and_hap(void) {
    /* Binary plist roundtrip */
    bp_writer w;
    bpw_init(&w);
    int k0 = bpw_str(&w, "eventPort"), v0 = bpw_uint(&w, 55432);
    int k1 = bpw_str(&w, "flag"),      v1 = bpw_bool(&w, 1);
    int k2 = bpw_str(&w, "data"),      v2 = bpw_data(&w, (const uint8_t *)"\x01\x02\x03", 3);
    int ks[3] = { k0, k1, k2 }, vs[3] = { v0, v1, v2 };
    int root = bpw_dict(&w, ks, vs, 3);
    atv_buf_t out = {0};
    assert(bpw_finish(&w, root, &out) == 0);
    bpw_free(&w);

    bp_arena a;
    bp_val *r = bp_parse(&a, out.p, out.len);
    assert(r != NULL && r->type == BP_DICT);
    uint64_t port = 0;
    assert(bp_get_uint(r, "eventPort", &port) == 0 && port == 55432);
    const bp_val *fv = bp_get(r, "flag");
    assert(fv && fv->type == BP_BOOL && fv->u == 1);
    size_t dl = 0;
    const uint8_t *dp = bp_get_data(r, "data", &dl);
    assert(dp && dl == 3 && dp[0] == 1 && dp[2] == 3);
    bp_free(&a);
    atv_buf_free(&out);

    /* DataStream 32-byte header roundtrip */
    atv_buf_t ds = {0};
    ap2_ds_encode(&ds, "sync", "comm", 0x100000042ULL, (const uint8_t *)"hi", 2);
    uint32_t sz = 0; char ty[5], cm[5]; uint64_t sq = 0; const uint8_t *pl = NULL; size_t pln = 0;
    assert(ap2_ds_decode(ds.p, ds.len, &sz, ty, cm, &sq, &pl, &pln) == 1);
    assert(sz == 34 && strcmp(ty, "sync") == 0 && strcmp(cm, "comm") == 0);
    assert(sq == 0x100000042ULL && pln == 2 && memcmp(pl, "hi", 2) == 0);
    atv_buf_free(&ds);

    /* HAP 1024-byte framed ChaCha20-Poly1305 roundtrip (multi-block) */
    uint8_t k_a[32], k_b[32], msg[2500];
    for (int i = 0; i < 32; i++) { k_a[i] = (uint8_t)(i + 1); k_b[i] = (uint8_t)(0x80 + i); }
    for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i & 0xFF);
    hap_stream tx, rx;
    hap_stream_init(&tx); hap_stream_init(&rx);
    hap_stream_enable(&tx, k_a, k_b);
    hap_stream_enable(&rx, k_b, k_a);
    atv_buf_t ct = {0};
    assert(hap_stream_encrypt(&tx, msg, sizeof(msg), &ct) == 0);
    assert(hap_stream_decrypt_feed(&rx, ct.p, ct.len) == 0);
    assert(rx.plain_rx_len == sizeof(msg) && memcmp(rx.plain_rx, msg, sizeof(msg)) == 0);
    hap_stream_free(&tx); hap_stream_free(&rx);
    atv_buf_free(&ct);

    /* MRP outbound builders: verify ascending field order, errorCode=0, uniqueIdentifier (field 85) */
    const char *uid1 = "11111111-2222-4333-8444-555555555551";
    const char *req1 = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEE1";
    atv_buf_t pb = {0};
    mrp_build_device_info(&pb, uid1, "Theatre Hub", req1, uid1);
    assert_mrp_envelope_order(&pb, MRP_DEVICE_INFO, 1);
    atv_buf_free(&pb);

    memset(&pb, 0, sizeof pb);
    mrp_build_set_connection_state(&pb, uid1);
    assert_mrp_envelope_order(&pb, MRP_SET_CONNECTION_STATE, 0);
    atv_buf_free(&pb);

    memset(&pb, 0, sizeof pb);
    mrp_build_client_updates_config(&pb, 1, 0, req1, uid1);
    assert_mrp_envelope_order(&pb, MRP_CLIENT_UPDATES_CONFIG, 1);
    atv_buf_free(&pb);

    memset(&pb, 0, sizeof pb);
    mrp_build_get_keyboard_session(&pb, req1, uid1);
    assert_mrp_envelope_order(&pb, MRP_GET_KEYBOARD_SESSION, 1);
    atv_buf_free(&pb);

    /* Multi-client tracker test:
     * 1) Netflix Playing with queue location=1 (picks "Episode 2")
     * 2) PineBoard Stopped afterwards must NOT clobber Netflix
     * 3) UPDATE_CONTENT_ITEM updates elapsedTime without wiping title/artist
     * 4) Netflix Paused -> effective state Paused with "Episode 2"
     * 5) REMOVE_CLIENT(Netflix) -> effective state Stopped */
    mrp_tracker_t tr;
    mrp_tracker_init(&tr);

    atv_buf_t m0 = {0}, ci0 = {0}, m1 = {0}, ci1 = {0}, pq = {0}, pp = {0}, ss = {0}, full = {0}, wrapped = {0};
    mrp_pb_str(&m0, 1, "Episode 1");
    mrp_pb_str(&ci0, 1, "item-1");
    mrp_pb_msg(&ci0, 2, &m0);
    mrp_pb_str(&m1, 1, "Episode 2");
    mrp_pb_str(&m1, 7, "Sci-Fi Show");
    mrp_pb_str(&ci1, 1, "item-2");
    mrp_pb_msg(&ci1, 2, &m1);
    mrp_pb_uint(&pq, 1, 1); /* location = 1 */
    mrp_pb_msg(&pq, 2, &ci0);
    mrp_pb_msg(&pq, 2, &ci1);
    mrp_make_player_path(&pp, "com.netflix.Netflix", "");
    mrp_pb_msg(&ss, 3, &pq);
    mrp_pb_uint(&ss, 6, 1); /* Playing */
    mrp_pb_msg(&ss, 9, &pp);
    mrp_pb_envelope(&full, MRP_SET_STATE, NULL, 9, &ss, uid1);
    mrp_wrap_varint(&wrapped, full.p, full.len);
    assert(mrp_parse_stream_ex(&tr, wrapped.p, wrapped.len) == 1);
    assert(tr.np.changed == 1 && tr.np.state == NP_STATE_PLAYING);
    assert(strcmp(tr.np.title, "Episode 2") == 0);
    assert(strcmp(tr.np.artist, "Sci-Fi Show") == 0);
    assert(strcmp(tr.np.app, "Netflix") == 0);
    atv_buf_free(&m0); atv_buf_free(&ci0); atv_buf_free(&m1); atv_buf_free(&ci1);
    atv_buf_free(&pq); atv_buf_free(&pp); atv_buf_free(&ss); atv_buf_free(&full); atv_buf_free(&wrapped);

    /* SET_NOW_PLAYING_CLIENT -> com.netflix.Netflix */
    atv_buf_t cli = {0}, snpc = {0};
    memset(&full, 0, sizeof full); memset(&wrapped, 0, sizeof wrapped);
    mrp_pb_str(&cli, 2, "com.netflix.Netflix");
    mrp_pb_msg(&snpc, 1, &cli);
    mrp_pb_envelope(&full, MRP_SET_NOW_PLAYING_CLIENT, NULL, 50, &snpc, uid1);
    mrp_wrap_varint(&wrapped, full.p, full.len);
    assert(mrp_parse_stream_ex(&tr, wrapped.p, wrapped.len) == 1);
    assert(strcmp(tr.active_bundle, "com.netflix.Netflix") == 0);
    atv_buf_free(&cli); atv_buf_free(&snpc); atv_buf_free(&full); atv_buf_free(&wrapped);

    /* Idle PineBoard SET_STATE (Stopped) must NOT overwrite Netflix */
    memset(&pp, 0, sizeof pp); memset(&ss, 0, sizeof ss); memset(&full, 0, sizeof full); memset(&wrapped, 0, sizeof wrapped);
    mrp_make_player_path(&pp, "com.apple.PineBoard", "Home");
    mrp_pb_uint(&ss, 6, 3); /* Stopped */
    mrp_pb_msg(&ss, 9, &pp);
    mrp_pb_envelope(&full, MRP_SET_STATE, NULL, 9, &ss, uid1);
    mrp_wrap_varint(&wrapped, full.p, full.len);
    assert(mrp_parse_stream_ex(&tr, wrapped.p, wrapped.len) == 1);
    assert(tr.np.state == NP_STATE_PLAYING && strcmp(tr.np.title, "Episode 2") == 0 && strcmp(tr.np.app, "Netflix") == 0);
    atv_buf_free(&pp); atv_buf_free(&ss); atv_buf_free(&full); atv_buf_free(&wrapped);

    /* UPDATE_CONTENT_ITEM merges elapsedTime without wiping title/artist */
    double el = 42.0; uint64_t el_u = 0; memcpy(&el_u, &el, 8);
    atv_buf_t um = {0}, uci = {0}, upd = {0};
    memset(&pp, 0, sizeof pp); memset(&full, 0, sizeof full); memset(&wrapped, 0, sizeof wrapped);
    mrp_pb_tag(&um, 35, 1);
    uint8_t le[8];
    for (int i = 0; i < 8; i++) le[i] = (uint8_t)(el_u >> (8 * i));
    atv_buf_put(&um, le, 8);
    mrp_pb_str(&uci, 1, "item-2");
    mrp_pb_msg(&uci, 2, &um);
    mrp_make_player_path(&pp, "com.netflix.Netflix", "");
    mrp_pb_msg(&upd, 1, &uci);
    mrp_pb_msg(&upd, 2, &pp);
    mrp_pb_envelope(&full, MRP_UPDATE_CONTENT_ITEM, NULL, 60, &upd, uid1);
    mrp_wrap_varint(&wrapped, full.p, full.len);
    assert(mrp_parse_stream_ex(&tr, wrapped.p, wrapped.len) == 1);
    assert(tr.np.state == NP_STATE_PLAYING && (int)tr.np.elapsed_s == 42);
    assert(strcmp(tr.np.title, "Episode 2") == 0 && strcmp(tr.np.artist, "Sci-Fi Show") == 0);
    atv_buf_free(&um); atv_buf_free(&uci); atv_buf_free(&upd); atv_buf_free(&pp); atv_buf_free(&full); atv_buf_free(&wrapped);

    /* Netflix Paused */
    memset(&pp, 0, sizeof pp); memset(&ss, 0, sizeof ss); memset(&full, 0, sizeof full); memset(&wrapped, 0, sizeof wrapped);
    mrp_make_player_path(&pp, "com.netflix.Netflix", "");
    mrp_pb_uint(&ss, 6, 2); /* Paused */
    mrp_pb_msg(&ss, 9, &pp);
    mrp_pb_envelope(&full, MRP_SET_STATE, NULL, 9, &ss, uid1);
    mrp_wrap_varint(&wrapped, full.p, full.len);
    assert(mrp_parse_stream_ex(&tr, wrapped.p, wrapped.len) == 1);
    assert(tr.np.changed == 1 && tr.np.state == NP_STATE_PAUSED && strcmp(tr.np.title, "Episode 2") == 0);
    atv_buf_free(&pp); atv_buf_free(&ss); atv_buf_free(&full); atv_buf_free(&wrapped);

    /* REMOVE_CLIENT(Netflix) -> Stopped */
    memset(&cli, 0, sizeof cli); memset(&full, 0, sizeof full); memset(&wrapped, 0, sizeof wrapped);
    atv_buf_t rem = {0};
    mrp_pb_str(&cli, 2, "com.netflix.Netflix");
    mrp_pb_msg(&rem, 1, &cli);
    mrp_pb_envelope(&full, MRP_REMOVE_CLIENT, NULL, 57, &rem, uid1);
    mrp_wrap_varint(&wrapped, full.p, full.len);
    assert(mrp_parse_stream_ex(&tr, wrapped.p, wrapped.len) == 1);
    assert(tr.np.changed == 1 && tr.np.state == NP_STATE_STOPPED && tr.np.title[0] == '\0');
    assert(strcmp(mrp_friendly_app("com.netflix.Netflix"), "Netflix") == 0);
    assert(strcmp(mrp_friendly_app("com.crunchyroll.iphone"), "Crunchyroll") == 0);
    atv_buf_free(&cli); atv_buf_free(&rem); atv_buf_free(&full); atv_buf_free(&wrapped);

    /* Multi-message single-buffer burst must preserve tr.np.changed == 1 */
    mrp_tracker_t tr2;
    mrp_tracker_init(&tr2);
    atv_buf_t burst = {0}, npi = {0}, bss = {0}, bfull = {0}, pss = {0}, pfull = {0}, ack = {0};
    mrp_pb_str(&npi, 9, "Jingle Bells");
    mrp_pb_str(&npi, 2, "Joy Oladokun");
    memset(&pp, 0, sizeof pp);
    mrp_make_player_path(&pp, "com.apple.TVMusic", "Music");
    mrp_pb_msg(&bss, 1, &npi);
    mrp_pb_uint(&bss, 6, 1); /* Playing */
    mrp_pb_msg(&bss, 9, &pp);
    mrp_pb_envelope(&bfull, MRP_SET_STATE, NULL, 9, &bss, uid1);
    mrp_wrap_varint(&burst, bfull.p, bfull.len);

    memset(&pp, 0, sizeof pp);
    mrp_make_player_path(&pp, "com.apple.PineBoard", "Home");
    mrp_pb_uint(&pss, 6, 3); /* Stopped */
    mrp_pb_msg(&pss, 9, &pp);
    mrp_pb_envelope(&pfull, MRP_SET_STATE, NULL, 9, &pss, uid1);
    mrp_wrap_varint(&burst, pfull.p, pfull.len);

    mrp_pb_envelope(&ack, 0, req1, 0, NULL, uid1);
    mrp_wrap_varint(&burst, ack.p, ack.len);

    assert(mrp_parse_stream_ex(&tr2, burst.p, burst.len) == 3);
    assert(tr2.np.changed == 1 && tr2.np.state == NP_STATE_PLAYING);
    assert(strcmp(tr2.np.title, "Jingle Bells") == 0 && strcmp(tr2.np.artist, "Joy Oladokun") == 0);
    atv_buf_free(&burst); atv_buf_free(&npi); atv_buf_free(&bss); atv_buf_free(&bfull);
    atv_buf_free(&pp); atv_buf_free(&pss); atv_buf_free(&pfull); atv_buf_free(&ack);

    /* tvOS 27.2: SET_NOW_PLAYING_PLAYER (ext 51 wrapping PlayerPath in field 1) switches active client;
     * when foreground app stops, suspended background PAUSED app (Disney+) must NOT leak as active. */
    mrp_tracker_t tr3;
    mrp_tracker_init(&tr3);
    atv_buf_t dnpi = {0}, dss = {0}, dfull = {0}, dwrap = {0}, snpp = {0};
    memset(&pp, 0, sizeof pp);
    mrp_pb_str(&dnpi, 9, "Modern Family");
    mrp_make_player_path(&pp, "com.disney.disneyplus", "");
    mrp_pb_msg(&dss, 1, &dnpi);
    mrp_pb_uint(&dss, 6, 2); /* Paused */
    mrp_pb_msg(&dss, 9, &pp);
    mrp_pb_envelope(&dfull, MRP_SET_STATE, NULL, 9, &dss, uid1);
    mrp_wrap_varint(&dwrap, dfull.p, dfull.len);
    assert(mrp_parse_stream_ex(&tr3, dwrap.p, dwrap.len) == 1);
    atv_buf_free(&dnpi); atv_buf_free(&dss); atv_buf_free(&dfull); atv_buf_free(&dwrap);

    memset(&pp, 0, sizeof pp); memset(&full, 0, sizeof full); memset(&wrapped, 0, sizeof wrapped);
    mrp_make_player_path(&pp, "com.apple.TVMusic", "Music");
    mrp_pb_msg(&snpp, 1, &pp);
    mrp_pb_envelope(&full, MRP_SET_NOW_PLAYING_PLAYER, NULL, 51, &snpp, uid1);
    mrp_wrap_varint(&wrapped, full.p, full.len);
    assert(mrp_parse_stream_ex(&tr3, wrapped.p, wrapped.len) == 1);
    assert(strcmp(tr3.active_bundle, "com.apple.TVMusic") == 0);
    assert(tr3.np.state == NP_STATE_STOPPED && tr3.np.title[0] == '\0');
    atv_buf_free(&pp); atv_buf_free(&snpp); atv_buf_free(&full); atv_buf_free(&wrapped);
}

int main(void) {
    test_x25519();
    test_ed25519();
    test_aead();
    test_srp();
    test_tlv_and_opack();
    test_mdns_and_maps();
    test_bplist_mrp_and_hap();
    printf("[+] apple-tv self-check passed\n");
    return 0;
}
