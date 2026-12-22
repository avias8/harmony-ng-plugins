/* Unit self-check for denon-avr parsing, IAC stripping, exact mute match, zones, and input mapping. */
#include <assert.h>
#define DENON_AVR_TEST
#include "denon_avr.c"

int main(void) {
    assert(parse_vol_digits("45") == 450);
    assert(parse_vol_digits("455") == 455);
    assert(parse_vol_digits("00") == 0);
    assert(parse_vol_digits("98") == 980);
    assert(parse_vol_digits("985") == 985);
    assert(parse_vol_digits("UP") == -1);
    assert(parse_vol_digits("4") == -1);

    denon_dev_t d;
    memset(&d, 0, sizeof(d));
    d.zone = 1;
    d.sock = -1;
    d.power = -1;
    d.muted = -1;
    d.vol_tenths = -1;
    d.max_vol_tenths = DEFAULT_MAX_VOL_TENTHS;
    d.n_inputs = 2;
    strcpy(d.inputs[0].name, "Cable [Main]");
    strcpy(d.inputs[0].command, "InputCable");
    strcpy(d.inputs[1].name, "Blu-ray");
    strcpy(d.inputs[1].command, "InputBluRay");

    const unsigned char chunk1[] = { 0xFF, 0xFB, 0x01, 'P', 'W', 'O', 'N', '\r', 'Z', 'M' };
    const unsigned char chunk2[] = { 'O', 'N', '\r', 'M', 'V', 'M', 'A', 'X', ' ', '8', '0', '\r',
                                     'M', 'V', '4', '5', '5', '\r', 'M', 'U', 'O', 'N', '\r',
                                     'S', 'I', 'S', 'A', 'T', '/', 'C', 'B', 'L', '\r', '\n' };
    dev_rx_feed(&d, chunk1, sizeof(chunk1));
    dev_rx_feed(&d, chunk2, sizeof(chunk2));
    assert(d.available == 1);
    assert(d.power == 1);
    assert(d.max_vol_tenths == 800);
    assert(d.vol_tenths == 455);
    assert(d.muted == 1);
    assert(strcmp(d.input_code, "SAT/CBL") == 0);
    assert(strcmp(d.input_name, "Cable [Main]") == 0);

    /* ZMOFF turns Zone 1 off */
    dev_rx_feed(&d, (const unsigned char *)"ZMOFF\r", 6);
    assert(d.power == 0);

    /* PSMULTEQ must NOT clear a pending mute toggle */
    d.toggle_pending = 2;
    d.toggle_until_ms = plg_mono_ms() + 5000;
    dev_rx_feed(&d, (const unsigned char *)"PSMULTEQ:AUDYSSEY\r", 18);
    assert(d.toggle_pending == 2);
    dev_rx_feed(&d, (const unsigned char *)"MUOFF\r", 6);
    assert(d.toggle_pending == 0 && d.muted == 0);

    /* Exact mute helpers */
    assert(is_exact_mute_line(1, "MUON") && !is_exact_mute_line(1, "PSMULTEQ:FLAT"));
    assert(is_exact_mute_line(2, "Z2MUOFF") && !is_exact_mute_line(2, "MUOFF"));

    /* Zone 2 messages */
    denon_dev_t z2;
    memset(&z2, 0, sizeof(z2));
    z2.zone = 2;
    z2.sock = -1;
    z2.power = -1;
    z2.muted = -1;
    z2.vol_tenths = -1;
    z2.max_vol_tenths = DEFAULT_MAX_VOL_TENTHS;
    dev_rx_feed(&z2, (const unsigned char *)"Z2ON\rZ2325\rZ2MUOFF\rZ2BD\rZ2QUICK1\r", 34);
    assert(z2.power == 1 && z2.vol_tenths == 325 && z2.muted == 0);
    assert(strcmp(z2.input_code, "BD") == 0 && strcmp(z2.input_name, "InputBluRay") == 0);

    /* PowerOff -> ZMOFF, SystemStandby -> PWSTANDBY, Volume 50% of 80 -> MV40 */
    char cmd[64];
    assert(build_ascii_command(1, 800, "PowerOff", 0, cmd, sizeof(cmd)) == 0 && strcmp(cmd, "ZMOFF") == 0);
    assert(build_ascii_command(1, 800, "SystemStandby", 0, cmd, sizeof(cmd)) == 0 && strcmp(cmd, "PWSTANDBY") == 0);
    assert(build_ascii_command(1, 800, "Volume", 50, cmd, sizeof(cmd)) == 0 && strcmp(cmd, "MV40") == 0);
    assert(build_ascii_command(1, 800, "Volume", 100, cmd, sizeof(cmd)) == 0 && strcmp(cmd, "MV80") == 0);
    assert(build_ascii_command(2, 980, "InputCable", 0, cmd, sizeof(cmd)) == 0 && strcmp(cmd, "Z2SAT/CBL") == 0);

    /* HTTP XML parsing */
    const char *xml = "<item><ZonePower><value>ON</value></ZonePower><MasterVolume><value>-34.5</value></MasterVolume>"
                      "<Mute><value>off</value></Mute><InputFuncSelect><value>BD</value></InputFuncSelect></item>";
    apply_http_xml(&d, xml);
    assert(d.power == 1 && d.vol_tenths == 455 && d.muted == 0 && strcmp(d.input_name, "Blu-ray") == 0);

    /* The receiver's own names: an answer shaped as an AVC-X3700H gives it, with the padding */
    const char *names = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n<rx>\n<cmd>\n<functionrename>\n"
        "<list>\n<name>CBL/SAT</name>\n<rename>DVR             </rename>\n</list>\n"
        "<list>\n<name>Blu-ray</name>\n<rename>Shield          </rename>\n</list>\n"
        "<list>\n<name>Media Player</name>\n<rename>Apple           </rename>\n</list>\n"
        "<list>\n<name>GAME</name>\n<rename>R&amp;B &lt;K\xc3\xbc""che&gt;</rename>\n</list>\n"
        "<list>\n<name>AUX1</name>\n<rename>DAB+            </rename>\n</list>\n"
        "<list>\n<name>AUX2</name>\n<rename>bad \xff</rename>\n</list>\n"
        "<list>\n<name>TUNER</name>\n<rename>    </rename>\n</list>\n"
        "<list>\n<name>NETWORK</name>\n<rename>HEOS Music</rename>\n</list>\n"
        "<list>\n<name>TV AUDIO</name>\n<rename>TV O/P          </rename>\n</list>\n"
        "</functionrename>\n</cmd>\n</rx>";
    denon_dev_t n;
    memset(&n, 0, sizeof(n));
    n.zone = 1;
    n.sock = -1;
    dev_rx_feed(&n, (const unsigned char *)"SIMPLAY\r", 8);
    assert(strcmp(n.input_name, "InputMediaPlayer") == 0);
    assert(apply_names_xml(&n, names) == 7); /* the empty and the not UTF-8 one are left out */
    assert(strcmp(n.input_name, "Apple") == 0);
    char nm[64];
    map_input_name(&n, "SAT/CBL", nm, sizeof(nm));
    assert(strcmp(nm, "DVR") == 0);
    map_input_name(&n, "GAME", nm, sizeof(nm));
    assert(strcmp(nm, "R&B <K\xc3\xbc""che>") == 0);
    map_input_name(&n, "NET", nm, sizeof(nm));
    assert(strcmp(nm, "HEOS Music") == 0);
    map_input_name(&n, "AUX2", nm, sizeof(nm));
    assert(strcmp(nm, "InputAux2") == 0);
    assert(strcmp(code_of_text(&n, "MPLAY"), "MPLAY") == 0);
    assert(strcmp(code_of_text(&n, "Media Player"), "MPLAY") == 0);
    assert(strcmp(code_of_text(&n, "Apple"), "MPLAY") == 0);
    assert(strcmp(code_of_text(&n, "Other"), "Other") == 0);
    /* the Hub's list: by command first, then by the receiver's name; not one of another input */
    n.n_inputs = 3;
    strcpy(n.inputs[0].name, "Shield");
    strcpy(n.inputs[0].command, "InputCable");
    strcpy(n.inputs[1].name, "dab+");
    strcpy(n.inputs[1].command, "Radio");
    strcpy(n.inputs[2].name, "Speakers");
    strcpy(n.inputs[2].command, "Input:AUX2");
    map_input_name(&n, "SAT/CBL", nm, sizeof(nm));
    assert(strcmp(nm, "Shield") == 0);
    map_input_name(&n, "BD", nm, sizeof(nm));
    assert(nm[0] == '\0');
    map_input_name(&n, "AUX1", nm, sizeof(nm));
    assert(strcmp(nm, "dab+") == 0);
    map_input_name(&n, "AUX2", nm, sizeof(nm));
    assert(strcmp(nm, "Speakers") == 0);
    assert(apply_names_xml(&n, "<rx><error>2</error></rx>") == -1 && n.n_names == 7);

    /* The state from AppCommand.xml */
    char st[512];
    const char *ac = "<rx>\n<cmd>\n<zone1>ON</zone1>\n<zone2>OFF</zone2>\n</cmd>\n<cmd>\n<zone1>\n<volume>-42.5</volume>\n"
                     "<disptype>ABSOLUTE</disptype>\n</zone1>\n<zone2>\n<volume>-40</volume>\n</zone2>\n</cmd>\n"
                     "<error>2</error>\n<cmd>\n<zone1>\n<source>BD</source>\n</zone1>\n<zone2>\n<source>SOURCE</source>\n"
                     "</zone2>\n</cmd>\n</rx>";
    assert(appcommand_status(&d, ac, st, sizeof(st)) == 0);
    assert(strcmp(st, "<ZonePower><value>ON</value></ZonePower><MasterVolume><value>-42.5</value></MasterVolume>"
                      "<InputFuncSelect><value>BD</value></InputFuncSelect>") == 0);
    assert(appcommand_status(&d, "<html></html>", st, sizeof(st)) == -1);

    /* Codes of the added commands */
    static const char *const want[][2] = {
        {"DirectionUp", "MNCUP"}, {"Select", "MNENT"}, {"Back", "MNRTN"}, {"Menu", "MNMEN ON"},
        {"InputAux2", "SIAUX2"}, {"InputHEOS", "SINET"}, {"QuickSelect5", "MSQUICK5"}, {"Sleep30", "SLP030"},
        {"CinemaEQOn", "PSCINEMA EQ.ON"}, {"DynamicVolumeLight", "PSDYNVOL LIT"}, {"SoundModeNext", "MSRIGHT"},
        {"Raw:PSDEH LOW", "PSDEH LOW"},
    };
    for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
        assert(build_ascii_command(1, 980, want[i][0], 0, cmd, sizeof(cmd)) == 0 && strcmp(cmd, want[i][1]) == 0);
    }
    assert(build_ascii_command(2, 980, "QuickSelect1", 0, cmd, sizeof(cmd)) == 0 && strcmp(cmd, "Z2QUICK1") == 0);
    assert(build_ascii_command(3, 980, "SleepOff", 0, cmd, sizeof(cmd)) == 0 && strcmp(cmd, "Z3SLPOFF") == 0);

    printf("[+] denon-avr self-check passed\n");
    return 0;
}
