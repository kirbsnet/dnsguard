#include <assert.h>
#include "../common/shared.h"

int main(void) {
    uint8_t a[4], b[4];
    assert(parse_ipv4("163.172.141.219", a) && a[3] == 219);
    const char *bad[] = { "", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.4 ", "a.b.c.d",
                          "0.0.0.0", "127.0.0.1", "224.0.0.1", "1..2.3", "1234.1.1.1" };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); i++) assert(!parse_ipv4(bad[i], a));

    GuardConfig c = { .enabled = true, .mode = MODE_CUSTOM }, d;
    strcpy(c.custom1, "192.168.100.100");
    assert(!config_servers(&c, a, b));
    strcpy(c.custom2, "10.0.0.2");
    assert(config_save("/tmp/dg.ini", &c));
    config_load("/tmp/dg.ini", &d);
    assert(d.enabled && d.mode == MODE_CUSTOM && !strcmp(d.custom1, c.custom1));
    config_load("/tmp/does-not-exist", &d);
    assert(!d.enabled && d.mode == MODE_USA);

    d.mode = MODE_USA;
    assert(config_servers(&d, a, b) && a[0] == 207 && b[0] == 163);
    d.mode = MODE_NOT_USA;
    assert(config_servers(&d, a, b) && a[0] == 163 && b[0] == 207);
    assert(sizeof(GuardStatus) <= 64);
    static uint8_t net[(NETWORK_MAX + 1) * NETWORK_ENTRY_SIZE];
    for (int e = 0; e < 2; e++) {
        uint8_t *entry = net + e * NETWORK_ENTRY_SIZE;
        entry[0x40] = 1;
        entry[0x50] = e ? 0x05 : 0x07;
        entry[0x1CC] = 0x78;
        entry[0x1CD] = 0x05;
    }
    assert(ipv6_scan(net, 1, true) == -1 && ipv6_scan(net, 3, true) == -1);
    assert(net[0x50] == 0x07);   /* nothing changed on a rejected list */
    assert(ipv6_scan(net, 2, false) == 2 && net[0x50] == 0x07);
    assert(ipv6_scan(net, 2, true) == 2 && net[0x50] == 0x03);
    assert(net[NETWORK_ENTRY_SIZE + 0x50] == 0x01);
    assert(ipv6_scan(net, 2, false) == 0);
    puts("all tests passed");
    return 0;
}
