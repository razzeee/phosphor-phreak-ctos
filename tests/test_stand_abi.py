import subprocess
import tempfile
import unittest
from pathlib import Path

from stand_harness import ROOT


class StandABI(unittest.TestCase):
    def run_shell(self, source):
        firmware = ROOT / "firmware"
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / "stand"
            subprocess.run(
                ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(firmware / "main"),
                 "-x", "c", "-", "-L", str(firmware), "-lphosphor", f"-Wl,-rpath,{firmware}",
                 "-o", str(program)],
                check=True, text=True, input=source)
            subprocess.run([program], check=True)

    def test_wifi_task_retries_scans_and_clears_the_old_address_when_switching(self):
        self.run_shell("""
#include "stand.h"
#include <assert.h>

static int scans;
static bool scan(void) { return ++scans > 1; }

int main(void) {
  StandWifi wifi;
  stand_wifi_init(&wifi, true, 0);
  StandWifiEvents events = {0};
  StandWifiAction action = stand_wifi_step(&wifi, events, scan, 0);
  assert(scans == 1 && !wifi.scanning && !action.join && !action.connect);
  stand_wifi_step(&wifi, events, scan, 250000);
  stand_wifi_step(&wifi, events, scan, 500000);
  assert(scans == 2 && wifi.scanning);
  events.scan_done = true;
  action = stand_wifi_step(&wifi, events, scan, 1000000);
  assert(action.join == STAND_NETWORK_TEST && !action.online && !action.connect);
  events.scan_done = false;
  events.dropped = true;
  action = stand_wifi_step(&wifi, events, scan, 3000000);
  assert(!action.connect);
  events.dropped = false;
  assert(stand_wifi_step(&wifi, events, scan, 5000000).connect);
  events.associated = events.addressed = true;
  action = stand_wifi_step(&wifi, events, scan, 301000000);
  assert(scans == 3 && action.online == STAND_NETWORK_TEST && !action.connect);
  events.scan_done = events.sees_venue = true;
  action = stand_wifi_step(&wifi, events, scan, 302000000);
  assert(action.join == STAND_NETWORK_40C3 && !action.online && !action.connect);
  events = (StandWifiEvents){0};
  action = stand_wifi_step(&wifi, events, scan, 362000000);
  assert(action.join == STAND_NETWORK_TEST && !action.connect);
}
""")

    def test_refused_venue_settings_prevent_join_even_with_a_scan_result(self):
        self.run_shell("""
#include "stand.h"
#include <assert.h>

int main(void) {
  StandWifi wifi;
  stand_wifi_init(&wifi, true, 0);
  StandWifiEvents events = {0};
  assert(stand_wifi_step(&wifi, events, NULL, 0).join == STAND_NETWORK_TEST);
  events.scan_done = events.sees_venue = true;
  assert(!stand_wifi_step(&wifi, events, NULL, 1000000).join);
}
""")

    def test_shell_and_rust_share_state_and_reinitialization_clears_it(self):
        self.run_shell("""
#include "stand.h"
#include <assert.h>
#include <string.h>

int main(void) {
  Stand stand;
  const uint8_t mac[6] = {1, 2, 3, 4, 5, 6};
  assert(sizeof(stand) == stand_size());
  assert(sizeof(StandWifi) == stand_wifi_size());
  assert(sizeof(StandStorage) == stand_storage_size());
  stand_init(&stand, mac);
  stand_boot_identity(&stand, 4, true, 12, 0);
  stand_network(&stand, STAND_NETWORK_TEST);
  stand_addresses(&stand, true, false, STAND_DNS_DHCP);
  assert(stand_download_offer(&stand, "boot", "boot", 7, 8192, 1));
  assert(stand_download_chunk(&stand, 7, 0, 4096, 2));
  assert(stand.download.active && stand.download.offset == 4096);
  assert(stand.display.number == 12 && stand.connection.ipv4);
  StandPollFields fields;
  stand_poll_fields(&stand, 3, &fields);
  assert(fields.network == STAND_NETWORK_TEST && fields.stand_number == 12);
  stand_hotspot(&stand);
  stand_init(&stand, mac);
  assert(!memcmp(mac, stand.mac, sizeof(mac)));
  assert(!stand.download.active && !stand.download.offset && !stand.test_seen);
  assert(!stand.display.hotspot && stand.display.level == 25 && !stand.display.number);
  assert(!stand.connection.ipv4 && !stand.connection.network);
}
""")
