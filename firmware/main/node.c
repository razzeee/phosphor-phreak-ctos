/* ESP-IDF shell: Wi-Fi, NVS, the identity partition, the LED driver and the
 * FreeRTOS tasks. The stand's decisions live in the stand logic core
 * (stand.h); this file only forwards events into it and sends its frames to
 * the strip, and polls the Manager over HTTPS. Nothing listens for inbound
 * traffic, except the setup page while the BOOT hotspot runs. */
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include "cJSON.h"
#include "driver/rmt_tx.h"
#include "driver/gpio.h"
#include "esp_app_desc.h"
#include "esp_eap_client.h"
#include "esp_event.h"
#include "esp_http_client.h"
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
#include "esp_image_format.h"
#include "esp_secure_boot.h"
#include "esp_flash.h"
#endif
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/base64.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "nvs_flash.h"
#include "engine.h"
#include "stand.h"
#include "wifi_setup.h"

/* 40C3: WPA3-Enterprise (accepted down to WPA2-Enterprise), EAP-TTLS with
 * phase 2 PAP only, the shared login `outboundonly`, and the RADIUS server
 * checked against ISRG Root X1 and its name. Not secret: the same for every
 * guest. */
#define VENUE_SSID "40C3"
#define VENUE_LOGIN "outboundonly"
#define VENUE_RADIUS "radius.c3noc.net"
/* The CA buffer must stay in memory while the supplicant runs: it is
 * embedded, so it does. */
extern const uint8_t isrg_root_x1_start[] asm("_binary_isrg_root_x1_pem_start");
extern const uint8_t isrg_root_x1_end[] asm("_binary_isrg_root_x1_pem_end");

/* The Manager, by host name only, its certificate checked against ISRG Root X1
 * and Root YR and the host name, so renewals need no firmware change. */
#define MANAGER_POLL_URL "https://manager.phosphor-phreak.de/stand/v1/poll"
#define MANAGER_RANGE_URL "https://manager.phosphor-phreak.de/stand/v1/firmware/range"
extern const char manager_roots_start[] asm("_binary_manager_roots_pem_start");

static Stand stand;
static StandWifi wifi;
static StandStorage storage;
static uint8_t mac[6];
static atomic_bool pending_firmware;
/* Whether the identity record holds the stand's key. */
static bool has_key;
static char boot_id[17];
/* Wi-Fi as the event handler last saw it. */
static atomic_bool associated, has_ipv4, scan_done, dropped;
static nvs_handle_t store;
static esp_netif_t *station;
/* The stored test network; no SSID without one. */
static network_settings_t network;
/* The stand's own key, from the identity record, for signing polls. */
static uint8_t key[32];
static SemaphoreHandle_t mutex;
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
static SemaphoreHandle_t download_mutex;
static char running_hash[65];
static bool running_verified;
static atomic_bool download_available;
static uint64_t download_revision;
static char download_hash[65];
static uint32_t range_counter;
static bool download_verified, download_failed;
static const char *download_error;
static void firmware_offer(const cJSON *offer, const char *boot, int64_t local, bool visible);
static bool verify_application(const esp_partition_t *part, size_t expected, char hash[65],
                               const char *target_hash);
static StandTrialRecord trial_record;
static bool trial_storage_fault;
static bool restoration_marked;
static bool persist_trial(void *unused, const StandTrialRecord *record) {
  (void)unused;
  return nvs_set_blob(store, "fw_trial", record, sizeof(*record)) == ESP_OK &&
         nvs_commit(store) == ESP_OK;
}
static bool clear_usb_trial_key(void *unused, const char *key_name) {
  (void)unused;
  esp_err_t result = nvs_erase_key(store, key_name);
  return result == ESP_OK || result == ESP_ERR_NVS_NOT_FOUND;
}
static bool save_usb_receipt(void *unused, const uint8_t *receipt, size_t size) {
  (void)unused;
  return nvs_set_blob(store, "usb_done", receipt, size) == ESP_OK;
}
static bool usb_trial_keys_absent(void) {
  size_t size = 0;
  return nvs_get_blob(store, "fw_trial", NULL, &size) == ESP_ERR_NVS_NOT_FOUND &&
         nvs_get_str(store, "ota_seed", NULL, &size) == ESP_ERR_NVS_NOT_FOUND;
}
static bool commit_usb_trial(void *unused) { (void)unused; return nvs_commit(store) == ESP_OK; }
static bool consume_usb_trial(void *unused) {
  (void)unused;
  uint8_t consumed = 0;
  return esp_flash_write(NULL, &consumed, USB_TRIAL_MARKER_OFFSET, 1) == ESP_OK;
}
static bool usb_selectors_initial(void) {
  const esp_partition_t *part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                                         ESP_PARTITION_SUBTYPE_DATA_OTA, NULL);
  if (!part || part->size != 8192) return false;
  uint8_t bytes[256];
  for (size_t offset = 0; offset < part->size; offset += sizeof(bytes))
    if (esp_partition_read(part, offset, bytes, sizeof(bytes)) != ESP_OK ||
        !(offset ? stand_usb_erased(bytes, sizeof(bytes)) :
                   stand_usb_initial_selector(bytes, sizeof(bytes)))) return false;
  return true;
}
static void erase_trial(void) {
  esp_err_t erased = nvs_erase_key(store, "fw_trial");
  if ((erased == ESP_OK || erased == ESP_ERR_NVS_NOT_FOUND) && nvs_commit(store) == ESP_OK)
    memset(&trial_record, 0, sizeof(trial_record));
}
static bool active_slot_recorded(void) {
  esp_ota_img_states_t state;
  const esp_partition_t *running = esp_ota_get_running_partition();
  const esp_partition_t *selected = esp_ota_get_boot_partition();
  return running && selected && running->address == selected->address && !trial_storage_fault &&
         esp_ota_get_state_partition(running, &state) == ESP_OK && state == ESP_OTA_IMG_VALID;
}
static void reconcile_trial(void) {
  if (trial_storage_fault) return;
  stand_trial_reconcile(&trial_record, running_verified, running_hash, pending_firmware,
                        active_slot_recorded(), esp_ota_check_rollback_is_possible(), boot_id,
                        persist_trial, NULL);
  if (trial_record.phase == TRIAL_ROLLBACK && running_verified &&
      !strcmp(running_hash, trial_record.trial.sha256)) {
    char fallback_hash[65] = {0};
    const esp_partition_t *fallback = esp_ota_get_next_update_partition(NULL);
    bool verified = verify_application(fallback, 0, fallback_hash, NULL) &&
                    !strcmp(fallback_hash, trial_record.previous_hash);
    if (stand_trial_rollback_needed(&trial_record, running_verified, running_hash,
                                    esp_ota_check_rollback_is_possible(), verified))
      esp_ota_mark_app_invalid_rollback_and_reboot();
  }
}
static void trial_reply(const cJSON *root, int64_t request_start);
static void retry_prepared(void);
#endif
static rmt_channel_handle_t channel;
static rmt_encoder_handle_t encoder;
static int64_t now_us(void) { return esp_timer_get_time(); }
static TaskHandle_t render_task;
static void frame_due(void *arg) { xTaskNotifyGive(render_task); }
/* Each frame is rendered ahead for its slot on the shared clock's grid and
 * sent when the slot comes, timed in µs by esp_timer rather than by the
 * 10 ms tick, so every stand shows it at the same moment. */
static void render(void *arg) {
  static uint8_t pixels[STAND_PIXELS * 4];
  esp_timer_handle_t timer;
  render_task = xTaskGetCurrentTaskHandle();
  const esp_timer_create_args_t args = {.callback = frame_due, .name = "frame"};
  ESP_ERROR_CHECK(esp_timer_create(&args, &timer));
  for (;;) {
    xSemaphoreTake(mutex, portMAX_DELAY);
    int64_t at = stand_next_frame(&stand, now_us());
    stand_frame(&stand, at, pixels);
    xSemaphoreGive(mutex);
    int64_t wait = at - now_us();
    ulTaskNotifyTake(pdTRUE, 0); /* drop a late one from a timed-out wait */
    if (wait > 0 && esp_timer_start_once(timer, wait) == ESP_OK &&
        !ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(100)))
      esp_timer_stop(timer);
    rmt_transmit_config_t cfg = {0};
    if (rmt_transmit(channel, encoder, pixels, sizeof(pixels), &cfg) == ESP_OK)
      rmt_tx_wait_all_done(channel, 20);
  }
}
static void wifi_event(void *a, esp_event_base_t base, int32_t id, void *d) {
  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
    associated = true;
    esp_netif_create_ip6_linklocal(station);
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
    associated = has_ipv4 = false;
    dropped = true;
  } else if (base == WIFI_EVENT && id == WIFI_EVENT_SCAN_DONE)
    scan_done = true;
  /* An address from before join() left that network doesn't count. */
  else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP)
    has_ipv4 = associated;
  else if (base == IP_EVENT && id == IP_EVENT_STA_LOST_IP)
    has_ipv4 = false;
}
/* Whether the station holds a global IPv6 address now: one from a router
 * advertisement goes when its lifetime ends, with no event. */
static bool global_ipv6(esp_ip6_addr_t *address) {
  esp_ip6_addr_t a[CONFIG_LWIP_IPV6_NUM_ADDRESSES];
  int n = associated ? esp_netif_get_all_ip6(station, a) : 0;
  for (int i = 0; i < n; i++) {
    if (esp_netif_ip6_get_addr_type(&a[i]) == ESP_IP6_ADDR_IS_GLOBAL) {
      if (address)
        *address = a[i];
      return true;
    }
  }
  return false;
}
/* Leave the current network or attempt and set up the station for `n`; the
 * network task joins it shortly, and again after each disconnect. The core
 * decides when to switch. Switching pauses polls only: the show plays on. */
static void join(StandNetwork n) {
  wifi_config_t cfg = {0};
  cfg.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
  cfg.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
  if (n == STAND_NETWORK_40C3) {
    memcpy(cfg.sta.ssid, VENUE_SSID, strlen(VENUE_SSID));
    /* Not WPA2/WPA3-Enterprise, which refuses WPA2-only access points. */
    cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_ENTERPRISE;
  } else {
    memcpy(cfg.sta.ssid, network.ssid, strnlen(network.ssid, 32));
    memcpy(cfg.sta.password, network.password, strnlen(network.password, 64));
    cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
  }
  esp_wifi_disconnect();
  associated = has_ipv4 = false;
  if (n == STAND_NETWORK_40C3)
    esp_wifi_sta_enterprise_enable();
  else
    esp_wifi_sta_enterprise_disable();
  esp_wifi_set_config(WIFI_IF_STA, &cfg);
}
/* Where the main DNS server came from. lwIP doesn't say whether an IPv6 one
 * came from a router advertisement or from DHCPv6, so it counts as RA. */
static StandDns dns_source(void) {
  esp_netif_dns_info_t dns;
  if (esp_netif_get_dns_info(station, ESP_NETIF_DNS_MAIN, &dns) != ESP_OK)
    return STAND_DNS_NONE;
  if (dns.ip.type == ESP_IPADDR_TYPE_V4)
    return dns.ip.u_addr.ip4.addr ? STAND_DNS_DHCP : STAND_DNS_NONE;
  const uint32_t *a = dns.ip.u_addr.ip6.addr;
  return a[0] | a[1] | a[2] | a[3] ? STAND_DNS_RA : STAND_DNS_NONE;
}
/* Whether the last scan, for 40C3 only, found it. */
static bool sees_venue(void) {
  uint16_t count = 0;
  esp_wifi_scan_get_ap_num(&count);
  esp_wifi_clear_ap_list();
  return count > 0;
}
/* The 802.1X settings for 40C3. If one is refused, 40C3 is never joined (the
 * test network still is) rather than joined with weaker checks. */
static bool venue_settings(void) {
  const int n = strlen(VENUE_LOGIN);
  esp_err_t e[] = {
      esp_eap_client_set_identity((const uint8_t *)VENUE_LOGIN, n),
      esp_eap_client_set_username((const uint8_t *)VENUE_LOGIN, n),
      esp_eap_client_set_password((const uint8_t *)VENUE_LOGIN, n),
      esp_eap_client_set_ca_cert(isrg_root_x1_start,
                                 isrg_root_x1_end - isrg_root_x1_start),
      esp_eap_client_set_domain_name(VENUE_RADIUS),
      esp_eap_client_set_eap_methods(ESP_EAP_TYPE_TTLS),
      esp_eap_client_set_ttls_phase2_method(ESP_EAP_TTLS_PHASE2_PAP),
  };
  for (size_t i = 0; i < sizeof(e) / sizeof(e[0]); i++)
    if (e[i] != ESP_OK) {
      ESP_LOGE("network", "40C3 setting %u refused: %s", (unsigned)i,
               esp_err_to_name(e[i]));
      return false;
    }
  return true;
}
static bool scan_venue(void) {
  wifi_scan_config_t scan = {.ssid = (uint8_t *)VENUE_SSID};
  return esp_wifi_scan_start(&scan, false) == ESP_OK;
}
static void network_task(void *arg) {
  bool (*scan)(void) = venue_settings() ? scan_venue : NULL;
  StandButton boot_button = {0};
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
  int64_t trial_retry_at = 0;
#endif
  for (;;) {
    int64_t t = now_us();
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
    if (t >= trial_retry_at) {
      xSemaphoreTake(download_mutex, portMAX_DELAY);
      reconcile_trial();
      retry_prepared();
      xSemaphoreGive(download_mutex);
      trial_retry_at = t + 5000000;
    }
#endif
    if (pending_firmware && stand_trial_expired(t)) {
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
      xSemaphoreTake(download_mutex, portMAX_DELAY);
      if (stand_trial_timeout(&trial_record, pending_firmware, now_us(), persist_trial, NULL)) {
        esp_ota_mark_app_invalid_rollback_and_reboot();
      }
      xSemaphoreGive(download_mutex);
#else
      esp_ota_mark_app_invalid_rollback_and_reboot();
#endif
    }
    /* The BOOT gesture reboots into the setup hotspot, except without a
     * key (nobody could know its password) or while a firmware image is on
     * trial (rebooting it would roll it back). */
    if (stand_button(&boot_button, gpio_get_level(GPIO_NUM_9) == 0, t) &&
        stand_setup_allowed(has_key, pending_firmware))
      wifi_setup_request(store);
    bool ipv4 = has_ipv4, ipv6 = global_ipv6(NULL);
    bool done = atomic_exchange(&scan_done, false);
    StandWifiEvents events = {.dropped = atomic_exchange(&dropped, false),
                              .associated = associated, .addressed = ipv4 || ipv6,
                              .scan_done = done, .sees_venue = done && sees_venue()};
    StandWifiAction action = stand_wifi_step(&wifi, events, scan, t);
    if (action.join != STAND_NETWORK_NONE)
      join(action.join);
    else if (action.connect)
      esp_wifi_connect();
    if (action.online == STAND_NETWORK_TEST)
      wifi_setup_confirm(store, &network);
    StandDns dns = action.online ? dns_source() : STAND_DNS_NONE;
    xSemaphoreTake(mutex, portMAX_DELAY);
    stand_network(&stand, action.online);
    if (action.online)
      stand_addresses(&stand, ipv4, ipv6, dns);
    xSemaphoreGive(mutex);
    vTaskDelay(pdMS_TO_TICKS(250));
  }
}
enum { BODY_MAX = 1536, REPLY_MAX = (STAND_MAX_SHOW + 2) / 3 * 4 +
                                    (STAND_MAX_TEST + 2) / 3 * 4 + 1024 };
static esp_http_client_handle_t client;
static bool client_ipv4;
static char reply[REPLY_MAX];
static StandResponse response;
static uint8_t delivered[STAND_MAX_SHOW];

static esp_err_t http_event(esp_http_client_event_t *e) {
  if (e->event_id == HTTP_EVENT_ON_HEADER)
    stand_http_receive(e->user_data, now_us(), NULL, 0);
  else if (e->event_id == HTTP_EVENT_ON_DATA)
    stand_http_receive(e->user_data, now_us(), e->data, e->data_len);
  return ESP_OK;
}

/* 32 bytes as 64 lowercase hex digits and a NUL. */
static void hex32(const uint8_t bytes[32], char out[65]) {
  for (int i = 0; i < 32; i++)
    sprintf(out + 2 * i, "%02x", bytes[i]);
}

static void drop_client(void) {
  if (client)
    esp_http_client_cleanup(client);
  client = NULL;
}

/* A client for the Manager; IPv6 only when the stand has no IPv4 address, so
 * an AAAA record is used on an IPv6-only network. Returns whether the
 * connection is new. */
static bool ready_client(bool ipv4) {
  if (client && client_ipv4 == ipv4)
    return false;
  drop_client();
  esp_http_client_config_t cfg = {
      .url = MANAGER_POLL_URL,
      .method = HTTP_METHOD_POST,
      .cert_pem = manager_roots_start,
      .timeout_ms = 10000,
      .event_handler = http_event,
      .user_data = &response,
      .addr_type = ipv4 ? HTTP_ADDR_TYPE_UNSPEC : HTTP_ADDR_TYPE_INET6,
  };
  client = esp_http_client_init(&cfg);
  client_ipv4 = ipv4;
  if (client)
    esp_http_client_set_header(client, "Content-Type", "application/json");
  return true;
}

/* A release from a reply, into `delivered`: its size, or 0 if it doesn't
 * decode or its sha256 doesn't match. */
static size_t decode_release(const cJSON *release, double *start) {
  const cJSON *pp01 = cJSON_GetObjectItem(release, "pp01"),
              *sha = cJSON_GetObjectItem(release, "sha256"),
              *at = cJSON_GetObjectItem(release, "start_time");
  size_t n = 0;
  if (!cJSON_IsString(pp01) || !cJSON_IsString(sha) || !cJSON_IsNumber(at) ||
      mbedtls_base64_decode(delivered, sizeof(delivered), &n,
                            (const uint8_t *)pp01->valuestring,
                            strlen(pp01->valuestring)) != 0)
    return 0;
  uint8_t digest[32];
  char hex[65];
  if (mbedtls_sha256(delivered, n, digest, 0) != 0)
    return 0;
  hex32(digest, hex);
  if (strcasecmp(hex, sha->valuestring)) {
    ESP_LOGE("poll", "release sha256 mismatch");
    return 0;
  }
  *start = at->valuedouble;
  return n;
}

static size_t read_release(const char *name, uint8_t *data, size_t capacity) {
  size_t n = capacity;
  return nvs_get_blob(store, name, data, &n) == ESP_OK ? n : 0;
}

static bool write_release(const char *name, const uint8_t *data, size_t n) {
  return nvs_set_blob(store, name, data, n) == ESP_OK;
}

static bool save_number(uint16_t number) {
  return nvs_set_u16(store, "number", number) == ESP_OK;
}

static bool commit_reply(void) { return nvs_commit(store) == ESP_OK; }

static bool save_level(uint8_t level) {
  if (nvs_set_u8(store, "level", level) == ESP_OK && commit_reply())
    return true;
  ESP_LOGE("poll", "storing brightness failed");
  return false;
}

static double reply_number(const cJSON *object, const char *name) {
  const cJSON *value = cJSON_GetObjectItem(object, name);
  return cJSON_IsNumber(value) ? value->valuedouble : -1;
}

static void decode_test(const cJSON *test, StandReply *answer, uint8_t *bytes) {
  const cJSON *target = cJSON_GetObjectItem(test, "boot_id"),
              *image = cJSON_GetObjectItem(test, "pp01");
  if (!cJSON_IsString(target))
    return;
  if (image) {
    if (!cJSON_IsString(image) ||
        mbedtls_base64_decode(bytes, STAND_MAX_TEST, &answer->test_size,
                              (const uint8_t *)image->valuestring, strlen(image->valuestring)) != 0)
      return;
    answer->test = bytes;
    answer->test_ttl = reply_number(test, "ttl");
  }
  answer->test_id = reply_number(test, "id");
  answer->test_boot = target->valuestring;
}

static bool answered(int64_t t1, bool new_connection, const char *boot_id) {
  cJSON *root = cJSON_ParseWithLength(reply, response.len);
  if (!cJSON_IsObject(root)) {
    cJSON_Delete(root);
    return false;
  }
  const cJSON *number = cJSON_GetObjectItem(root, "stand_number");
  StandReply answer = {
      .t1 = t1, .t4 = response.first, .new_connection = new_connection,
      .t2 = reply_number(root, "t2"), .t3 = reply_number(root, "t3"),
      .number = cJSON_IsNull(number) ? 0 : reply_number(root, "stand_number"),
      .identify = reply_number(root, "identify"), .level = reply_number(root, "level"),
      .boot = boot_id, .image = delivered,
  };
  if (!stand_prepare_reply(&storage, &answer, save_level)) {
    cJSON_Delete(root);
    return false;
  }
  const cJSON *release = cJSON_GetObjectItem(root, "release");
  if (cJSON_IsObject(release))
    answer.size = decode_release(release, &answer.start);
  static uint8_t test[STAND_MAX_TEST];
  decode_test(cJSON_GetObjectItem(root, "device_test"), &answer, test);
  xSemaphoreTake(mutex, portMAX_DELAY);
  stand_apply_reply(&stand, &storage, &answer, now_us());
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
  const cJSON *offer = cJSON_GetObjectItem(root, "firmware_download");
  uint64_t revision = stand_offer_revision(reply_number(offer, "revision"));
  int64_t offer_time = now_us();
  bool visible = revision && stand_can_download(&stand, offer_time, revision);
#endif
  xSemaphoreGive(mutex);
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
  firmware_offer(offer, boot_id, offer_time, visible);
  trial_reply(root, t1);
#endif
  cJSON_Delete(root);
  if (!stand_save_reply(&storage, write_release, save_number, commit_reply))
    ESP_LOGE("poll", "storing reply failed");
  return true;
}

/* One poll: build the body in the core, sign it with the stand's key, send it
 * and forward the outcome. */
static void poll_manager(const char *boot_id, uint32_t counter) {
  static char body[BODY_MAX];
  const esp_app_desc_t *app = esp_app_get_description();
  char build[13], signature[65];
  esp_app_get_elf_sha256(build, sizeof(build));
  StandPollStatus status = {.firmware = app->version, .build = build,
                            .boot_id = boot_id, .counter = counter,
                            .free_heap = esp_get_free_heap_size()};
  wifi_ap_record_t ap;
  if (associated && esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
    status.rssi = ap.rssi;
    memcpy(status.bssid, ap.bssid, 6);
    status.channel = ap.primary;
  }
  esp_netif_ip_info_t ip4;
  if (has_ipv4 && esp_netif_get_ip_info(station, &ip4) == ESP_OK && ip4.ip.addr)
    esp_ip4addr_ntoa(&ip4.ip, status.ipv4_address, sizeof(status.ipv4_address));
  esp_ip6_addr_t ip6;
  if (global_ipv6(&ip6))
    snprintf(status.ipv6_address, sizeof(status.ipv6_address), IPV6STR, IPV62STR(ip6));
  xSemaphoreTake(mutex, portMAX_DELAY);
  bool ipv4 = stand.connection.ipv4;
  xSemaphoreGive(mutex);
  bool new_connection = ready_client(ipv4);
  /* t1 as late as the body allows: a delay before sending would bias the
   * offset by half of it. */
  xSemaphoreTake(mutex, portMAX_DELAY);
  int64_t t1 = now_us();
  size_t n = stand_poll_body(&stand, t1, &status, body, sizeof(body));
  xSemaphoreGive(mutex);
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
  xSemaphoreTake(download_mutex, portMAX_DELAY);
  if (n) {
    StandUpdateStatus update = {
        .firmware_sha256 = running_hash,
        .download_state = download_verified ? "verified" : download_failed ? "failed" : "downloading",
        .download_error = download_error ? download_error : "",
        .download_id = stand.download.seen,
        .download_offset = stand.download.offset,
        .fallback = running_verified && download_available && !pending_firmware &&
                    !trial_record.phase && active_slot_recorded() &&
                    esp_ota_get_next_update_partition(NULL),
    };
    bool report_trial = !trial_storage_fault &&
        (trial_record.phase == TRIAL_PROOF || trial_record.phase == TRIAL_CONFIRMING ||
         trial_record.phase == TRIAL_MARKING || trial_record.phase == TRIAL_CONFIRMED ||
         stand_trial_rollback_reportable(&trial_record, running_verified, running_hash,
                                         pending_firmware, active_slot_recorded(), boot_id));
    const char *state = trial_record.phase == TRIAL_CONFIRMED ? "confirmed" :
                        trial_record.phase == TRIAL_ROLLBACK ? "rollback" : "proof";
    n = stand_poll_update(body, sizeof(body), n, &update,
                          report_trial ? &trial_record.trial : NULL, state);
  }
  xSemaphoreGive(download_mutex);
#endif
  uint8_t digest[32];
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, sizeof(key),
                  (const uint8_t *)body, n, digest);
  hex32(digest, signature);
  esp_err_t err = ESP_FAIL;
  if (client && n) {
    esp_http_client_set_header(client, "X-Stand-Signature", signature);
    esp_http_client_set_post_field(client, body, n);
    response = (StandResponse){.bytes = (uint8_t *)reply, .capacity = sizeof(reply)};
    err = esp_http_client_perform(client);
  }
  int code = err == ESP_OK ? esp_http_client_get_status_code(client) : 0;
  if (err != ESP_OK)
    drop_client(); /* a new TLS connection only after an error */
  bool ok = stand_http_ok(&response, code) && answered(t1, new_connection, boot_id);
  if (!ok) {
    ESP_LOGW("poll", "poll failed: %s, HTTP %d", esp_err_to_name(err), code);
    xSemaphoreTake(mutex, portMAX_DELAY);
    stand_poll_failed(&stand, code == 403);
    xSemaphoreGive(mutex);
  }
}

/* Polls whenever the core says one is due, while the stand has a network. */
static void poll_task(void *arg) {
  uint32_t jitter = esp_random();
  StandSchedule schedule = {0};
  for (;;) {
    xSemaphoreTake(mutex, portMAX_DELAY);
    bool due = stand_poll_due(&schedule, &stand.connection, now_us(), jitter);
    xSemaphoreGive(mutex);
    if (schedule.reset_client)
      drop_client();
    if (due) {
      poll_manager(boot_id, schedule.counter);
      jitter = esp_random();
    }
    vTaskDelay(pdMS_TO_TICKS(250));
  }
}

static bool save_usb_profile(const StandProfile *usb) {
  return wifi_setup_save(store, usb);
}

static bool erase_usb_profile(const void *part) {
  const uint8_t zeros[STAND_USB_WIFI_SIZE] = {0};
  return esp_partition_write(part, STAND_USB_WIFI_OFFSET, zeros, sizeof(zeros)) == ESP_OK;
}

static bool remember_usb_profile(const uint8_t *tag) {
  return nvs_set_blob(store, "wifi_usb", tag, STAND_USB_WIFI_TAG) == ESP_OK &&
         nvs_commit(store) == ESP_OK;
}

static bool load_provisioning(uint16_t *number) {
  uint8_t rec[STAND_USB_WIFI_OFFSET + STAND_USB_WIFI_SIZE];
  const esp_partition_t *part = esp_partition_find_first(
      ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "identity");
  if (!part || esp_partition_read(part, 0, rec, sizeof(rec)) != ESP_OK ||
      !stand_identity(rec, sizeof(rec), number, key)) return false;

  uint8_t tag[STAND_USB_WIFI_TAG] = {0};
  size_t size = sizeof(tag);
  esp_err_t err = nvs_get_blob(store, "wifi_usb", tag, &size);
  if (err != ESP_ERR_NVS_NOT_FOUND && (err != ESP_OK || size != sizeof(tag))) {
    ESP_LOGE("network", "reading USB import marker failed");
    return true;
  }
  if (!stand_import_wifi(&network, rec, sizeof(rec), tag, part, save_usb_profile,
                         erase_usb_profile, remember_usb_profile))
    ESP_LOGE("network", "USB network import incomplete");
  return true;
}

#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
static bool verify_signature(const uint8_t *image, size_t size) {
  uint8_t digest[32];
  const size_t body = size - 4096;
  const ets_secure_boot_signature_t *sig = (const void *)(image + body);
  return mbedtls_sha256(image, body, digest, 0) == 0 &&
         !memcmp(sig->block[0].image_digest, digest, sizeof(digest)) &&
         esp_secure_boot_verify_sbv2_signature_block(sig, digest, NULL) == ESP_OK;
}

static bool hash_image(const uint8_t *image, size_t size, uint8_t digest[32]) {
  return mbedtls_sha256(image, size, digest, 0) == 0;
}

static bool verify_application(const esp_partition_t *part, size_t expected, char hash[65],
                               const char *target_hash) {
  if (!part) return false;
  esp_partition_pos_t pos = {.offset = part->address, .size = part->size};
  esp_image_metadata_t meta = {0};
  if (esp_image_get_metadata(&pos, &meta) != ESP_OK) return false;
  /* IDF metadata excludes sector padding and the RSA signature sector. */
  size_t size = ((meta.image_len + 4095) & ~4095U) + 4096;
  if (size > part->size || (expected && expected != size)) return false;
  const void *image;
  esp_partition_mmap_handle_t handle;
  if (esp_partition_mmap(part, 0, size, ESP_PARTITION_MMAP_DATA, &image, &handle) != ESP_OK)
    return false;
  uint8_t digest[32];
  bool valid;
  if (target_hash)
    valid = stand_verify_download(image, size, target_hash, hash_image, verify_signature);
  else {
    valid = stand_verify_firmware(image, size, verify_signature) && hash_image(image, size, digest);
    if (valid) hex32(digest, hash);
  }
  esp_partition_munmap(handle);
  return valid;
}

static const char *reply_string(const cJSON *object, const char *name) {
  return cJSON_GetStringValue(cJSON_GetObjectItem(object, name));
}

static StandUpdateMessage update_message(const cJSON *object) {
  return (StandUpdateMessage){
      .id = reply_number(object, "id"), .revision = reply_number(object, "revision"),
      .size = reply_number(object, "size"), .ttl = reply_number(object, "ttl"),
      .sha256 = reply_string(object, "sha256"), .boot = reply_string(object, "boot_id"),
      .previous_boot = reply_string(object, "previous_boot"), .url = reply_string(object, "url"),
      .mac = reply_string(object, "mac"), .state = reply_string(object, "state"),
      .withdrawal = !cJSON_GetObjectItem(object, "sha256"),
  };
}

static void firmware_offer(const cJSON *offer, const char *boot, int64_t local, bool visible) {
  if (!cJSON_IsObject(offer)) return;
  StandUpdateMessage message = update_message(offer);
  xSemaphoreTake(download_mutex, portMAX_DELAY);
  bool available = running_verified && download_available && !pending_firmware;
  int result = stand_firmware_offer(&stand.download, &message, boot, local, available, visible);
  if (result == OFFER_ACCEPTED) {
    memcpy(download_hash, message.sha256, sizeof(download_hash));
    download_revision = (uint64_t)message.revision;
    range_counter = 0;
    download_verified = download_failed = false;
    download_error = NULL;
  } else if (result == OFFER_REFUSED) {
    download_verified = false;
    download_failed = true;
    download_error = "Offer refused";
  }
  xSemaphoreGive(download_mutex);
}

static bool trial_visible(int64_t local, uint64_t revision) {
  return stand_can_download(&stand, local, revision);
}

static bool trial_fallback(void) { return running_verified && active_slot_recorded(); }

static bool select_trial(const void *slot) {
  const esp_partition_t *part = slot;
  if (esp_ota_set_boot_partition(part) != ESP_OK) return false;
  const esp_partition_t *selected = esp_ota_get_boot_partition();
  return selected && selected->address == part->address;
}

static bool mark_trial(void) { return esp_ota_mark_app_valid_cancel_rollback() == ESP_OK; }

static bool save_seed(void) {
  return nvs_set_str(store, "ota_seed", running_hash) == ESP_OK && nvs_commit(store) == ESP_OK;
}

static bool clear_seed(void) {
  return nvs_erase_key(store, "ota_seed") == ESP_OK && nvs_commit(store) == ESP_OK;
}

static bool select_running(void) {
  const esp_partition_t *running = esp_ota_get_running_partition();
  return running && esp_ota_set_boot_partition(running) == ESP_OK;
}

static const StandTrialOps trial_ops = {
    .now = now_us, .visible = trial_visible, .fallback = trial_fallback,
    .select = select_trial, .mark = mark_trial, .save = persist_trial,
};

static void trial_reply(const cJSON *root, int64_t request_start) {
  const cJSON *outcome = cJSON_GetObjectItem(root, "firmware_outcome_ack");
  const cJSON *proof = cJSON_GetObjectItem(root, "firmware_confirm");
  const cJSON *offer = cJSON_GetObjectItem(root, "firmware_switch");
  if (!outcome && !proof && !offer) return;
  xSemaphoreTake(download_mutex, portMAX_DELAY);
  if (outcome) {
    StandUpdateMessage message = update_message(outcome);
    if (stand_outcome_ack(&trial_record, &message, boot_id) &&
        nvs_erase_key(store, "fw_trial") == ESP_OK && nvs_commit(store) == ESP_OK)
      memset(&trial_record, 0, sizeof(trial_record));
  }
  if (proof && !trial_storage_fault) {
    StandUpdateMessage message = update_message(proof);
    xSemaphoreTake(mutex, portMAX_DELAY);
    int result = stand_confirm_trial(&trial_record, &message, mac, pending_firmware,
                                     esp_ota_check_rollback_is_possible(), &trial_ops);
    if (result == TRIAL_MARK_CONFIRMED) pending_firmware = false;
    else if (result == TRIAL_MARK_ROLLBACK) esp_ota_mark_app_invalid_rollback_and_reboot();
    xSemaphoreGive(mutex);
  }
  if (offer && !trial_record.phase && !pending_firmware && !trial_storage_fault) {
    StandUpdateMessage message = update_message(offer);
    StandTrial requested;
    int64_t ttl = stand_switch_offer(&message, mac, request_start, now_us(), &requested);
    if (ttl) {
      StandTrial held = {.id = stand.download.seen, .revision = download_revision};
      memcpy(held.mac, mac, sizeof(held.mac));
      memcpy(held.previous_boot, boot_id, sizeof(held.previous_boot));
      memcpy(held.sha256, download_hash, sizeof(held.sha256));
      const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
      bool verified = download_verified && stand.download.offset == stand.download.size && part &&
                      verify_application(part, stand.download.size, NULL, download_hash);
      xSemaphoreTake(mutex, portMAX_DELAY);
      int action = stand_switch_trial(&trial_record, &requested, &held, running_hash,
                                      verified ? part : NULL, ttl, request_start, &trial_ops);
      if (action == SWITCH_RESTART) esp_restart();
      xSemaphoreGive(mutex);
      if (action == SWITCH_RESTORE) retry_prepared();
    }
  }
  xSemaphoreGive(download_mutex);
}

static void retry_prepared(void) {
  if (trial_storage_fault || (trial_record.phase != TRIAL_PREPARED && trial_record.phase != TRIAL_RESTORING)) return;
  const esp_partition_t *running = esp_ota_get_running_partition();
  bool previous = running && running_verified && !strcmp(running_hash, trial_record.previous_hash);
  bool target = running && running_verified && !strcmp(running_hash, trial_record.trial.sha256);
  const esp_partition_t *other = target ? esp_ota_get_next_update_partition(NULL) : NULL;
  char other_hash[65] = {0};
  bool other_verified = other && verify_application(other, 0, other_hash, NULL) &&
                        !strcmp(other_hash, trial_record.previous_hash);
  if (trial_record.phase == TRIAL_PREPARED) restoration_marked = false;
  xSemaphoreTake(mutex, portMAX_DELAY);
  for (int step = 0; step < 3; step++) {
    const esp_partition_t *selected = esp_ota_get_boot_partition();
    esp_ota_img_states_t state;
    bool registered = running && esp_ota_get_state_partition(running, &state) == ESP_OK &&
                      (state == ESP_OTA_IMG_NEW || state == ESP_OTA_IMG_PENDING_VERIFY || state == ESP_OTA_IMG_VALID);
    bool selected_running = selected && running && selected->address == running->address && registered;
    int action = stand_trial_restore_step(&trial_record, boot_id, previous, target, other_verified, selected_running,
                                          restoration_marked, persist_trial, NULL, active_slot_recorded());
    if (action == TRIAL_RESTORE_SELECT) {
      if (esp_ota_set_boot_partition(running) != ESP_OK) break;
    } else if (action == TRIAL_RESTORE_MARK) {
      if (esp_ota_mark_app_valid_cancel_rollback() != ESP_OK) break;
      restoration_marked = true;
      pending_firmware = false;
    } else if (action == TRIAL_RESTORE_CLEAR) {
      erase_trial();
      if (!trial_record.phase) restoration_marked = false;
      break;
    } else if (action == TRIAL_RESTORE_RESCUE_PREVIOUS) {
      if (esp_ota_set_boot_partition(other) == ESP_OK) {
        selected = esp_ota_get_boot_partition();
        if (selected && selected->address == other->address) esp_restart();
      }
      break;
    } else break;
  }
  xSemaphoreGive(mutex);
}

/* The show and poll tasks run independently; only successful sequential writes
 * advance the volatile offset. No operation here changes boot selection. */
static void download_task(void *arg) {
  esp_ota_handle_t ota = 0;
  const esp_partition_t *part = NULL;
  uint32_t held = 0;
  esp_http_client_handle_t http = NULL;
  bool http_ipv4 = false;
  static uint8_t bytes[4096];
  StandResponse range = {0};
  for (;;) {
    xSemaphoreTake(download_mutex, portMAX_DELAY);
    uint32_t checking = stand.download.seen;
    uint64_t revision = download_revision;
    bool checking_active = stand.download.active;
    xSemaphoreGive(download_mutex);
    if (checking_active) {
      xSemaphoreTake(mutex, portMAX_DELAY);
      bool visible = stand_can_download(&stand, now_us(), revision);
      xSemaphoreGive(mutex);
      if (!visible) {
        xSemaphoreTake(download_mutex, portMAX_DELAY);
        if (stand.download.seen == checking) {
          stand_download_cancel(&stand, checking);
          download_failed = true;
          download_error = "Show is no longer visible";
        }
        xSemaphoreGive(download_mutex);
      }
    }
    xSemaphoreTake(download_mutex, portMAX_DELAY);
    int64_t now = now_us();
    if (stand_download_expire(&stand, now)) {
      download_failed = true;
      download_error = "Download timed out";
    }
    uint32_t id = stand.download.seen, offset = stand.download.offset, size = stand.download.size;
    bool active = stand.download.active;
    if (held && (!active || held != id)) {
      esp_ota_abort(ota);
      held = 0;
    }
    if (active && !held) {
      part = esp_ota_get_next_update_partition(NULL);
      if (!part || esp_ota_begin(part, OTA_WITH_SEQUENTIAL_WRITES, &ota) != ESP_OK) {
        stand_download_cancel(&stand, id);
        download_failed = true;
        download_error = "Cannot open inactive slot";
        active = false;
      } else held = id;
    }
    uint32_t length = active ? stand_range_length(offset, size, sizeof(bytes), &range_counter) : 0;
    uint32_t counter = range_counter;
    xSemaphoreGive(download_mutex);
    if (!length) {
      if (http) { esp_http_client_cleanup(http); http = NULL; }
      vTaskDelay(pdMS_TO_TICKS(250));
      continue;
    }
    xSemaphoreTake(mutex, portMAX_DELAY);
    bool ipv4 = stand.connection.ipv4;
    xSemaphoreGive(mutex);
    if (http && ipv4 != http_ipv4) { esp_http_client_cleanup(http); http = NULL; }
    if (!http) {
      esp_http_client_config_t config = {.url = MANAGER_RANGE_URL, .method = HTTP_METHOD_POST,
          .cert_pem = manager_roots_start, .timeout_ms = 10000,
          .event_handler = http_event, .user_data = &range,
          .disable_auto_redirect = true,
          .addr_type = ipv4 ? HTTP_ADDR_TYPE_UNSPEC : HTTP_ADDR_TYPE_INET6};
      http = esp_http_client_init(&config);
      http_ipv4 = ipv4;
      if (http) esp_http_client_set_header(http, "Content-Type", "application/json");
    }
    char body[256], signature[65]; uint8_t digest[32];
    int n = snprintf(body, sizeof(body), "{\"mac\":\"%02x%02x%02x%02x%02x%02x\","
        "\"boot_id\":\"%s\",\"id\":%" PRIu32 ",\"counter\":%" PRIu32
        ",\"offset\":%" PRIu32 ",\"length\":%" PRIu32 "}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], boot_id, id, counter, offset, length);
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, sizeof(key),
                    (const uint8_t *)body, n, digest);
    hex32(digest, signature);
    range = (StandResponse){.bytes = bytes, .capacity = sizeof(bytes)};
    esp_err_t err = ESP_FAIL;
    if (http) {
      esp_http_client_set_header(http, "X-Stand-Signature", signature);
      esp_http_client_set_post_field(http, body, n);
      err = esp_http_client_perform(http);
    }
    int code = err == ESP_OK ? esp_http_client_get_status_code(http) : 0;
    uint32_t retry_ms = stand_range_retry_ms(&range, code, length);
    if (err != ESP_OK && http) { esp_http_client_cleanup(http); http = NULL; }
    xSemaphoreTake(mutex, portMAX_DELAY);
    bool visible = stand_can_download(&stand, now_us(), revision);
    xSemaphoreGive(mutex);
    xSemaphoreTake(download_mutex, portMAX_DELAY);
    if (!visible && stand.download.active && stand.download.seen == id) {
      stand_download_cancel(&stand, id);
      download_failed = true;
      download_error = "Show is no longer visible";
    }
    if (stand.download.active && stand.download.seen == id && stand.download.offset == offset &&
        !retry_ms) {
      if (esp_ota_write(ota, bytes, length) != ESP_OK ||
          !stand_download_chunk(&stand, id, offset, length, now_us())) {
        stand_download_cancel(&stand, id);
        download_failed = true;
        download_error = "Flash write failed or download timed out";
      }
    }
    bool complete = stand.download.active && stand.download.seen == id && stand.download.offset == size;
    char expected_hash[65];
    if (complete) memcpy(expected_hash, download_hash, sizeof(expected_hash));
    xSemaphoreGive(download_mutex);
    if (complete) {
      bool valid = esp_ota_end(ota) == ESP_OK;
      held = 0;
      valid = valid && verify_application(part, size, NULL, expected_hash);
      xSemaphoreTake(download_mutex, portMAX_DELAY);
      if (stand.download.active && stand.download.seen == id) {
        download_verified = valid;
        download_failed = !download_verified;
        download_error = valid ? NULL : "Image verification failed";
        stand_download_cancel(&stand, id);
      }
      xSemaphoreGive(download_mutex);
    }
    vTaskDelay(retry_ms ? pdMS_TO_TICKS(retry_ms) : 1);
  }
}
#endif

void app_main(void) {
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
  ESP_LOGI("firmware", "PP-USB-RECOVERY-PROTOCOL-4");
  running_verified = verify_application(esp_ota_get_running_partition(), 0, running_hash, NULL);
  if (running_verified)
    ESP_LOGI("firmware", "Running application signature verified");
  else
    ESP_LOGE("firmware", "Application verification failed; recover over USB");
#endif
  ESP_ERROR_CHECK(nvs_flash_init());
  ESP_ERROR_CHECK(nvs_open("fleet", NVS_READWRITE, &store));
  wifi_setup_load(store, &network);
  mutex = xSemaphoreCreateMutex();
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
  download_mutex = xSemaphoreCreateMutex();
#endif
  snprintf(boot_id, sizeof(boot_id), "%08" PRIx32 "%08" PRIx32, esp_random(), esp_random());
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&init));
  ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
  ESP_ERROR_CHECK(esp_wifi_get_mac(WIFI_IF_STA, mac));
  stand_init(&stand, mac);
  uint8_t level;
  if (nvs_get_u8(store, "level", &level) == ESP_OK)
    stand_set_level(&stand, level);
  /* A stand number the Manager sent wins over the identity record's. Without
   * a valid record the stand has no key, so the offline animation shows red. */
  uint16_t provisioned = 0, number = 0;
  has_key = load_provisioning(&provisioned);
  nvs_get_u16(store, "number", &number);
  stand_boot_identity(&stand, provisioned, has_key, number, now_us());
  char device_name[32];
  wifi_device_name(mac, device_name);
  /* The bootloader marks a new trial image pending until it is confirmed. */
  esp_ota_img_states_t state;
  esp_err_t slot_state = esp_ota_get_state_partition(esp_ota_get_running_partition(), &state);
  if (slot_state == ESP_OK && state == ESP_OTA_IMG_PENDING_VERIFY)
    pending_firmware = true;
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
  uint8_t usb_trial[USB_TRIAL_MARKER_SIZE];
  const esp_partition_t *usb_running = esp_ota_get_running_partition();
  const esp_partition_t *usb_selected = esp_ota_get_boot_partition();
  if (esp_flash_read(NULL, usb_trial, USB_TRIAL_MARKER_OFFSET, sizeof(usb_trial)) != ESP_OK) {
    trial_storage_fault = true;
  } else {
    uint8_t receipt[USB_TRIAL_RECEIPT_SIZE];
    size_t receipt_size = sizeof(receipt);
    esp_err_t receipt_status = (usb_trial[0] == 0 || usb_trial[0] == 0xff) ? ESP_ERR_NVS_NOT_FOUND :
                               nvs_get_blob(store, "usb_done", receipt, &receipt_size);
    bool receipt_match = receipt_status == ESP_OK &&
                         stand_usb_receipt_matches(usb_trial, sizeof(usb_trial), receipt, receipt_size);
    if ((receipt_status != ESP_OK && receipt_status != ESP_ERR_NVS_NOT_FOUND) ||
        stand_usb_trial_bootstrap_v4(usb_trial, sizeof(usb_trial), running_verified, running_hash,
                                    (slot_state == ESP_ERR_NOT_FOUND || (slot_state == ESP_OK && state == ESP_OTA_IMG_VALID)) &&
                                        usb_selectors_initial() && usb_selected && usb_running &&
                                        usb_selected->address == usb_running->address,
                                    usb_running && usb_running->subtype == ESP_PARTITION_SUBTYPE_APP_OTA_0,
                                    receipt_match, receipt_match && usb_trial_keys_absent(),
                                    clear_usb_trial_key, save_usb_receipt, commit_usb_trial, consume_usb_trial, NULL) == USB_TRIAL_BLOCKED)
      trial_storage_fault = true;
  }
  size_t trial_size = sizeof(trial_record);
  esp_err_t trial_status = nvs_get_blob(store, "fw_trial", &trial_record, &trial_size);
  if (!stand_boot_record(&trial_record, mac, trial_status == ESP_ERR_NVS_NOT_FOUND,
                         trial_status == ESP_OK && trial_size == sizeof(trial_record)))
    trial_storage_fault = true;
  reconcile_trial();
  retry_prepared();
  if (!trial_storage_fault) {
    const esp_partition_t *selected = esp_ota_get_boot_partition();
    const esp_partition_t *running = esp_ota_get_running_partition();
    StandFallback slot = {
        .verified = running_verified, .trial = trial_record.phase != 0, .pending = pending_firmware,
        .valid = slot_state == ESP_OK && state == ESP_OTA_IMG_VALID,
        .unregistered = slot_state == ESP_ERR_NOT_FOUND,
        .selected = selected && running && selected->address == running->address,
    };
    size_t size = sizeof(slot.seed);
    esp_err_t status = nvs_get_str(store, "ota_seed", slot.seed, &size);
    slot.missing = status == ESP_ERR_NVS_NOT_FOUND;
    slot.complete = status == ESP_OK && size == sizeof(slot.seed);
    if (!stand_boot_fallback(&slot, running_hash, save_seed, select_running, mark_trial, clear_seed)) {
      trial_storage_fault = true;
      ESP_LOGE("firmware", "Cannot register the running fallback; network update disabled");
    }
    pending_firmware = slot.pending;
  }
#endif
  bool setup = wifi_setup_requested(store) && stand_setup_allowed(has_key, pending_firmware);
  rmt_tx_channel_config_t tx = {.gpio_num = 3,
                                .clk_src = RMT_CLK_SRC_DEFAULT,
                                .resolution_hz = 20000000,
                                .mem_block_symbols = 48,
                                .trans_queue_depth = 1};
  ESP_ERROR_CHECK(rmt_new_tx_channel(&tx, &channel));
  rmt_bytes_encoder_config_t bytes = {
      .bit0 = {.level0 = 1, .duration0 = 6, .duration1 = 19},
      .bit1 = {.level0 = 1, .duration0 = 12, .duration1 = 13},
      .flags.msb_first = 1};
  ESP_ERROR_CHECK(rmt_new_bytes_encoder(&bytes, &encoder));
  ESP_ERROR_CHECK(rmt_enable(channel));
  if (setup) {
    /* The show stops and the strip holds the stand number until the
     * hotspot reboots the stand. */
    stand_hotspot(&stand);
    xTaskCreate(render, "show", 6144, NULL, 5, NULL);
    wifi_setup_run(store, key, device_name);
  }
  station = esp_netif_create_default_wifi_sta();
  ESP_ERROR_CHECK(esp_netif_set_hostname(station, device_name));
  gpio_config_t boot_button = {.pin_bit_mask = 1ULL << GPIO_NUM_9,
                               .mode = GPIO_MODE_INPUT,
                               .pull_up_en = GPIO_PULLUP_ENABLE};
  ESP_ERROR_CHECK(gpio_config(&boot_button));
  ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                             wifi_event, NULL));
  ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID,
                                             wifi_event, NULL));
  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
  ESP_ERROR_CHECK(esp_wifi_start());
  ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
  stand_wifi_init(&wifi, network.ssid[0] != 0, now_us());
  stand_restore(&stand, &storage, read_release, now_us());
  xTaskCreate(render, "show", 6144, NULL, 5, NULL);
  xTaskCreate(network_task, "network", 4096, NULL, 3, NULL);
  /* TLS needs the room. */
#if CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT
  download_available = xTaskCreate(download_task, "download", 8192, NULL, 3, NULL) == pdPASS;
#endif
  xTaskCreate(poll_task, "poll", 8192, NULL, 4, NULL);
}
