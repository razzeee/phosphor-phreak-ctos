#pragma once
/* Times are µs. "Local" is the stand's own timer (esp_timer); "Manager" time is
 * Unix time as the Manager reports it. Not thread-safe: the shell serialises
 * calls. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "engine.h"

/* Complete signed slot image. The verifier must authenticate the image
 * against the running application's key, never a key supplied by the Manager. */
bool stand_verify_firmware(const uint8_t *image, size_t size,
                           bool (*verify)(const uint8_t *, size_t));
/* A download must also match the Manager's full-image SHA-256. */
bool stand_verify_download(const uint8_t *image, size_t size, const char *expected,
                           bool (*sha256)(const uint8_t *, size_t, uint8_t[32]),
                           bool (*verify)(const uint8_t *, size_t));

/* A pending trial must no longer be confirmed at 120 seconds from boot. */
bool stand_trial_expired(int64_t local);

enum {
  STAND_PIXELS = 12,
  STAND_MAX_PLACES = 255,
  STAND_MAX_CUES = 32,
  STAND_MAX_SHOW = 14 + 8 * STAND_MAX_PLACES + 13 * STAND_MAX_CUES,
  STAND_MAX_TEST = 14 + 8 + 13 * STAND_MAX_CUES,
  /* The identity record: "PPID", version, stand number, key, CRC32. */
  STAND_IDENTITY_RECORD = 4 + 1 + 1 + 32 + 4,
  STAND_USB_WIFI_OFFSET = 64,
  STAND_USB_WIFI_SIZE = 112,
  STAND_USB_WIFI_TAG = 7,
};

/* The network a stand is on: none (not joined, or no address), or an address
 * on 40C3 or on the test network. */
typedef enum { STAND_NETWORK_NONE, STAND_NETWORK_40C3, STAND_NETWORK_TEST } StandNetwork;

/* Where the stand's DNS servers came from: DHCP (IPv4), a router
 * advertisement (RDNSS) or DHCPv6. */
typedef enum { STAND_DNS_NONE, STAND_DNS_DHCP, STAND_DNS_RA, STAND_DNS_DHCPV6 } StandDns;

typedef struct {
  uint32_t seen, size, offset;
  int64_t progress_at;
  bool active;
} StandDownload;

bool pp_download_offer(StandDownload *download, const char *boot, const char *offered_boot,
                       uint32_t id, uint32_t size, int64_t local);
bool pp_download_expire(StandDownload *download, int64_t local);
bool pp_download_chunk(StandDownload *download, uint32_t id, uint32_t offset,
                       uint32_t size, int64_t local);
void pp_download_cancel(StandDownload *download, uint32_t id);

typedef struct {
  Playback playback;
  StandDisplay display;
  StandConnection connection;
  uint8_t mac[6];
  uint32_t test_seen;
  /* Volatile download progress: never resumed after a reboot. */
  StandDownload download;
} Stand;

_Static_assert(offsetof(Stand, display) == 8960 && offsetof(Stand, connection) == 8984 &&
               offsetof(Stand, download) == 9016 && sizeof(Stand) == 9048, "Stand layout changed");

typedef struct {
  int64_t t1, t4;
  double t2, t3, number, identify, level, start, test_id, test_ttl;
  const uint8_t *image;
  size_t size;
  const char *boot, *test_boot;
  const uint8_t *test;
  size_t test_size;
  bool new_connection;
} StandReply;

typedef struct {
  uint8_t bytes[8 + STAND_MAX_SHOW];
  size_t len;
} StandReleaseRecord;

typedef struct {
  StandReleaseRecord newest, previous;
  uint16_t pending_number;
  bool pending_release;
  uint8_t level;
} StandStorage;

typedef size_t (*StandRead)(const char *, uint8_t *, size_t);
typedef bool (*StandWrite)(const char *, const uint8_t *, size_t);
size_t stand_storage_size(void);
void pp_restore(Playback *player, StandStorage *storage, StandRead read, int64_t local);
void pp_apply_reply(Playback *player, StandDisplay *display, StandConnection *connection,
                    uint32_t *seen, StandStorage *storage, const StandReply *reply, int64_t local);
void stand_restore(Stand *s, StandStorage *storage, StandRead read, int64_t local);
bool stand_prepare_reply(StandStorage *storage, const StandReply *reply, bool (*save_level)(uint8_t));
void stand_apply_reply(Stand *s, StandStorage *storage, const StandReply *reply, int64_t local);
bool stand_save_reply(StandStorage *storage, StandWrite write, bool (*save_number)(uint16_t),
                      bool (*commit)(void));

/* Fields of the next poll's body that the core decides. */
typedef struct {
  uint64_t playing; /* revision on the strip; 0 while no release plays here */
  uint64_t stored;  /* the newest release's revision; 0 without one */
  int64_t clock_offset, clock_rtt;
  int32_t clock_ppb; /* how fast the stand's timer runs against the Manager's */
  uint16_t stand_number; /* 0 without one */
  StandNetwork network;
  bool ipv4, ipv6_global; /* an IPv4 address; a global IPv6 address */
  StandDns dns;
} StandPollFields;

/* Check an identity record as read from the start of the identity partition
 * (firmware/provision.py writes it): on true, `number` and `key` hold the
 * provisioned stand number and the stand's key. */
bool stand_identity(const uint8_t *record, size_t n, uint16_t *number,
                    uint8_t key[32]);
/* If this is a fresh USB profile, update tag. Persist it only after saving
 * the network, so a failed partition clear cannot replay the import. */
bool stand_usb_wifi(const uint8_t *record, size_t n, uint8_t tag[STAND_USB_WIFI_TAG],
                    char ssid[33], char password[64]);
typedef enum {
  STAND_FORM_ACCEPTED,
  STAND_FORM_FORBIDDEN,
  STAND_FORM_INVALID,
} StandForm;
StandForm stand_wifi_form(const char *body, size_t len, const char nonce[33],
                          char ssid[33], char password[64]);
bool stand_wifi_valid(const char ssid[33], const char password[64]);
typedef struct {
  char ssid[33], password[64];
  uint8_t channel;
} StandProfile;
bool stand_boot_wifi(StandProfile *network, bool (*read)(const char *, StandProfile *),
                     bool (*consume)(void), bool *testing);
bool stand_import_wifi(StandProfile *network, const uint8_t *record, size_t len, uint8_t tag[7],
                       const void *partition, bool (*save)(const StandProfile *),
                       bool (*erase)(const void *), bool (*remember)(const uint8_t *));
bool stand_setup_allowed(bool has_key, bool pending);

size_t stand_size(void);
void stand_init(Stand *s, const uint8_t mac[6]);

/* A boot-bound offer and sequential successfully written range. These decide
 * progress only: the shell must verify the image and never select a boot slot. */
bool stand_download_offer(Stand *s, const char *boot, const char *offered_boot,
                          uint32_t id, uint32_t size, int64_t local);
bool stand_download_chunk(Stand *s, uint32_t id, uint32_t offset, uint32_t size,
                          int64_t local);
bool stand_download_expire(Stand *s, int64_t local);
void stand_download_cancel(Stand *s, uint32_t id);

/* The release the Manager names, to play from `start_time` (Manager µs), even
 * one older than what plays; `local` is the time of the call. Until then the
 * current release keeps playing; a start time already passed plays at once at
 * the matching position. Naming the newest release again changes nothing.
 *
 * Before the first time sample, the first release (at boot, from storage)
 * keeps the strip on the offline animation for up to 30 s, then plays from its
 * beginning on the stand's own clock. A later one is timed by that clock until
 * the first sample, then by the Manager's: hand over a stored previous release
 * before the newest. Returns false, keeping what it has, if the PP01 is
 * invalid. */
bool stand_release(Stand *s, const uint8_t *pp01, size_t n, int64_t start_time,
                   int64_t local);

/* Drop the releases; the clock estimate stays. */
void stand_stop(Stand *s);

/* A boot-bound device test. A NULL image withdraws this and earlier offers.
 * ttl is the remaining offer time at the Manager when it received the poll. */
void stand_device_test(Stand *s, const char *boot, const char *offered_boot,
                       uint32_t id, const uint8_t *pp01, size_t n,
                       int64_t ttl, int64_t t1, int64_t local);

/* One poll's four timestamps: t1 sent and t4 received (local), t2 received and
 * t3 sent (Manager). Call it as soon as the answer arrives: a correction
 * starts at t4. `new_connection` is set for the first poll over a new
 * connection, whose handshake makes its round trip meaningless. */
void stand_time_sample(Stand *s, int64_t t1, int64_t t2, int64_t t3, int64_t t4,
                       bool new_connection);

/* Manager time for local time `local`, as the stand currently estimates it. */
int64_t stand_manager_time(const Stand *s, int64_t local);

/* The local time of the next frame after `local`: frames fall every
 * 25 ms of Manager time, so every stand shows them together. */
int64_t stand_next_frame(const Stand *s, int64_t local);

/* At boot: the identity record's stand number and whether it holds a key
 * (0 and false without a valid record), and a number the Manager sent before,
 * from NVS (0 if none), which wins. */
void stand_boot_identity(Stand *s, uint16_t provisioned, bool has_key,
                         uint16_t stored, int64_t local);

/* The network changed: polls start over on it, though a refusal stands until
 * the Manager answers. Without a network, the addresses go too. */
void stand_network(Stand *s, StandNetwork network);

/* The addresses on the network and where its DNS servers came from. */
void stand_addresses(Stand *s, bool ipv4, bool ipv6_global, StandDns dns);

/* A poll failed: the Manager couldn't be reached, or `refused` the stand. */
void stand_poll_failed(Stand *s, bool refused);

/* The Manager's answer to a poll: the stand's number (0 if none) and its
 * Identify counter. A rise in the counter runs Identify, except on the first
 * answer after boot, which takes the counter over. Returns true if the stand
 * number changed, for the shell to store. */
bool stand_poll_answer(Stand *s, uint16_t number, uint32_t identify, int64_t local);

/* Identify, from `local`: blink, stand number, blink, stand number, 14 s in
 * all, over whatever shows, which then shows again. */
void stand_identify(Stand *s, int64_t local);

/* The setup hotspot runs from now until the stand reboots: the show stops
 * and the strip holds the stand number steady, dark without one. */
void stand_hotspot(Stand *s);
void stand_set_level(Stand *s, uint8_t percent);

/* The strip at local time `local`: 12 pixels of G, R, B, W. */
void stand_frame(const Stand *s, int64_t local, uint8_t grbw[STAND_PIXELS * 4]);

/* The poll fields at local time `local`. */
void stand_poll_fields(const Stand *s, int64_t local, StandPollFields *out);
/* A show must be visible, not overridden by Identify, setup or a test. */
bool stand_can_download(const Stand *s, int64_t local, uint64_t revision);

/* Persisted identity of a trial, and the Manager's acknowledgement of it. */
typedef struct {
  uint32_t id;
  uint64_t revision;
  uint8_t mac[6];
  char previous_boot[17], boot[17], sha256[65];
} StandTrial;

enum { TRIAL_PREPARED = 1, TRIAL_PROOF, TRIAL_CONFIRMING, TRIAL_CONFIRMED, TRIAL_ROLLBACK,
       TRIAL_MARKING, TRIAL_RESTORING };
typedef struct {
  uint32_t version, phase;
  StandTrial trial;
  char previous_hash[65];
} StandTrialRecord;

_Static_assert(sizeof(StandTrial) == 128 && offsetof(StandTrial, revision) == 8,
               "StandTrial layout changed");
_Static_assert(sizeof(StandTrialRecord) == 208 && offsetof(StandTrialRecord, previous_hash) == 136,
               "Stored trial layout changed");

typedef struct {
  char seed[65];
  bool missing, complete, verified, trial, pending, valid, unregistered, selected;
} StandFallback;
bool stand_boot_record(StandTrialRecord *record, const uint8_t mac[6], bool missing, bool complete);
bool stand_boot_fallback(StandFallback *slot, const char running_hash[65],
                         bool (*save)(void), bool (*select)(void), bool (*mark)(void), bool (*clear)(void));

typedef struct {
  double id, revision, size, ttl;
  const char *sha256, *boot, *previous_boot, *url, *mac, *state;
  bool withdrawal;
} StandUpdateMessage;

enum { OFFER_IGNORED, OFFER_ACCEPTED, OFFER_REFUSED };
uint64_t stand_offer_revision(double revision);
int stand_firmware_offer(StandDownload *download, const StandUpdateMessage *message,
                         const char *boot, int64_t local, bool available, bool visible);
bool stand_outcome_ack(const StandTrialRecord *record, const StandUpdateMessage *message,
                       const char *boot);
int64_t stand_switch_offer(const StandUpdateMessage *message, const uint8_t mac[6],
                           int64_t start, int64_t local, StandTrial *offer);
typedef struct {
  int64_t (*now)(void);
  bool (*visible)(int64_t, uint64_t);
  bool (*fallback)(void);
  bool (*select)(const void *);
  bool (*mark)(void);
  bool (*save)(void *, const StandTrialRecord *);
} StandTrialOps;
enum { SWITCH_SKIP, SWITCH_RESTORE, SWITCH_RESTART };
int stand_switch_trial(StandTrialRecord *record, const StandTrial *offer, const StandTrial *held,
                       const char *running_hash, const void *verified_slot, int64_t ttl,
                       int64_t start, const StandTrialOps *ops);
int stand_confirm_trial(StandTrialRecord *record, const StandUpdateMessage *message,
                        const uint8_t mac[6], bool pending, bool rollback, const StandTrialOps *ops);

bool stand_trial_record_valid(const StandTrialRecord *record, const uint8_t mac[6]);
bool pp_trial_switchable(const uint8_t mac[6], const StandTrial *offer, const StandTrial *held,
                         bool verified, bool fallback, int64_t local);
bool pp_trial_confirmable(const uint8_t mac[6], const StandTrial *trial,
                          const StandTrial *ack, int64_t local);
bool pp_trial_begin_confirmation(StandTrialRecord *record, bool pending, bool rollback_possible,
                                 bool (*save)(void *, const StandTrialRecord *), void *context);

/* Reconcile a persisted trial after reset. `previous` and `target` match the
 * running hash to the record; `verified` is signature verification of that
 * slot. `pending` and `valid` are bootloader states of the running slot,
 * `rollback_possible` describes the bootloader fallback, and `new_boot`
 * means the boot ID differs from the one that prepared the trial. */
uint32_t stand_trial_recover(uint32_t phase, bool verified, bool previous, bool target,
                            bool pending, bool valid, bool rollback_possible, bool new_boot);
/* Publish a recovered phase only after its complete record is persisted. */
bool stand_trial_reconcile(StandTrialRecord *record, bool verified, const char *running_hash,
                           bool pending, bool valid, bool rollback_possible, const char *boot,
                           bool (*save)(void *, const StandTrialRecord *), void *context);
bool stand_trial_rollback_needed(const StandTrialRecord *record, bool verified,
                                 const char *running_hash, bool rollback_possible, bool fallback_verified);
bool stand_trial_rollback_reportable(const StandTrialRecord *record, bool verified,
                                     const char *running_hash, bool pending, bool valid, const char *boot);
bool stand_trial_timeout(StandTrialRecord *record, bool pending, int64_t local,
                         bool (*save)(void *, const StandTrialRecord *), void *context);
enum { USB_TRIAL_NONE, USB_TRIAL_BLOCKED, USB_TRIAL_DONE, USB_TRIAL_RECEIPT_SIZE = 80, USB_TRIAL_MARKER_SIZE = 84,
       USB_TRIAL_MARKER_OFFSET = 0x12000 };
bool stand_usb_erased(const uint8_t *bytes, size_t size);
bool stand_usb_initial_selector(const uint8_t *bytes, size_t size);
bool stand_usb_receipt_matches(const uint8_t *marker, size_t marker_size,
                               const uint8_t *receipt, size_t receipt_size);
/* Finish a USB install only on verified ota_0 with initial selectors.
 * A matching receipt can resume marker consumption without clearing trial
 * state, provided `trial_state_clean` confirms both trial keys are absent. */
int stand_usb_trial_bootstrap_v4(const uint8_t *marker, size_t size, bool verified, const char *running_hash,
                                 bool selectors_initial, bool running_ota0, bool receipt_match, bool trial_state_clean,
                                 bool (*erase)(void *, const char *), bool (*save_receipt)(void *, const uint8_t *, size_t),
                                 bool (*commit)(void *), bool (*consume)(void *), void *context);
enum { TRIAL_MARK_FAILED, TRIAL_MARK_CONFIRMED, TRIAL_MARK_ROLLBACK };
bool stand_trial_begin_confirmation(StandTrialRecord *record, const Stand *stand,
                                    const StandTrial *ack, bool pending, bool rollback_possible,
                                    int64_t local, bool (*save)(void *, const StandTrialRecord *), void *context);
int stand_trial_finish_confirmation(StandTrialRecord *record, bool marked, int64_t local,
                                    bool (*save)(void *, const StandTrialRecord *), void *context);
enum { TRIAL_NOT_PREPARED, TRIAL_PREPARE_UNSAVED, TRIAL_PREPARE_SAVED };
int stand_trial_prepare(StandTrialRecord *record, const StandTrial *offer, const char *previous_hash,
                        bool eligible, bool (*save)(void *, const StandTrialRecord *), void *context);
enum { TRIAL_RESTORE_WAIT, TRIAL_RESTORE_SELECT, TRIAL_RESTORE_MARK, TRIAL_RESTORE_CLEAR,
       TRIAL_RESTORE_RESCUE_PREVIOUS };
/* Choose one restoration step. The running-slot flags combine signature
 * verification and the recorded hashes; `previous_slot_verified` allows
 * rescue from the target. `selected_running` and `selected_valid` describe
 * the boot selector; `marked_this_boot` records a successful mark by the shell. */
int stand_trial_restore_step(StandTrialRecord *record, const char *boot, bool running_previous_verified,
                             bool running_target_verified, bool previous_slot_verified,
                             bool selected_running, bool marked_this_boot,
                             bool (*save)(void *, const StandTrialRecord *), void *context, bool selected_valid);
bool stand_trial_authorization_valid(int64_t ttl, int64_t request_start, int64_t local);
bool stand_trial_restart_authorized(bool switched, bool target_selected, int64_t ttl,
                                    int64_t request_start, int64_t local);
bool stand_trial_outcome_matches(const StandTrial *trial, const StandTrial *ack,
                                 uint32_t phase, bool confirmed, const char *boot);

/* A boot-bound authorization can switch only the verified image it names. */
bool stand_trial_switchable(const Stand *s, const StandTrial *offer, const StandTrial *held,
                            bool verified, bool fallback, int64_t local);

/* Acknowledgement alone is insufficient: playback must still be visible and
 * the boot-local deadline must not have passed when the slot is marked valid. */
bool stand_trial_confirmable(const Stand *s, const StandTrial *trial,
                             const StandTrial *ack, int64_t local);

/* What the shell adds to a poll body. Strings are NUL-terminated; an empty
 * address is unknown. A channel of 0 means RSSI and BSSID are unknown. */
typedef struct {
  const char *firmware, *build, *boot_id;
  uint32_t counter;
  int8_t rssi;
  uint8_t bssid[6];
  uint8_t channel;
  uint32_t free_heap;
  char ipv4_address[16], ipv6_address[40];
} StandPollStatus;

size_t pp_poll_body(const uint8_t mac[6], const StandDisplay *display,
                    const StandConnection *connection, const PlaybackReport *report,
                    uint32_t test_seen, int64_t local, const StandPollStatus *status,
                    char *out, size_t cap);

typedef struct {
  const char *firmware_sha256, *download_state, *download_error;
  uint32_t download_id, download_offset;
  bool fallback;
} StandUpdateStatus;

size_t stand_poll_update(char *out, size_t cap, size_t len, const StandUpdateStatus *update,
                         const StandTrial *trial, const char *trial_state);

/* The JSON body of a poll sent at local time `local` (which is its t1) into
 * `out`: its length, or 0 if it doesn't fit in `cap` bytes. The shell signs
 * exactly these bytes. */
size_t stand_poll_body(const Stand *s, int64_t local, const StandPollStatus *status,
                       char *out, size_t cap);

/* How long after the last poll's outcome to poll again, µs: at once on a new
 * network, 5 s after an answer, backing off from 5 s to 60 s while the Manager
 * can't be reached, and 60 s when refused or without a key. `random` (any
 * value) spreads a backoff over its last quarter so stands don't poll a
 * recovering Manager together. */
int64_t stand_poll_wait(const Stand *s, uint32_t random);

typedef struct {
  uint8_t *bytes;
  size_t capacity, len;
  int64_t first;
  bool overflow;
} StandResponse;

typedef struct {
  int64_t last;
  uint32_t network, counter;
  bool reset_client;
} StandSchedule;

void stand_http_receive(StandResponse *response, int64_t local, const void *data, int32_t len);
bool stand_http_ok(const StandResponse *response, int32_t status);
uint32_t stand_range_retry_ms(const StandResponse *response, int32_t status, size_t expected);
bool stand_poll_due(StandSchedule *schedule, const StandConnection *connection,
                    int64_t local, uint32_t jitter);
uint32_t stand_range_length(uint32_t offset, uint32_t size, uint32_t capacity, uint32_t *counter);

/* Which network to join: 40C3 when a scan sees it, otherwise the stored test
 * network. The shell scans when asked, joins what these calls return, and
 * reports whether it has an address (IPv4 or global IPv6). */
typedef struct {
  StandNetwork target; /* the network joined or being joined */
  bool has_test, addressed, scanning;
  /* Local times: when the stand began to join `target` or lost its address
   * there, and the next scan. */
  int64_t since, scan_at, join_at;
} StandWifi;

size_t stand_wifi_size(void);
/* `has_test`: whether a test network is stored. */
void stand_wifi_init(StandWifi *w, bool has_test, int64_t local);
/* Whether to start a scan of all channels now. */
bool stand_wifi_scan_due(const StandWifi *w, int64_t local);
/* A scan finished: the network to join now, or STAND_NETWORK_NONE to stay. */
StandNetwork stand_wifi_scanned(StandWifi *w, bool sees_40c3, int64_t local);
/* Whether the stand has an address on the network it joined. */
void stand_wifi_address(StandWifi *w, bool addressed, int64_t local);
/* The network to switch to now, or STAND_NETWORK_NONE to stay. */
StandNetwork stand_wifi_check(StandWifi *w, int64_t local);
void stand_wifi_dropped(StandWifi *w, int64_t local);
bool stand_wifi_connect_due(StandWifi *w, bool associated, bool scanning, int64_t local);

typedef struct {
  bool dropped, associated, addressed, scan_done, sees_venue;
} StandWifiEvents;

typedef struct {
  StandNetwork join, online;
  bool connect;
} StandWifiAction;

StandWifiAction stand_wifi_step(StandWifi *w, StandWifiEvents events,
                                bool (*scan_venue)(void), int64_t local);

/* The setup hotspot's channel, by the venue's access-point rules: 1, 5 or 9
 * (at 20 MHz), whichever the fewest of the `n` access points heard overlap,
 * given their primary channels; the lowest of a tie. */
uint8_t stand_hotspot_channel(const uint8_t *heard, size_t n);

/* The BOOT button, all zero at boot. Holding it about 4 s and releasing it
 * opens the setup hotspot; nothing else does. */
typedef struct {
  int64_t pressed_at; /* local time it went down */
  bool pressed;
} StandButton;

/* The button as the shell reads it at local time `local`: true once, on the
 * release that ends a hold of at least 4 s. */
bool stand_button(StandButton *b, bool pressed, int64_t local);
