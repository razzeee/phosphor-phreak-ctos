use crate::playback::Display;
use core::mem::MaybeUninit;

pub(super) const POLL_US: i64 = 5_000_000;
const MAX_BACKOFF_US: i64 = 60_000_000;
const JOIN_TIMEOUT_US: i64 = 60_000_000;
const VENUE_RETRY_US: i64 = 300_000_000;
const SCAN_US: i64 = 10_000_000;
const REJOIN_US: i64 = 2_000_000;
const ATTEMPT_US: i64 = 15_000_000;
const HOTSPOT_HOLD_US: i64 = 4_000_000;

const NONE: u32 = 0;
const VENUE: u32 = 1;
const TEST: u32 = 2;

#[repr(u8)]
#[derive(PartialEq)]
enum Poll {
    None,
    Answered,
    Unreachable,
    Refused,
}

#[repr(C)]
pub(super) struct Connection {
    pub network: u32,
    pub dns: u32,
    pub identify_seen: u32,
    poll: Poll,
    unreachable: u8,
    answered: bool,
    has_key: bool,
    pub ipv4: bool,
    pub ipv6_global: bool,
}

impl Connection {
    pub fn status_color(&self) -> Option<[u8; 4]> {
        const RED: [u8; 4] = [255, 0, 0, 0];
        match (self.has_key, self.network, &self.poll) {
            (false, _, _) => Some(RED),
            (_, NONE, _) => Some([0xb7, 0x8f, 0xbf, 0]),
            (_, _, Poll::Answered) => None,
            (_, _, Poll::Refused) => Some(RED),
            _ => Some([0xe0, 0x9a, 0x2a, 0]),
        }
    }
}

#[unsafe(no_mangle)]
pub(super) extern "C" fn pp_boot_identity(
    connection: &mut Connection,
    display: &mut Display,
    provisioned: u16,
    has_key: bool,
    stored: u16,
    local: i64,
) {
    connection.has_key = has_key;
    display.number = if stored == 0 { provisioned } else { stored };
    if display.number != 0 {
        display.number_from = local;
    }
}

#[unsafe(no_mangle)]
pub(super) extern "C" fn pp_network(connection: &mut Connection, network: u32) {
    if connection.network != network {
        connection.unreachable = 0;
        if connection.poll != Poll::Refused {
            connection.poll = Poll::None;
        }
    }
    connection.network = network;
    if network == NONE {
        connection.ipv4 = false;
        connection.ipv6_global = false;
        connection.dns = 0;
    }
}

#[unsafe(no_mangle)]
pub(super) extern "C" fn pp_poll_failed(connection: &mut Connection, refused: bool) {
    if refused {
        connection.poll = Poll::Refused;
    } else {
        connection.poll = Poll::Unreachable;
        connection.unreachable = connection.unreachable.saturating_add(1);
    }
}

#[unsafe(no_mangle)]
pub(super) extern "C" fn pp_poll_answer(
    connection: &mut Connection,
    display: &mut Display,
    number: u16,
    identify: u32,
    local: i64,
) -> bool {
    connection.poll = Poll::Answered;
    connection.unreachable = 0;
    if connection.answered && identify > connection.identify_seen {
        display.identify_from = local;
    }
    connection.identify_seen = identify;
    connection.answered = true;
    if number == 0 || number == display.number {
        return false;
    }
    display.number = number;
    display.number_from = local;
    true
}

#[unsafe(no_mangle)]
pub(super) extern "C" fn pp_poll_wait(connection: &Connection, random: u32) -> i64 {
    let limit = match (connection.has_key, &connection.poll) {
        (false, _) | (_, Poll::Refused) => MAX_BACKOFF_US,
        (_, Poll::None) => return 0,
        (_, Poll::Answered) => return POLL_US,
        (_, Poll::Unreachable) => {
            let doublings = connection.unreachable.saturating_sub(1).min(4);
            (POLL_US << doublings).min(MAX_BACKOFF_US)
        }
    };
    let quarter = limit / 4;
    limit - quarter + quarter * i64::from(random) / i64::from(u32::MAX)
}

#[repr(C)]
pub(super) struct Wifi {
    target: u32,
    has_test: bool,
    addressed: bool,
    scanning: bool,
    since: i64,
    scan_at: i64,
    join_at: i64,
}

impl Wifi {
    fn join(&mut self, network: u32, local: i64) -> u32 {
        self.target = network;
        self.addressed = false;
        self.since = local;
        self.join_at = local + REJOIN_US;
        if network == TEST {
            self.scan_at = local + VENUE_RETRY_US;
        }
        network
    }
}

#[unsafe(no_mangle)]
extern "C" fn stand_wifi_init(out: &mut MaybeUninit<Wifi>, has_test: bool, local: i64) {
    out.write(Wifi {
        target: NONE,
        has_test,
        addressed: false,
        scanning: false,
        since: 0,
        scan_at: local,
        join_at: 0,
    });
}

#[unsafe(no_mangle)]
extern "C" fn stand_wifi_scan_due(wifi: &Wifi, local: i64) -> bool {
    wifi.target != VENUE && local >= wifi.scan_at
}

#[unsafe(no_mangle)]
extern "C" fn stand_wifi_scanned(wifi: &mut Wifi, sees_venue: bool, local: i64) -> u32 {
    if sees_venue {
        return wifi.join(VENUE, local);
    }
    if wifi.has_test && wifi.target != TEST {
        return wifi.join(TEST, local);
    }
    wifi.scan_at = local
        + if wifi.has_test {
            VENUE_RETRY_US
        } else {
            SCAN_US
        };
    NONE
}

#[unsafe(no_mangle)]
extern "C" fn stand_wifi_address(wifi: &mut Wifi, addressed: bool, local: i64) {
    if wifi.addressed && !addressed {
        wifi.since = local;
    }
    wifi.addressed = addressed;
}

#[unsafe(no_mangle)]
extern "C" fn stand_wifi_check(wifi: &mut Wifi, local: i64) -> u32 {
    if wifi.target == VENUE
        && !wifi.addressed
        && wifi.has_test
        && local - wifi.since >= JOIN_TIMEOUT_US
    {
        return wifi.join(TEST, local);
    }
    NONE
}

#[unsafe(no_mangle)]
extern "C" fn stand_wifi_dropped(wifi: &mut Wifi, local: i64) {
    wifi.join_at = local + REJOIN_US;
}

#[unsafe(no_mangle)]
extern "C" fn stand_wifi_connect_due(
    wifi: &mut Wifi,
    associated: bool,
    scanning: bool,
    local: i64,
) -> bool {
    if wifi.target == NONE || associated || scanning || local < wifi.join_at {
        return false;
    }
    wifi.join_at = local + ATTEMPT_US;
    true
}

#[repr(C)]
struct WifiEvents {
    dropped: bool,
    associated: bool,
    addressed: bool,
    scan_done: bool,
    sees_venue: bool,
}

#[repr(C)]
struct WifiAction {
    join: u32,
    online: u32,
    connect: bool,
}

#[unsafe(no_mangle)]
extern "C" fn stand_wifi_step(
    wifi: &mut Wifi,
    events: WifiEvents,
    scan_venue: Option<extern "C" fn() -> bool>,
    local: i64,
) -> WifiAction {
    if events.dropped {
        stand_wifi_dropped(wifi, local);
    }
    stand_wifi_address(wifi, events.addressed, local);
    let mut join = stand_wifi_check(wifi, local);
    if events.scan_done {
        wifi.scanning = false;
        let seen = stand_wifi_scanned(wifi, scan_venue.is_some() && events.sees_venue, local);
        if seen != NONE {
            join = seen;
        }
    } else if !wifi.scanning && stand_wifi_scan_due(wifi, local) {
        if let Some(scan) = scan_venue {
            wifi.scanning = scan();
        } else {
            join = stand_wifi_scanned(wifi, false, local);
        }
    }
    WifiAction {
        join,
        online: if wifi.addressed { wifi.target } else { NONE },
        connect: join == NONE
            && stand_wifi_connect_due(wifi, events.associated, wifi.scanning, local),
    }
}

#[repr(C)]
struct Button {
    pressed_at: i64,
    pressed: bool,
}

#[unsafe(no_mangle)]
extern "C" fn stand_button(button: &mut Button, pressed: bool, local: i64) -> bool {
    let released = button.pressed && !pressed;
    if pressed && !button.pressed {
        button.pressed_at = local;
    }
    button.pressed = pressed;
    released && local - button.pressed_at >= HOTSPOT_HOLD_US
}

#[unsafe(no_mangle)]
unsafe extern "C" fn stand_hotspot_channel(heard: *const u8, n: usize) -> u8 {
    if n == 0 {
        return 1;
    }
    let heard = unsafe { core::slice::from_raw_parts(heard, n) };
    [1, 5, 9]
        .into_iter()
        .min_by_key(|&channel| heard.iter().filter(|ap| ap.abs_diff(channel) < 4).count())
        .unwrap()
}
