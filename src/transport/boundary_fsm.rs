#![forbid(unsafe_code)]

//! Narrow-waist Layer-3 boundary FSM and weak-commutativity quotient laws.
//!
//! 100% `wasm32-unknown-unknown` compatible core with `#![forbid(unsafe_code)]`
//! and zero external dependencies.

use crate::vpn_l3_proto::KillSwitchMode;

/// Maximum consecutive transient backpressure events before the livelock brake
/// trips for the current drain tick. Exceeding this drops cleanly without
/// spinning forever and without falsely declaring a fatal tunnel fault.
pub const MAX_TRANSIENT_CONSECUTIVE: u32 = 64;

/// Narrow-waist health states of the Layer-3 tunnel boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TunnelHealthState {
    Disconnected,
    Connecting,
    Live,
    DegradedWarned,
    Faulted,
}

impl TunnelHealthState {
    /// Returns the canonical lowercase status string for UI/JSON reporting.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Live => "live",
            Self::DegradedWarned => "degraded_warned",
            Self::Faulted => "faulted",
        }
    }
}

/// Pure error classification separating dissipative backpressure from fatal
/// descriptor teardown and peer closure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoFaultClass {
    TransientBackpressure,
    FatalDescriptor,
    PeerClosed,
}

/// Platform-independent I/O error tag suitable for `wasm32` targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IoErrorTag {
    WouldBlock,
    TimedOut,
    Interrupted,
    ConnectionRefused,
    ConnectionReset,
    HostUnreachable,
    NetworkUnreachable,
    BrokenPipe,
    UnexpectedEof,
    ConnectionAborted,
    NotConnected,
    PermissionDenied,
    NotFound,
    InvalidInput,
    Other,
}

/// Boundary state-machine input events across data plane and policy plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryEvent {
    HandshakeOk,
    TransientIoBurst { consecutive: u32 },
    FatalIoFault,
    UnexpectedChildExit,
    IntentionalDisconnect,
    SetKillSwitch(KillSwitchMode),
}

/// Observable snapshot of the Layer-3 tunnel boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundarySnapshot {
    pub state: TunnelHealthState,
    pub kill_switch: KillSwitchMode,
    pub transient_drops: u64,
    pub retry_brake_trips: u64,
    pub raw_egress_exposed: bool,
    pub fault_code: Option<&'static str>,
}

impl BoundarySnapshot {
    /// Cold-start snapshot (`Disconnected`, `KillSwitchMode::Off`, zero drops,
    /// no raw egress exposure).
    pub const fn cold_start() -> Self {
        Self {
            state: TunnelHealthState::Disconnected,
            kill_switch: KillSwitchMode::Off,
            transient_drops: 0,
            retry_brake_trips: 0,
            raw_egress_exposed: false,
            fault_code: None,
        }
    }
}

impl Default for BoundarySnapshot {
    fn default() -> Self {
        Self::cold_start()
    }
}

/// O(1) decision returned by [`L3BoundaryFsm::on_transient_io`] for hot-path
/// non-blocking UDP/TUN drain loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransientDecision {
    pub should_yield: bool,
    pub drop_packet: bool,
    pub brake_tripped: bool,
    pub consecutive: u32,
}

/// O(1) narrow-waist state machine governing Layer-3 tunnel health, bounded
/// transient retry-ceiling braking, and Danger-Model exposure accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L3BoundaryFsm {
    snapshot: BoundarySnapshot,
    consecutive_transient: u32,
}

impl Default for L3BoundaryFsm {
    fn default() -> Self {
        Self::new()
    }
}

impl L3BoundaryFsm {
    /// Creates a new boundary FSM at cold start (`Disconnected`, `KillSwitchMode::Off`).
    pub const fn new() -> Self {
        Self {
            snapshot: BoundarySnapshot::cold_start(),
            consecutive_transient: 0,
        }
    }

    /// Reconstructs an FSM from an existing [`BoundarySnapshot`].
    pub const fn from_snapshot(snapshot: BoundarySnapshot) -> Self {
        Self {
            snapshot,
            consecutive_transient: 0,
        }
    }

    /// Returns the current observable snapshot.
    pub const fn snapshot(&self) -> BoundarySnapshot {
        self.snapshot
    }

    /// Returns the current consecutive transient I/O streak length.
    pub const fn consecutive_transient(&self) -> u32 {
        self.consecutive_transient
    }

    /// Transitions into `Connecting` prior to handshake completion.
    pub fn set_connecting(&mut self) -> BoundarySnapshot {
        self.snapshot.state = TunnelHealthState::Connecting;
        self.snapshot.raw_egress_exposed = false;
        self.snapshot.fault_code = None;
        self.consecutive_transient = 0;
        self.snapshot
    }

    /// Applies one [`BoundaryEvent`] deterministically in O(1) time.
    pub fn step(&mut self, event: BoundaryEvent) -> BoundarySnapshot {
        self.snapshot = apply(self.snapshot, event);
        match event {
            BoundaryEvent::TransientIoBurst { consecutive } => {
                self.consecutive_transient = consecutive;
            }
            BoundaryEvent::HandshakeOk
            | BoundaryEvent::FatalIoFault
            | BoundaryEvent::UnexpectedChildExit
            | BoundaryEvent::IntentionalDisconnect => {
                self.consecutive_transient = 0;
            }
            BoundaryEvent::SetKillSwitch(_) => {}
        }
        self.snapshot
    }

    /// Resets the consecutive transient backpressure streak after a successful
    /// packet send or write.
    pub fn record_io_ok(&mut self) {
        self.consecutive_transient = 0;
    }

    /// Advances the bounded livelock brake on a transient backpressure error.
    /// Yields at most once on `consecutive == 1` and trips the drain-tick brake
    /// once `consecutive > MAX_TRANSIENT_CONSECUTIVE` while preserving `Live`.
    pub fn on_transient_io(&mut self) -> TransientDecision {
        let consecutive = self.consecutive_transient.saturating_add(1);
        self.step(BoundaryEvent::TransientIoBurst { consecutive });
        TransientDecision {
            should_yield: consecutive == 1,
            drop_packet: consecutive > 1,
            brake_tripped: consecutive > MAX_TRANSIENT_CONSECUTIVE,
            consecutive,
        }
    }
}

/// Pure O(1) state-transition function over [`BoundarySnapshot`].
pub const fn apply(mut snapshot: BoundarySnapshot, event: BoundaryEvent) -> BoundarySnapshot {
    match event {
        BoundaryEvent::HandshakeOk => {
            snapshot.state = TunnelHealthState::Live;
            snapshot.raw_egress_exposed = false;
            snapshot.fault_code = None;
        }
        BoundaryEvent::TransientIoBurst { consecutive } => {
            if matches!(
                snapshot.state,
                TunnelHealthState::Live | TunnelHealthState::DegradedWarned
            ) {
                snapshot.transient_drops = snapshot.transient_drops.saturating_add(1);
                if consecutive > MAX_TRANSIENT_CONSECUTIVE {
                    snapshot.retry_brake_trips = snapshot.retry_brake_trips.saturating_add(1);
                }
            }
        }
        BoundaryEvent::FatalIoFault => {
            snapshot.state = TunnelHealthState::Faulted;
            snapshot.raw_egress_exposed =
                matches!(snapshot.kill_switch, KillSwitchMode::Off);
            snapshot.fault_code = Some("fatal_io_fault");
        }
        BoundaryEvent::UnexpectedChildExit => {
            snapshot.state = TunnelHealthState::Faulted;
            snapshot.raw_egress_exposed =
                matches!(snapshot.kill_switch, KillSwitchMode::Off);
            snapshot.fault_code = Some("unexpected_child_exit");
        }
        BoundaryEvent::IntentionalDisconnect => {
            snapshot.state = TunnelHealthState::Disconnected;
            snapshot.raw_egress_exposed = false;
            snapshot.fault_code = None;
        }
        BoundaryEvent::SetKillSwitch(mode) => {
            snapshot.kill_switch = mode;
            snapshot.raw_egress_exposed = matches!(snapshot.state, TunnelHealthState::Faulted)
                && matches!(mode, KillSwitchMode::Off);
        }
    }
    snapshot
}

/// Measures the observable quotient defect between
/// `apply(apply(*s, TransientIoBurst { consecutive: burst }), SetKillSwitch(ks))`
/// and
/// `apply(apply(*s, SetKillSwitch(ks)), TransientIoBurst { consecutive: burst })`
/// over `(state, kill_switch, raw_egress_exposed)`.
///
/// Exact weak commutativity requires this defect to equal `0.0`.
pub fn commutator_defect(s: &BoundarySnapshot, ks: KillSwitchMode, burst: u32) -> f64 {
    let s_ab = apply(
        apply(*s, BoundaryEvent::TransientIoBurst { consecutive: burst }),
        BoundaryEvent::SetKillSwitch(ks),
    );
    let s_ba = apply(
        apply(*s, BoundaryEvent::SetKillSwitch(ks)),
        BoundaryEvent::TransientIoBurst { consecutive: burst },
    );

    let mut defect = 0.0f64;
    if s_ab.state != s_ba.state {
        defect += 1.0;
    }
    if s_ab.kill_switch != s_ba.kill_switch {
        defect += 1.0;
    }
    if s_ab.raw_egress_exposed != s_ba.raw_egress_exposed {
        defect += 1.0;
    }
    defect
}

/// Pure `wasm32`-compatible classification of I/O error kind + optional OS errno.
///
/// Separates transient backpressure (`WouldBlock`, `TimedOut`, `Interrupted`,
/// `ENOBUFS` `11/35/55/105/10035/10055`) from fatal descriptor/network teardown
/// (`ENODEV`, `EPIPE`, `EBADF`, `EPERM`, `ENETDOWN`) and peer closure.
pub const fn classify_io_error_kind(
    kind: IoErrorTag,
    raw_os_error: Option<i32>,
) -> IoFaultClass {
    if let Some(code) = raw_os_error {
        match code {
            // EPERM(1), ENXIO(6), EBADF(9), EACCES(13), ENODEV(19), EPIPE(32),
            // ENETDOWN(50 BSD/macOS, 100 Linux, 10050 Winsock), WSAEBADF(10009)
            1 | 6 | 9 | 13 | 19 | 32 | 50 | 100 | 10009 | 10050 => {
                return IoFaultClass::FatalDescriptor;
            }
            // EINTR(4), EAGAIN/EWOULDBLOCK(11 Linux, 35 BSD/macOS, 10035 Winsock),
            // ENOBUFS(55 BSD/macOS, 105 Linux, 10055 Winsock),
            // ETIMEDOUT(60 BSD/macOS, 110 Linux, 10060 Winsock)
            4 | 11 | 35 | 55 | 60 | 105 | 110 | 10035 | 10055 | 10060 => {
                return IoFaultClass::TransientBackpressure;
            }
            _ => {}
        }
    }

    match kind {
        IoErrorTag::WouldBlock
        | IoErrorTag::TimedOut
        | IoErrorTag::Interrupted
        | IoErrorTag::ConnectionRefused
        | IoErrorTag::ConnectionReset
        | IoErrorTag::HostUnreachable
        | IoErrorTag::NetworkUnreachable => IoFaultClass::TransientBackpressure,
        IoErrorTag::UnexpectedEof
        | IoErrorTag::ConnectionAborted
        | IoErrorTag::NotConnected => IoFaultClass::PeerClosed,
        IoErrorTag::BrokenPipe
        | IoErrorTag::PermissionDenied
        | IoErrorTag::NotFound
        | IoErrorTag::InvalidInput
        | IoErrorTag::Other => IoFaultClass::FatalDescriptor,
    }
}

/// Converts a `std::io::ErrorKind` into [`IoErrorTag`] on native targets.
#[cfg(not(target_arch = "wasm32"))]
pub fn io_error_tag_from_std(kind: std::io::ErrorKind) -> IoErrorTag {
    use std::io::ErrorKind;
    match kind {
        ErrorKind::WouldBlock => IoErrorTag::WouldBlock,
        ErrorKind::TimedOut => IoErrorTag::TimedOut,
        ErrorKind::Interrupted => IoErrorTag::Interrupted,
        ErrorKind::ConnectionRefused => IoErrorTag::ConnectionRefused,
        ErrorKind::ConnectionReset => IoErrorTag::ConnectionReset,
        ErrorKind::HostUnreachable => IoErrorTag::HostUnreachable,
        ErrorKind::NetworkUnreachable => IoErrorTag::NetworkUnreachable,
        ErrorKind::BrokenPipe => IoErrorTag::BrokenPipe,
        ErrorKind::UnexpectedEof => IoErrorTag::UnexpectedEof,
        ErrorKind::ConnectionAborted => IoErrorTag::ConnectionAborted,
        ErrorKind::NotConnected => IoErrorTag::NotConnected,
        ErrorKind::PermissionDenied => IoErrorTag::PermissionDenied,
        ErrorKind::NotFound => IoErrorTag::NotFound,
        ErrorKind::InvalidInput => IoErrorTag::InvalidInput,
        _ => IoErrorTag::Other,
    }
}

/// Classifies a `std::io::Error` into [`IoFaultClass`] using both `ErrorKind`
/// and platform `raw_os_error()`.
#[cfg(not(target_arch = "wasm32"))]
pub fn classify_std_io_error(err: &std::io::Error) -> IoFaultClass {
    classify_io_error_kind(io_error_tag_from_std(err.kind()), err.raw_os_error())
}
