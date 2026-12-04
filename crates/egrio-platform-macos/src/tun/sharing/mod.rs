//! Carries macOS Internet Sharing clients through the active TUN session.
//!
//! macOS `/usr/libexec/InternetSharing` publishes the active sharing topology in
//! `SCDynamicStore` under `com.apple.NetworkSharing`:
//! ```text
//! ExternalInterfaces: [
//!   { ExternalInterface: "en10", InternalInterfaces: [ "bridge100" ] }
//! ]
//! ```
//! While TUN is open, [`InternetSharing`] watches that key and the routing
//! socket (`session.rs`), inspects each internal interface's active IPv4 and
//! IPv6 addresses via `getifaddrs(3)`, and reconciles [`pf::PF_ANCHOR`] and the
//! [`dns_relay::Ipv6DnsRelay`]. When Internet Sharing is off, PF is untouched
//! and no relay threads run.

mod dns_relay;
mod pf;

use std::ffi::{c_void, CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::{CFGetTypeID, TCFType};
use core_foundation::date::CFAbsoluteTimeGetCurrent;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::runloop::{
    kCFRunLoopCommonModes, kCFRunLoopDefaultMode, CFRunLoop, CFRunLoopSource,
    CFRunLoopSourceContext, CFRunLoopSourceCreate, CFRunLoopSourceSignal, CFRunLoopStop,
    CFRunLoopTimer, CFRunLoopTimerContext, CFRunLoopWakeUp,
};
use core_foundation::string::{CFString, CFStringRef};
use egrio_runtime::IpPrefix;
use system_configuration::dynamic_store::{
    SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
};

use super::MACOS_TUN_VIRTUAL_DNS;
use dns_relay::{Ipv6DnsRelay, Ipv6RelayBinding, Ipv6RelayTarget};
use pf::{
    valid_interface_name, Ipv6DnsRedirect, KernelPf, PfInterfaceRules, PfTable, StateKillTarget,
};

/// The `SCDynamicStore` key published by `/usr/libexec/InternetSharing`.
const NETWORK_SHARING_KEY: &str = "com.apple.NetworkSharing";
/// Retry cadence while waiting for a newly created bridge's IPv6 address to
/// finish Duplicate Address Detection (DAD).
const DAD_RETRY_INTERVAL: Duration = Duration::from_millis(300);
const MAX_DAD_RETRIES: u8 = 10;

/// One active shared internal interface observed from `com.apple.NetworkSharing`
/// and `getifaddrs(3)`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SharedInterface {
    name: String,
    index: u32,
    ipv4: Vec<(Ipv4Addr, u8)>,
    ipv6: Vec<(Ipv6Addr, u8)>,
}

/// Snapshot of all currently shared internal interfaces and their addresses.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct SharingSnapshot {
    interfaces: Vec<SharedInterface>,
}

/// What is currently applied in PF and the IPv6 DNS relay.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedPlan {
    interfaces: Vec<AppliedInterface>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedInterface {
    name: String,
    ipv4_addresses: Vec<Ipv4Addr>,
    bound_ipv6_addresses: Vec<Ipv6Addr>,
}

/// Keeps macOS Internet Sharing bridges routed through the TUN for the life of
/// one [`super::MacosTunSession`].
#[derive(Debug)]
pub(super) struct InternetSharing(Controller<KernelPf>);

impl InternetSharing {
    pub(super) fn new() -> Self {
        Self(Controller::new(KernelPf))
    }

    /// Reconciles PF rules and IPv6 DNS relays against the current
    /// `com.apple.NetworkSharing` and `getifaddrs(3)` state.
    ///
    /// Returns `true` when at least one IPv6 address on a shared interface is
    /// still tentative (DAD in progress) and should be retried shortly.
    pub(super) fn reconcile(&mut self) -> bool {
        let snapshot = observe_sharing();
        self.0
            .reconcile_snapshot(&snapshot, SocketAddr::from((MACOS_TUN_VIRTUAL_DNS, 53)))
    }
}

#[derive(Debug)]
struct Controller<P: PfTable> {
    applied: Option<AppliedPlan>,
    relay: Option<Ipv6DnsRelay>,
    active_targets: Vec<StateKillTarget>,
    pf: P,
}

impl<P: PfTable> Controller<P> {
    fn new(pf: P) -> Self {
        Self {
            applied: None,
            relay: None,
            active_targets: Vec::new(),
            pf,
        }
    }

    fn reconcile_snapshot(&mut self, snapshot: &SharingSnapshot, upstream: SocketAddr) -> bool {
        if snapshot.interfaces.is_empty() {
            if self.applied.is_some() {
                self.clear();
                log::info!("macOS TUN stopped carrying Internet Sharing");
            }
            return false;
        }

        let desired_v6_targets = ipv6_relay_targets(snapshot);
        if let Some(current) = &self.applied {
            if matches_applied_except_tentative(current, snapshot, &desired_v6_targets) {
                let any_missing = desired_v6_targets.iter().any(|target| {
                    !current.interfaces.iter().any(|iface| {
                        iface.name == target.interface
                            && iface.bound_ipv6_addresses.contains(&target.address)
                    })
                });
                return any_missing;
            }
        }

        let started = Ipv6DnsRelay::start(&desired_v6_targets, upstream);
        let next_plan = build_applied_plan(snapshot, &started.bindings);

        // If every bindable address is already applied and only tentative IPv6
        // addresses remain unbindable, leave the existing relay and PF states
        // untouched until DAD completes.
        if self.applied.as_ref() == Some(&next_plan) {
            return started.has_tentative;
        }

        let pf_interfaces = build_pf_interfaces(snapshot, &started.bindings);
        let rules = pf::render_rules(&pf_interfaces, MACOS_TUN_VIRTUAL_DNS);
        let record_targets = state_kill_targets(snapshot);
        let mut kill_targets = self.active_targets.clone();
        kill_targets.extend(record_targets.iter().cloned());
        kill_targets.sort();
        kill_targets.dedup();

        match self.pf.apply(&rules, &record_targets, &kill_targets) {
            Ok(()) => {
                // Swap relay after PF points at the new ports so there is no
                // window pointing at closed sockets.
                self.relay = started.relay;
                self.applied = Some(next_plan);
                self.active_targets = record_targets;
                let names: Vec<&str> = snapshot
                    .interfaces
                    .iter()
                    .map(|iface| iface.name.as_str())
                    .collect();
                log::info!("macOS TUN carries Internet Sharing on {}", names.join(", "));
            }
            Err(error) => {
                log::warn!("macOS TUN could not configure PF for Internet Sharing: {error}");
            }
        }

        started.has_tentative
    }

    /// Flushes the PF anchor, clears shared-subnet states, and stops any IPv6
    /// DNS relay.
    fn clear(&mut self) {
        if self.applied.take().is_some() || !self.active_targets.is_empty() {
            let targets = std::mem::take(&mut self.active_targets);
            self.pf.clear(&targets);
        }
        self.relay = None;
    }
}

impl<P: PfTable> Drop for Controller<P> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Removes any PF anchor rules and recorded shared-subnet states left behind by
/// a previous service process.
pub(super) fn remove_leftovers() {
    pf::remove_leftovers();
}

/// Watches `SCDynamicStore` for `com.apple.NetworkSharing` changes and retries
/// tentative IPv6 bridge bindings while DAD completes.
pub(super) struct SharingWatcher {
    stop_source: RunLoopSignal,
    retry_trigger: RetryTrigger,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for SharingWatcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SharingWatcher")
            .finish_non_exhaustive()
    }
}

/// Thread-safe handle for requesting a DAD retry on [`SharingWatcher`]'s
/// `CFRunLoop` (for example after `InterfaceWatcher` observes `RTM_NEWADDR`
/// for a tentative IPv6 address on a shared bridge).
#[derive(Clone)]
pub(super) struct RetryTrigger(RunLoopSignal);

impl std::fmt::Debug for RetryTrigger {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RetryTrigger")
            .finish_non_exhaustive()
    }
}

impl RetryTrigger {
    pub(super) fn trigger(&self) {
        self.0.signal();
    }
}

/// Retained pair of a version-0 `CFRunLoopSource` and its `CFRunLoop`.
#[derive(Clone)]
struct RunLoopSignal {
    source: CFRunLoopSource,
    run_loop: CFRunLoop,
}

// SAFETY: `CFRunLoopSourceSignal` and `CFRunLoopWakeUp` are documented by
// CoreFoundation as thread-safe across threads.
unsafe impl Send for RunLoopSignal {}
unsafe impl Sync for RunLoopSignal {}

impl RunLoopSignal {
    fn signal(&self) {
        // Signalling the version-0 source before waking the run loop handles
        // both a running loop and one that has not entered `CFRunLoopRun` yet.
        // SAFETY: valid retained `CFRunLoopSource` and `CFRunLoop`.
        unsafe {
            CFRunLoopSourceSignal(self.source.as_concrete_TypeRef());
            CFRunLoopWakeUp(self.run_loop.as_concrete_TypeRef());
        }
    }
}

impl SharingWatcher {
    pub(super) fn start(
        on_change: impl Fn() -> bool + Send + Sync + 'static,
        initial_retry: bool,
    ) -> Option<Self> {
        let on_change: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(on_change);
        let (ready_tx, ready_rx) =
            std::sync::mpsc::sync_channel::<Option<(RunLoopSignal, RunLoopSignal)>>(1);
        let thread = thread::Builder::new()
            .name("egrio-tun-sharing".into())
            .spawn(move || run_sharing_watcher(on_change, initial_retry, ready_tx))
            .map_err(|error| log::warn!("macOS TUN will not watch Internet Sharing: {error}"))
            .ok()?;

        match ready_rx.recv() {
            Ok(Some((stop_source, retry_source))) => Some(Self {
                stop_source,
                retry_trigger: RetryTrigger(retry_source),
                thread: Some(thread),
            }),
            _ => {
                let _ = thread.join();
                None
            }
        }
    }

    pub(super) fn retry_trigger(&self) -> RetryTrigger {
        self.retry_trigger.clone()
    }
}

impl Drop for SharingWatcher {
    fn drop(&mut self) {
        self.stop_source.signal();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct WatcherCallbackState {
    on_change: Arc<dyn Fn() -> bool + Send + Sync>,
    run_loop: CFRunLoop,
    retry: Arc<Mutex<RetryState>>,
}

#[derive(Default)]
struct RetryState {
    armed: bool,
    attempts: u8,
    timer: Option<CFRunLoopTimer>,
}

// SAFETY: `CFRunLoopTimer` inside `RetryState` is only accessed while holding
// the `RetryState` mutex and invalidated on the watcher's own thread before it
// exits.
unsafe impl Send for RetryState {}

extern "C" {
    fn CFRunLoopTimerInvalidate(timer: core_foundation::runloop::CFRunLoopTimerRef);
}

fn run_sharing_watcher(
    on_change: Arc<dyn Fn() -> bool + Send + Sync>,
    initial_retry: bool,
    ready_tx: std::sync::mpsc::SyncSender<Option<(RunLoopSignal, RunLoopSignal)>>,
) {
    let run_loop = CFRunLoop::get_current();
    let Some(stop_source) = create_stop_source() else {
        let _ = ready_tx.send(None);
        return;
    };
    let retry = Arc::new(Mutex::new(RetryState::default()));
    let Some(retry_source) = create_retry_source(&on_change, &retry) else {
        let _ = ready_tx.send(None);
        return;
    };
    // SAFETY: `kCFRunLoopCommonModes` is a valid CoreFoundation mode constant.
    unsafe {
        run_loop.add_source(&stop_source, kCFRunLoopCommonModes);
        run_loop.add_source(&retry_source, kCFRunLoopCommonModes);
    }

    let callback_state = WatcherCallbackState {
        on_change: Arc::clone(&on_change),
        run_loop: run_loop.clone(),
        retry: Arc::clone(&retry),
    };
    let context = SCDynamicStoreCallBackContext {
        callout: on_dynamic_store_change,
        info: callback_state,
    };
    let Some(store) = SCDynamicStoreBuilder::new("egrio-sharing-watch")
        .callback_context(context)
        .build()
    else {
        log::warn!("macOS TUN could not open SCDynamicStore for Internet Sharing notifications");
        unsafe {
            run_loop.remove_source(&retry_source, kCFRunLoopCommonModes);
            run_loop.remove_source(&stop_source, kCFRunLoopCommonModes);
        }
        let _ = ready_tx.send(None);
        return;
    };

    let keys = CFArray::from_CFTypes(&[CFString::new(NETWORK_SHARING_KEY)]);
    let patterns = CFArray::<CFString>::from_CFTypes(&[]);
    if !store.set_notification_keys(&keys, &patterns) {
        log::warn!("macOS TUN could not subscribe to {NETWORK_SHARING_KEY}");
        unsafe {
            run_loop.remove_source(&retry_source, kCFRunLoopCommonModes);
            run_loop.remove_source(&stop_source, kCFRunLoopCommonModes);
        }
        let _ = ready_tx.send(None);
        return;
    }
    let Some(source) = store.create_run_loop_source() else {
        log::warn!("macOS TUN could not create SCDynamicStore run loop source");
        unsafe {
            run_loop.remove_source(&retry_source, kCFRunLoopCommonModes);
            run_loop.remove_source(&stop_source, kCFRunLoopCommonModes);
        }
        let _ = ready_tx.send(None);
        return;
    };
    // SAFETY: `kCFRunLoopCommonModes` is a valid CoreFoundation mode constant.
    unsafe { run_loop.add_source(&source, kCFRunLoopCommonModes) };

    if initial_retry {
        schedule_dad_retry(&run_loop, &on_change, &retry);
    }

    let _ = ready_tx.send(Some((
        RunLoopSignal {
            source: stop_source.clone(),
            run_loop: run_loop.clone(),
        },
        RunLoopSignal {
            source: retry_source.clone(),
            run_loop: run_loop.clone(),
        },
    )));
    CFRunLoop::run_current();

    if let Some(timer) = retry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .timer
        .take()
    {
        // SAFETY: invalidates any armed timer on the run loop thread so its
        // `DadTimerInfo` context is released before the thread exits.
        unsafe { CFRunLoopTimerInvalidate(timer.as_concrete_TypeRef()) };
    }

    // SAFETY: removing sources added above before the run loop thread exits.
    unsafe {
        run_loop.remove_source(&source, kCFRunLoopCommonModes);
        run_loop.remove_source(&retry_source, kCFRunLoopCommonModes);
        run_loop.remove_source(&stop_source, kCFRunLoopCommonModes);
    }
}

fn on_dynamic_store_change(
    _store: SCDynamicStore,
    _changed_keys: CFArray<CFString>,
    state: &mut WatcherCallbackState,
) {
    let needs_retry = (state.on_change)();
    if needs_retry {
        let mut retry = state.retry.lock().unwrap_or_else(PoisonError::into_inner);
        retry.attempts = 0;
        drop(retry);
        schedule_dad_retry(&state.run_loop, &state.on_change, &state.retry);
    }
}

struct DadTimerInfo {
    on_change: Arc<dyn Fn() -> bool + Send + Sync>,
    retry: Arc<Mutex<RetryState>>,
}

fn schedule_dad_retry(
    run_loop: &CFRunLoop,
    on_change: &Arc<dyn Fn() -> bool + Send + Sync>,
    retry: &Arc<Mutex<RetryState>>,
) {
    let mut guard = retry.lock().unwrap_or_else(PoisonError::into_inner);
    if guard.armed || guard.attempts >= MAX_DAD_RETRIES {
        return;
    }
    guard.armed = true;
    guard.attempts += 1;

    let info = Box::into_raw(Box::new(DadTimerInfo {
        on_change: Arc::clone(on_change),
        retry: Arc::clone(retry),
    }));
    let mut context = CFRunLoopTimerContext {
        version: 0,
        info: info.cast(),
        retain: None,
        release: Some(release_dad_timer_info),
        copyDescription: None,
    };
    // SAFETY: `CFAbsoluteTimeGetCurrent` returns current CF time; `timer` owns
    // `info` via `release_dad_timer_info`.
    let fire_at = unsafe { CFAbsoluteTimeGetCurrent() } + DAD_RETRY_INTERVAL.as_secs_f64();
    let timer = CFRunLoopTimer::new(fire_at, 0.0, 0, 0, on_dad_retry_timer, &mut context);
    guard.timer = Some(timer.clone());
    drop(guard);
    // SAFETY: `kCFRunLoopDefaultMode` is a valid CoreFoundation mode constant.
    unsafe { run_loop.add_timer(&timer, kCFRunLoopDefaultMode) };
}

extern "C" fn on_dad_retry_timer(
    _timer: core_foundation::runloop::CFRunLoopTimerRef,
    info: *mut c_void,
) {
    if info.is_null() {
        return;
    }
    // SAFETY: `info` was created by `Box::into_raw` in `schedule_dad_retry`
    // and stays alive until CoreFoundation calls `release_dad_timer_info`.
    let data = unsafe { &*info.cast::<DadTimerInfo>() };
    {
        let mut guard = data.retry.lock().unwrap_or_else(PoisonError::into_inner);
        guard.armed = false;
        guard.timer = None;
    }
    if (data.on_change)() {
        let run_loop = CFRunLoop::get_current();
        schedule_dad_retry(&run_loop, &data.on_change, &data.retry);
    }
}

extern "C" fn release_dad_timer_info(info: *const c_void) {
    if !info.is_null() {
        // SAFETY: paired with `Box::into_raw` in `schedule_dad_retry`.
        unsafe { drop(Box::from_raw(info.cast_mut().cast::<DadTimerInfo>())) };
    }
}

fn create_retry_source(
    on_change: &Arc<dyn Fn() -> bool + Send + Sync>,
    retry: &Arc<Mutex<RetryState>>,
) -> Option<CFRunLoopSource> {
    let info = Box::into_raw(Box::new(DadTimerInfo {
        on_change: Arc::clone(on_change),
        retry: Arc::clone(retry),
    }));
    let mut context = CFRunLoopSourceContext {
        version: 0,
        info: info.cast(),
        retain: None,
        release: Some(release_dad_timer_info),
        copyDescription: None,
        equal: None,
        hash: None,
        schedule: None,
        cancel: None,
        perform: trigger_dad_retry,
    };
    // SAFETY: valid version-0 `CFRunLoopSourceContext`; `release_dad_timer_info`
    // frees `info` when the source is deallocated.
    let raw = unsafe { CFRunLoopSourceCreate(std::ptr::null(), 0, &mut context) };
    if raw.is_null() {
        // SAFETY: creation failed so `release` will not run; free `info` here.
        unsafe { drop(Box::from_raw(info)) };
        return None;
    }
    // SAFETY: `CFRunLoopSourceCreate` returns an owned +1 reference.
    Some(unsafe { CFRunLoopSource::wrap_under_create_rule(raw) })
}

extern "C" fn trigger_dad_retry(info: *const c_void) {
    if info.is_null() {
        return;
    }
    // SAFETY: `info` stays alive until CoreFoundation invokes `release_dad_timer_info`.
    let data = unsafe { &*info.cast::<DadTimerInfo>() };
    {
        let mut guard = data.retry.lock().unwrap_or_else(PoisonError::into_inner);
        guard.attempts = 0;
    }
    let run_loop = CFRunLoop::get_current();
    schedule_dad_retry(&run_loop, &data.on_change, &data.retry);
}

fn create_stop_source() -> Option<CFRunLoopSource> {
    let mut context = CFRunLoopSourceContext {
        version: 0,
        info: std::ptr::null_mut(),
        retain: None,
        release: None,
        copyDescription: None,
        equal: None,
        hash: None,
        schedule: None,
        cancel: None,
        perform: stop_current_run_loop,
    };
    // SAFETY: valid version-0 `CFRunLoopSourceContext`.
    let raw = unsafe { CFRunLoopSourceCreate(std::ptr::null(), 0, &mut context) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: `CFRunLoopSourceCreate` returns an owned +1 reference.
    Some(unsafe { CFRunLoopSource::wrap_under_create_rule(raw) })
}

extern "C" fn stop_current_run_loop(_info: *const c_void) {
    // SAFETY: called on the watcher's own `CFRunLoop` thread.
    unsafe { CFRunLoopStop(CFRunLoop::get_current().as_concrete_TypeRef()) };
}

/// Reads the shared internal interface names from `com.apple.NetworkSharing`
/// and resolves each interface's active IPv4 and IPv6 addresses via
/// `getifaddrs(3)`.
fn observe_sharing() -> SharingSnapshot {
    let names = read_shared_internal_interfaces();
    if names.is_empty() {
        return SharingSnapshot::default();
    }
    observe_interfaces_addresses(&names)
}

/// Reads `ExternalInterfaces[*].InternalInterfaces[*]` from `SCDynamicStore`'s
/// `com.apple.NetworkSharing` key, returning sorted unique valid interface names.
fn read_shared_internal_interfaces() -> Vec<String> {
    let Some(store) = SCDynamicStoreBuilder::new("egrio-service").build() else {
        return Vec::new();
    };
    let Some(value) = store.get(NETWORK_SHARING_KEY) else {
        return Vec::new();
    };
    let Some(root) = value.downcast_into::<CFDictionary>() else {
        return Vec::new();
    };
    parse_network_sharing_dict(&root)
}

fn parse_network_sharing_dict(root: &CFDictionary) -> Vec<String> {
    let Some(external_list) = dict_array(root, "ExternalInterfaces") else {
        return Vec::new();
    };
    let mut interfaces = Vec::new();
    for index in 0..external_list.len() {
        let Some(entry_ptr) = external_list.get(index) else {
            continue;
        };
        let Some(entry) = wrap_cf_dict(*entry_ptr) else {
            continue;
        };
        let Some(internal_list) = dict_array(&entry, "InternalInterfaces") else {
            continue;
        };
        for inner in 0..internal_list.len() {
            let Some(name_ptr) = internal_list.get(inner) else {
                continue;
            };
            let Some(name) = wrap_cf_string(*name_ptr) else {
                continue;
            };
            if valid_interface_name(&name) {
                interfaces.push(name);
            }
        }
    }
    interfaces.sort();
    interfaces.dedup();
    interfaces
}

fn dict_array(dict: &CFDictionary, key: &str) -> Option<CFArray<*const c_void>> {
    let cf_key = CFString::new(key);
    let value = dict.find(cf_key.as_concrete_TypeRef().cast())?;
    let ptr = *value;
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is a valid CF object inside `dict`; verify its type before wrapping.
    if unsafe { CFGetTypeID(ptr) } != CFArray::<*const c_void>::type_id() {
        return None;
    }
    // SAFETY: verified CFArrayRef; `wrap_under_get_rule` retains it.
    Some(unsafe { CFArray::wrap_under_get_rule(ptr as CFArrayRef) })
}

fn wrap_cf_dict(ptr: *const c_void) -> Option<CFDictionary> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is a valid CF object; check type ID before wrapping.
    if unsafe { CFGetTypeID(ptr) } != CFDictionary::<*const c_void, *const c_void>::type_id() {
        return None;
    }
    // SAFETY: verified CFDictionaryRef; `wrap_under_get_rule` retains it.
    Some(unsafe { CFDictionary::wrap_under_get_rule(ptr as CFDictionaryRef) })
}

fn wrap_cf_string(ptr: *const c_void) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is a valid CF object; check type ID before wrapping.
    if unsafe { CFGetTypeID(ptr) } != CFString::type_id() {
        return None;
    }
    // SAFETY: verified CFStringRef; `wrap_under_get_rule` retains it.
    let string = unsafe { CFString::wrap_under_get_rule(ptr as CFStringRef) };
    Some(string.to_string())
}

/// Reads the UP IPv4 and IPv6 addresses and prefix lengths of `names` via
/// `getifaddrs(3)`. Strips KAME's embedded scope ID from link-local IPv6
/// addresses (XNU `bsd/netinet6/scope6.c` `in6_clearscope`).
fn observe_interfaces_addresses(names: &[String]) -> SharingSnapshot {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` populates `list`, freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return SharingSnapshot::default();
    }

    let mut interfaces: Vec<SharedInterface> = names
        .iter()
        .filter_map(|name| {
            let c_name = CString::new(name.as_str()).ok()?;
            // SAFETY: NUL-terminated interface name.
            let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            (index != 0).then(|| SharedInterface {
                name: name.clone(),
                index,
                ipv4: Vec::new(),
                ipv6: Vec::new(),
            })
        })
        .collect();

    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: node from `getifaddrs`.
        let entry = unsafe { &*cursor };
        cursor = entry.ifa_next;
        let flags = entry.ifa_flags as libc::c_int;
        if entry.ifa_addr.is_null()
            || entry.ifa_name.is_null()
            || flags & libc::IFF_UP == 0
            || flags & libc::IFF_LOOPBACK != 0
        {
            continue;
        }
        // SAFETY: NUL-terminated interface name.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        let Some(target) = interfaces.iter_mut().find(|iface| iface.name == name) else {
            continue;
        };
        // SAFETY: `ifa_addr` points to a valid sockaddr header.
        match i32::from(unsafe { &*entry.ifa_addr }.sa_family) {
            libc::AF_INET => {
                // SAFETY: `AF_INET` address is a complete `sockaddr_in`.
                let addr = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
                if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                    continue;
                }
                let prefix_len = if entry.ifa_netmask.is_null() {
                    32
                } else {
                    // SAFETY: netmask for `AF_INET` is a `sockaddr_in`.
                    let mask = unsafe { &*entry.ifa_netmask.cast::<libc::sockaddr_in>() };
                    u32::from_be(mask.sin_addr.s_addr).leading_ones() as u8
                };
                if !target.ipv4.contains(&(ip, prefix_len)) {
                    target.ipv4.push((ip, prefix_len));
                }
            }
            libc::AF_INET6 => {
                // SAFETY: `AF_INET6` address is a complete `sockaddr_in6`.
                let addr = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
                let ip = clear_kame_scope(Ipv6Addr::from(addr.sin6_addr.s6_addr));
                if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                    continue;
                }
                let prefix_len = if entry.ifa_netmask.is_null() {
                    128
                } else {
                    // SAFETY: netmask for `AF_INET6` is a `sockaddr_in6`.
                    let mask = unsafe { &*entry.ifa_netmask.cast::<libc::sockaddr_in6>() };
                    u128::from_be_bytes(mask.sin6_addr.s6_addr).leading_ones() as u8
                };
                if !target.ipv6.contains(&(ip, prefix_len)) {
                    target.ipv6.push((ip, prefix_len));
                }
            }
            _ => {}
        }
    }

    // SAFETY: frees the list returned by `getifaddrs`.
    unsafe { libc::freeifaddrs(list) };

    for iface in &mut interfaces {
        iface.ipv4.sort();
        iface.ipv6.sort();
    }
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    SharingSnapshot { interfaces }
}

/// Clears XNU/KAME's embedded interface index from bytes 2..4 of a link-local
/// IPv6 address (XNU `bsd/netinet6/scope6.c` `in6_clearscope`).
fn clear_kame_scope(address: Ipv6Addr) -> Ipv6Addr {
    let mut segments = address.segments();
    if (segments[0] & 0xffc0) == 0xfe80 {
        segments[1] = 0;
    }
    Ipv6Addr::from(segments)
}

fn ipv6_relay_targets(snapshot: &SharingSnapshot) -> Vec<Ipv6RelayTarget> {
    let mut targets = Vec::new();
    for iface in &snapshot.interfaces {
        for &(address, _) in &iface.ipv6 {
            let scope_id = if address.is_unicast_link_local() {
                iface.index
            } else {
                0
            };
            targets.push(Ipv6RelayTarget {
                interface: iface.name.clone(),
                address,
                scope_id,
            });
        }
    }
    targets.sort();
    targets.dedup();
    targets
}

/// Whether `current` already matches `snapshot`'s interfaces, IPv4 addresses,
/// and all currently bindable IPv6 addresses (so we don't churn PF or kill
/// states while waiting for a tentative IPv6 address to finish DAD).
fn matches_applied_except_tentative(
    current: &AppliedPlan,
    snapshot: &SharingSnapshot,
    desired_v6_targets: &[Ipv6RelayTarget],
) -> bool {
    if current.interfaces.len() != snapshot.interfaces.len() {
        return false;
    }
    for (applied, observed) in current.interfaces.iter().zip(&snapshot.interfaces) {
        if applied.name != observed.name {
            return false;
        }
        let observed_v4: Vec<Ipv4Addr> = observed.ipv4.iter().map(|&(ip, _)| ip).collect();
        if applied.ipv4_addresses != observed_v4 {
            return false;
        }
        // Any previously bound IPv6 address that disappeared requires a reload.
        if applied
            .bound_ipv6_addresses
            .iter()
            .any(|ip| !observed.ipv6.iter().any(|&(obs_ip, _)| obs_ip == *ip))
        {
            return false;
        }
    }
    // Any desired IPv6 address not yet in `current` that has now finished DAD
    // requires a reload so PF redirects port 53 to it.
    for target in desired_v6_targets {
        let already_bound = current.interfaces.iter().any(|iface| {
            iface.name == target.interface && iface.bound_ipv6_addresses.contains(&target.address)
        });
        if !already_bound && Ipv6DnsRelay::is_bindable(target) {
            return false;
        }
    }
    true
}

fn build_applied_plan(snapshot: &SharingSnapshot, bindings: &[Ipv6RelayBinding]) -> AppliedPlan {
    let interfaces = snapshot
        .interfaces
        .iter()
        .map(|iface| {
            let mut bound_ipv6_addresses: Vec<Ipv6Addr> = bindings
                .iter()
                .filter(|binding| binding.interface == iface.name)
                .map(|binding| binding.address)
                .collect();
            bound_ipv6_addresses.sort();
            AppliedInterface {
                name: iface.name.clone(),
                ipv4_addresses: iface.ipv4.iter().map(|&(ip, _)| ip).collect(),
                bound_ipv6_addresses,
            }
        })
        .collect();
    AppliedPlan { interfaces }
}

fn build_pf_interfaces(
    snapshot: &SharingSnapshot,
    bindings: &[Ipv6RelayBinding],
) -> Vec<PfInterfaceRules> {
    snapshot
        .interfaces
        .iter()
        .map(|iface| PfInterfaceRules {
            interface: iface.name.clone(),
            ipv4_addresses: iface.ipv4.iter().map(|&(ip, _)| ip).collect(),
            ipv6_redirects: bindings
                .iter()
                .filter(|binding| binding.interface == iface.name)
                .map(|binding| Ipv6DnsRedirect {
                    address: binding.address,
                    udp_port: binding.udp_port,
                    tcp_port: binding.tcp_port,
                })
                .collect(),
        })
        .collect()
}

fn state_kill_targets(snapshot: &SharingSnapshot) -> Vec<StateKillTarget> {
    let mut targets = Vec::new();
    for iface in &snapshot.interfaces {
        for &(address, prefix_len) in &iface.ipv4 {
            if let Ok(prefix) = IpPrefix::new(IpAddr::V4(address), prefix_len) {
                targets.push(StateKillTarget::Network { prefix });
            }
        }
        for &(address, prefix_len) in &iface.ipv6 {
            if address.is_unicast_link_local() {
                targets.push(StateKillTarget::Destination {
                    address: IpAddr::V6(address),
                });
            } else if let Ok(prefix) = IpPrefix::new(IpAddr::V6(address), prefix_len) {
                targets.push(StateKillTarget::Network { prefix });
            }
        }
    }
    targets.sort();
    targets.dedup();
    targets
}

/// Reconciles `sharing` under a `Weak<Mutex<S>>` from a watcher callback.
pub(super) fn reconcile_weak<S>(
    state: &Weak<Mutex<S>>,
    reconcile: impl Fn(&mut S) -> bool,
) -> bool {
    let Some(state) = state.upgrade() else {
        return false;
    };
    let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
    reconcile(&mut guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Default)]
    struct FakePf {
        applied_rules: Vec<String>,
        cleared_targets: Vec<Vec<StateKillTarget>>,
    }

    impl PfTable for FakePf {
        fn apply(
            &mut self,
            rules: &str,
            _record_targets: &[StateKillTarget],
            _kill_targets: &[StateKillTarget],
        ) -> Result<(), String> {
            self.applied_rules.push(rules.to_string());
            Ok(())
        }

        fn clear(&mut self, kill_targets: &[StateKillTarget]) {
            self.cleared_targets.push(kill_targets.to_vec());
        }
    }

    #[test]
    fn strips_kame_embedded_scope_from_link_local_only() {
        let embedded: Ipv6Addr = "fe80:17::1cf6:4cff:fe69:dd64".parse().unwrap();
        assert_eq!(
            clear_kame_scope(embedded),
            "fe80::1cf6:4cff:fe69:dd64".parse::<Ipv6Addr>().unwrap()
        );
        let ula: Ipv6Addr = "fdb1:86fa:1ade:af1::1".parse().unwrap();
        assert_eq!(clear_kame_scope(ula), ula);
    }

    #[test]
    fn builds_network_and_link_local_state_kill_targets() {
        let snapshot = SharingSnapshot {
            interfaces: vec![SharedInterface {
                name: "bridge100".into(),
                index: 23,
                ipv4: vec![(Ipv4Addr::new(192, 168, 2, 1), 24)],
                ipv6: vec![
                    ("fe80::1cf6:4cff:fe69:dd64".parse().unwrap(), 64),
                    ("fdb1:86fa:1ade:af1:892:3a49:267d:3564".parse().unwrap(), 64),
                ],
            }],
        };
        let targets = state_kill_targets(&snapshot);
        assert_eq!(
            targets,
            vec![
                StateKillTarget::Network {
                    prefix: "192.168.2.0/24".parse().unwrap()
                },
                StateKillTarget::Network {
                    prefix: "fdb1:86fa:1ade:af1::/64".parse().unwrap()
                },
                StateKillTarget::Destination {
                    address: "fe80::1cf6:4cff:fe69:dd64".parse().unwrap()
                },
            ]
        );
    }

    #[test]
    fn reconcile_is_idempotent_and_clears_when_sharing_stops() {
        let mut sharing = Controller::new(FakePf::default());
        let upstream = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));

        // No sharing active: PF is never touched.
        assert!(!sharing.reconcile_snapshot(&SharingSnapshot::default(), upstream));
        assert!(sharing.pf.applied_rules.is_empty());
        assert!(sharing.pf.cleared_targets.is_empty());

        // Sharing activates on an IPv4-only bridge: applies once.
        let active = SharingSnapshot {
            interfaces: vec![SharedInterface {
                name: "bridge100".into(),
                index: 23,
                ipv4: vec![(Ipv4Addr::new(192, 168, 2, 1), 24)],
                ipv6: Vec::new(),
            }],
        };
        assert!(!sharing.reconcile_snapshot(&active, upstream));
        assert_eq!(sharing.pf.applied_rules.len(), 1);
        assert!(sharing.pf.applied_rules[0].contains("192.168.2.1 port 53 -> 198.18.0.1 port 53"));
        assert!(sharing.pf.applied_rules[0].contains("pass quick on bridge100 all no state"));

        // Identical reconcile is a no-op (does not churn PF or kill states).
        assert!(!sharing.reconcile_snapshot(&active, upstream));
        assert_eq!(sharing.pf.applied_rules.len(), 1);

        // Sharing turns off: flushes anchor and kills previous subnet states.
        assert!(!sharing.reconcile_snapshot(&SharingSnapshot::default(), upstream));
        assert_eq!(sharing.pf.cleared_targets.len(), 1);
        assert_eq!(
            sharing.pf.cleared_targets[0],
            vec![StateKillTarget::Network {
                prefix: "192.168.2.0/24".parse().unwrap()
            }]
        );
    }

    #[test]
    fn parses_network_sharing_dictionary() {
        use core_foundation::base::CFType;

        let internal_1 = CFArray::from_CFTypes(&[
            CFString::new("bridge101"),
            CFString::new("bridge100"),
            CFString::new("bad;name"),
        ]);
        let entry_1 = CFDictionary::from_CFType_pairs(&[
            (
                CFString::new("ExternalInterface").as_CFType(),
                CFString::new("en10").as_CFType(),
            ),
            (
                CFString::new("InternalInterfaces").as_CFType(),
                internal_1.as_CFType(),
            ),
        ]);
        let internal_2 = CFArray::from_CFTypes(&[CFString::new("bridge100")]);
        let entry_2 = CFDictionary::from_CFType_pairs(&[(
            CFString::new("InternalInterfaces").as_CFType(),
            internal_2.as_CFType(),
        )]);
        let external_list =
            CFArray::<CFType>::from_CFTypes(&[entry_1.as_CFType(), entry_2.as_CFType()]);
        let root_typed = CFDictionary::from_CFType_pairs(&[(
            CFString::new("ExternalInterfaces").as_CFType(),
            external_list.as_CFType(),
        )]);
        let root = unsafe { CFDictionary::wrap_under_get_rule(root_typed.as_concrete_TypeRef()) };
        assert_eq!(
            parse_network_sharing_dict(&root),
            vec!["bridge100".to_string(), "bridge101".to_string()]
        );
    }

    #[test]
    fn watcher_starts_retries_when_triggered_and_stops_cleanly() {
        let (tx, rx) = std::sync::mpsc::channel();
        let watcher = SharingWatcher::start(
            move || {
                let _ = tx.send(());
                false
            },
            false,
        )
        .expect("watcher starts");
        watcher.retry_trigger().trigger();
        rx.recv_timeout(Duration::from_secs(2))
            .expect("retry trigger fires callback");
        drop(watcher);
    }

    #[test]
    fn observe_sharing_reads_live_state_without_error() {
        let snapshot = observe_sharing();
        for iface in &snapshot.interfaces {
            assert!(valid_interface_name(&iface.name));
            assert!(iface.index > 0);
            for &(ip, _) in &iface.ipv6 {
                if ip.is_unicast_link_local() {
                    assert_eq!(ip.segments()[1], 0, "KAME scope must be cleared");
                }
            }
        }
    }
}
