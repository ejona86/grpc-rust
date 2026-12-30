/*
 *
 * Copyright 2026 gRPC authors.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 *
 */

//! Preview of the RLS picker and policy using a single RLS lock and a
//! work-loop-only [`ChildPolicyMap`] backed by `ChildManager`.
//! No registration, throttling, timers or channel replacement.
//!
//! The single RLS lock protects the cache, pending lookups, and a table of each
//! active target's latest [`LbState`] and reference count. The child policies
//! themselves are owned exclusively by the work loop without any lock. Neither
//! side calls into or drops a child policy or child picker while holding the
//! RLS lock.

use std::collections::HashMap;
use std::mem;
use std::slice;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::Instant;

use grpc::__internal::backoff::ExponentialBackoff;
use grpc::__unstable::client::load_balancing::ChannelController;
use grpc::__unstable::client::load_balancing::LbPolicy;
use grpc::__unstable::client::load_balancing::LbPolicyOptions;
use grpc::__unstable::client::load_balancing::LbState;
use grpc::__unstable::client::load_balancing::PickOptions;
use grpc::__unstable::client::load_balancing::PickResult;
use grpc::__unstable::client::load_balancing::Picker;
use grpc::__unstable::client::load_balancing::WorkData;
use grpc::__unstable::client::load_balancing::WorkScheduler;
use grpc::__unstable::client::name_resolution::ResolverUpdate;
use grpc::StatusCodeError;
use grpc::StatusError;
use grpc::client::ConnectivityState;
use grpc::rt::GrpcRuntime;

use crate::cache::BackoffTimer;
use crate::cache::DataCache;
use crate::child_policy::ChildPolicyMap;
use crate::config::RlsLbConfig;
use crate::config::RouteLookupConfig;
use crate::keys::CacheKey;
use crate::keys::CacheKeyRef;
use crate::keys::KeyMap;

mod tests;

/// Latest state and exact reference count (from cache entries and
/// `default_target`) of one active RLS target.
#[derive(Debug)]
struct TargetSlot {
    state: LbState,
    refs: usize,
}

/// All generations of RLS pickers share this single mutex-guarded state.
#[derive(Debug)]
struct SharedState {
    cache: DataCache<Arc<str>>,
    // A pending lookup owns the backoff state until its response arrives.
    pending: HashMap<CacheKey, Option<ExponentialBackoff>>,
    targets: HashMap<Arc<str>, TargetSlot>,
    default_target: Option<Arc<str>>,
    shutdown: bool,
}

#[derive(Clone, Debug)]
struct RlsPicker {
    shared: Arc<Mutex<SharedState>>,
    runtime: GrpcRuntime,
    config: Arc<RouteLookupConfig>,
    authority: Arc<str>,
    control: MockControlChannel,
}

impl Picker for RlsPicker {
    fn pick(&self, options: PickOptions<'_>) -> PickResult {
        let headers = options.request_headers;
        let key = self.config.key_builders.build_key_map(
            headers.method_name(),
            headers.metadata(),
            &self.authority,
        );
        let (decision, lookup) = {
            let mut shared = self.shared.lock().unwrap();
            shared.prepare_pick(&key, self.runtime.now())
        };
        if let Some(request) = lookup {
            self.control.start(request);
        }
        decision.pick(options)
    }
}

impl SharedState {
    /// Selects a pick action and reserves any needed lookup under the RLS lock.
    /// The caller performs both after unlocking. A stale hit can do both:
    /// delegate to a child and refresh the cached response.
    fn prepare_pick(&mut self, key: &KeyMap<'_>, now: Instant) -> (Decision, Option<Request>) {
        if self.shutdown {
            // Queue without starting a lookup: when a parent policy such as
            // GracefulSwitchPolicy drops this policy, any new picker for a new
            // policy takes time to propagate to all RPCs and so some RPCs can
            // see this old picker. Queue to retry on one of those newer pickers.
            return (Decision::Queue, None);
        }

        let borrowed: &dyn CacheKeyRef = key;
        let entry = self.cache.get(borrowed);
        let data = entry.and_then(|e| e.valid_data(now));
        let decision = if let Some(data) = data {
            let targets = data.targets();
            let picker = targets
                .iter()
                .enumerate()
                .find_map(|(i, target)| {
                    let state = &self.targets[target].state;
                    (state.connectivity_state != ConnectivityState::TransientFailure
                        || i + 1 == targets.len())
                    .then(|| state.picker.clone())
                })
                .expect("non-empty RLS response");
            Decision::Delegate(picker, data.header_data().into())
        } else if let Some(error) = entry.and_then(|e| e.backoff_status(now)) {
            match &self.default_target {
                Some(target) => {
                    Decision::Delegate(self.targets[target].state.picker.clone(), Box::default())
                }
                None => Decision::Fail(unavailable(format!("RLS lookup failed: {error}"))),
            }
        } else {
            Decision::Queue
        };

        let lookup = if entry.is_none_or(|e| e.should_refresh(now))
            && !self.pending.contains_key(borrowed)
        {
            let stale_header = data.map(|d| d.header_data().into());
            let key = key.to_cache_key();
            let backoff = self.cache.take_backoff_state(borrowed);
            self.pending.insert(key.clone(), backoff);
            Some(Request { key, stale_header })
        } else {
            None
        };
        (decision, lookup)
    }

    fn acquire(&mut self, target: &Arc<str>, init_state: impl FnOnce() -> LbState) {
        let slot = self
            .targets
            .entry(target.clone())
            .or_insert_with(|| TargetSlot {
                state: init_state(),
                refs: 0,
            });
        slot.refs += 1;
    }

    fn release_all(
        &mut self,
        targets: impl Iterator<Item = Arc<str>>,
        old_states: &mut Vec<LbState>,
    ) -> Vec<Arc<str>> {
        let mut dead = Vec::new();
        for target in targets {
            let slot = self.targets.get_mut(&target).expect("refcounted target");
            slot.refs -= 1;
            if slot.refs == 0 {
                old_states.push(self.targets.remove(&target).unwrap().state);
                dead.push(target);
            }
        }
        dead
    }

    fn sync_states(&mut self, children: &ChildPolicyMap, old_states: &mut Vec<LbState>) {
        for (target, state) in children.children() {
            if let Some(slot) = self.targets.get_mut(target)
                && slot.state != *state
            {
                old_states.push(mem::replace(&mut slot.state, state.clone()));
            }
        }
    }
}

/// Only the selected picker and the header need to outlive the cache guard.
enum Decision {
    Delegate(Arc<dyn Picker>, Box<str>),
    Queue,
    Fail(StatusError),
}

impl Decision {
    fn pick(self, options: PickOptions<'_>) -> PickResult {
        match self {
            Self::Queue => PickResult::Queue,
            Self::Fail(status) => PickResult::Fail(status),
            Self::Delegate(picker, header) => {
                let mut result = picker.pick(options);
                if let PickResult::Pick(pick) = &mut result
                    && !header.is_empty()
                {
                    let Ok(value) = header.parse() else {
                        return PickResult::Fail(unavailable("invalid RLS header data"));
                    };
                    pick.metadata.append("x-google-rls-data", value);
                }
                result
            }
        }
    }
}

/// The work loop's state after the first resolver update.
#[derive(Debug)]
struct PolicyState {
    children: ChildPolicyMap,
    picker: RlsPicker,
}

#[derive(Debug)]
struct RlsLbPolicy {
    options: LbPolicyOptions,
    authority: Arc<str>,
    requests: mpsc::Sender<Lookup>,
    state: Option<PolicyState>,
}

impl Drop for RlsLbPolicy {
    fn drop(&mut self) {
        if let Some(state) = &self.state {
            let old = {
                let mut shared = state.picker.shared.lock().unwrap();
                shared.shutdown = true;
                shared.default_target = None;
                shared.pending.clear();
                mem::take(&mut shared.targets)
            };
            drop(old);
            // `state.children` drops immediately after this, tearing down all
            // child policies even if an old picker is still alive.
        }
    }
}

impl LbPolicy for RlsLbPolicy {
    type LbConfig = RlsLbConfig;

    fn resolver_update(
        &mut self,
        update: ResolverUpdate,
        config: &RlsLbConfig,
        controller: &mut dyn ChannelController,
    ) -> Result<(), String> {
        let route = Arc::new(config.route_lookup.clone());
        let result;
        let state = match &mut self.state {
            None => {
                let shared = SharedState {
                    // TODO: Start a timer that schedules work when backoff expires
                    // so the policy publishes a new picker for queued wait-for-ready
                    // RPCs. Cancel the timer when the BackoffTimer is dropped.
                    cache: DataCache::new(route.cache_size_bytes, |_| BackoffTimer::new(|| {})),
                    pending: HashMap::new(),
                    targets: HashMap::new(),
                    default_target: None,
                    shutdown: false,
                };
                let options = LbPolicyOptions {
                    runtime: self.options.runtime.clone(),
                    work_scheduler: self.options.work_scheduler.clone(),
                };
                result = Ok(());
                self.state.insert(PolicyState {
                    children: ChildPolicyMap::new(options, update, config.child_policy.clone()),
                    picker: RlsPicker {
                        shared: Arc::new(Mutex::new(shared)),
                        runtime: self.options.runtime.clone(),
                        authority: self.authority.clone(),
                        config: route.clone(),
                        control: MockControlChannel {
                            requests: self.requests.clone(),
                            scheduler: self.options.work_scheduler.clone(),
                        },
                    },
                })
            }
            Some(state) => {
                result = state
                    .children
                    .update(update, config.child_policy.clone(), controller);
                state.picker.config = route.clone();
                state
            }
        };

        let new_default: Option<Arc<str>> = route.default_target.as_deref().map(Arc::from);
        if let Some(def) = &new_default {
            state
                .children
                .ensure_exists(slice::from_ref(def), controller);
        }

        let mut old_states = Vec::new();
        let (evicted, dead) = {
            let mut shared = state.picker.shared.lock().unwrap();
            shared.sync_states(&state.children, &mut old_states);
            if let Some(def) = &new_default {
                shared.acquire(def, || state.children.state(def).unwrap().clone());
            }
            let old_default = mem::replace(&mut shared.default_target, new_default);
            let evicted = shared
                .cache
                .resize(route.cache_size_bytes, self.options.runtime.now());
            let dead = shared.release_all(
                old_default.into_iter().chain(evicted.targets().cloned()),
                &mut old_states,
            );
            (evicted, dead)
        };
        drop(old_states);
        drop(evicted);
        state.children.remove(&dead, controller);
        let _ = state.children.take_updated();
        state.publish(controller);
        result
    }

    fn work(&mut self, data: Option<WorkData>, controller: &mut dyn ChannelController) {
        let (Some(state), Some(data)) = (&mut self.state, data) else {
            return;
        };
        match data.downcast::<LookupComplete>() {
            Ok(reply) => state.complete(reply, controller),
            Err(data) => {
                state.children.work(data, controller);
                state.sync_and_publish(controller);
            }
        }
    }

    fn exit_idle(&mut self, controller: &mut dyn ChannelController) {
        if let Some(state) = &mut self.state {
            state.children.exit_idle(controller);
            state.sync_and_publish(controller);
        }
    }
}

impl PolicyState {
    fn sync_and_publish(&mut self, controller: &mut dyn ChannelController) {
        if !self.children.take_updated() {
            return;
        }
        let mut old_states = Vec::new();
        {
            let mut shared = self.picker.shared.lock().unwrap();
            shared.sync_states(&self.children, &mut old_states);
        }
        drop(old_states);
        self.publish(controller);
    }

    fn complete(&mut self, reply: LookupComplete, controller: &mut dyn ChannelController) {
        let LookupComplete { key, result } = reply;
        // The key stays pending while we call into child policies. Create any
        // missing targets outside the RLS lock before acquiring references.
        let result = result.and_then(|response| {
            if response.targets.is_empty() {
                return Err(unavailable("RLS returned no targets"));
            }
            let targets: Box<[Arc<str>]> = response.targets.into_iter().map(Arc::from).collect();
            self.children.ensure_exists(&targets, controller);
            Ok((targets, response.header))
        });

        let mut old_states = Vec::new();
        let (evicted, dead) = {
            let mut shared = self.picker.shared.lock().unwrap();
            let now = self.picker.runtime.now();
            // Acquire before evicting so overlapping targets stay alive.
            if let Ok((targets, _)) = &result {
                for target in targets {
                    shared.acquire(target, || self.children.state(target).unwrap().clone());
                }
            }
            let backoff = shared.pending.remove(&key).expect("one reply per lookup");
            let evicted = match result {
                Ok((targets, header)) => shared.cache.update_success(
                    key,
                    now,
                    targets,
                    header,
                    self.picker.config.max_age,
                    self.picker.config.stale_age,
                ),
                Err(error) => shared.cache.update_failure(key, now, error, backoff),
            };
            let dead = shared.release_all(evicted.targets().cloned(), &mut old_states);
            (evicted, dead)
        };

        drop(old_states);
        drop(evicted);
        self.children.remove(&dead, controller);
        // Clear the flag, but wake queued RPCs even if no child changed.
        // For example, a lookup may have returned an already READY target.
        let _ = self.children.take_updated();
        self.publish(controller);
    }

    fn publish(&self, controller: &mut dyn ChannelController) {
        controller.update_picker(LbState {
            connectivity_state: self.children.aggregate_state(),
            picker: Arc::new(self.picker.clone()),
        });
    }
}

fn unavailable(message: impl Into<String>) -> StatusError {
    StatusError::new(StatusCodeError::Unavailable, message)
}

// The fake lets the test choose when to complete each request. Even an
// immediate answer goes through the same work queue as child policy updates.
#[derive(Clone, Debug)]
struct MockControlChannel {
    requests: mpsc::Sender<Lookup>,
    scheduler: Arc<dyn WorkScheduler>,
}

impl MockControlChannel {
    fn start(&self, request: Request) {
        self.requests
            .send(Lookup {
                request,
                scheduler: self.scheduler.clone(),
            })
            .unwrap();
    }
}

#[derive(Debug)]
struct Request {
    key: CacheKey,
    // None for a miss; Some (possibly empty) for a stale refresh.
    stale_header: Option<Box<str>>,
}

#[derive(Debug)]
struct Lookup {
    request: Request,
    scheduler: Arc<dyn WorkScheduler>,
}

impl Lookup {
    fn reply(self, result: Result<Response, StatusError>) {
        let complete = LookupComplete {
            key: self.request.key,
            result,
        };
        self.scheduler.schedule_work(Some(WorkData::new(complete)));
    }
}

#[derive(Debug)]
struct LookupComplete {
    key: CacheKey,
    result: Result<Response, StatusError>,
}

#[derive(Debug)]
struct Response {
    targets: Vec<String>,
    header: Box<str>,
}
