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

//! The child policies of the RLS LB policy.
//!
//! [`ChildPolicyMap`] owns one child policy per active RLS target, backed by
//! [`ChildManager`]. It lives exclusively on the LB policy's work loop and does
//! no internal locking; the LB policy copies changed [`LbState`]s into its
//! shared state under the single RLS lock.

use std::sync::Arc;

use grpc::__unstable::client::load_balancing::ChannelController;
use grpc::__unstable::client::load_balancing::FailingPicker;
use grpc::__unstable::client::load_balancing::LbConfigJson;
use grpc::__unstable::client::load_balancing::LbPolicy;
use grpc::__unstable::client::load_balancing::LbPolicyBuilder;
use grpc::__unstable::client::load_balancing::LbPolicyOptions;
use grpc::__unstable::client::load_balancing::LbState;
use grpc::__unstable::client::load_balancing::WorkData;
use grpc::__unstable::client::load_balancing::child_manager::ChildManager;
use grpc::__unstable::client::load_balancing::child_manager::ChildUpdate;
use grpc::__unstable::client::load_balancing::graceful_switch::GracefulSwitchLbConfig;
use grpc::__unstable::client::load_balancing::graceful_switch::GracefulSwitchPolicy;
use grpc::__unstable::client::name_resolution::ResolverUpdate;
use grpc::client::ConnectivityState;

use crate::config::ChildPolicyConfig;

/// Unregistered [`LbPolicyBuilder`] for [`GracefulSwitchPolicy`], allowing
/// [`ChildManager`] to manage one `GracefulSwitchPolicy` per RLS target.
#[derive(Debug, Default, Clone, Copy)]
struct GracefulSwitchBuilder;

impl LbPolicyBuilder for GracefulSwitchBuilder {
    type LbPolicy = GracefulSwitchPolicy;

    fn build(&self, options: LbPolicyOptions) -> GracefulSwitchPolicy {
        GracefulSwitchPolicy::new(options.runtime, options.work_scheduler)
    }

    fn name(&self) -> &'static str {
        "graceful_switch"
    }

    fn parse_config(&self, _config: &LbConfigJson) -> Result<GracefulSwitchLbConfig, String> {
        unreachable!("GracefulSwitchBuilder is not registered in GLOBAL_LB_REGISTRY")
    }
}

/// Unregistered policy that immediately reports `TRANSIENT_FAILURE` with a
/// configured error, used inside [`GracefulSwitchPolicy`] when a target's child
/// config is invalid.
///
/// Because it reports `TRANSIENT_FAILURE` (not `CONNECTING`),
/// [`GracefulSwitchPolicy`] promotes it immediately and drops any previous
/// child; and because it is not `READY`, a later valid child policy is promoted
/// on its first picker update.
#[derive(Debug)]
struct FailingBuilder;

impl LbPolicyBuilder for FailingBuilder {
    type LbPolicy = FailingPolicy;

    fn build(&self, _options: LbPolicyOptions) -> FailingPolicy {
        FailingPolicy
    }

    fn name(&self) -> &'static str {
        "rls_failing"
    }

    fn parse_config(&self, _config: &LbConfigJson) -> Result<String, String> {
        unreachable!("FailingBuilder is not registered in GLOBAL_LB_REGISTRY")
    }
}

#[derive(Debug)]
struct FailingPolicy;

impl LbPolicy for FailingPolicy {
    type LbConfig = String;

    fn resolver_update(
        &mut self,
        _update: ResolverUpdate,
        error: &String,
        channel_controller: &mut dyn ChannelController,
    ) -> Result<(), String> {
        channel_controller.update_picker(LbState {
            connectivity_state: ConnectivityState::TransientFailure,
            picker: Arc::new(FailingPicker {
                error: error.clone(),
            }),
        });
        Ok(())
    }

    fn work(&mut self, _data: Option<WorkData>, _channel_controller: &mut dyn ChannelController) {}

    fn exit_idle(&mut self, _channel_controller: &mut dyn ChannelController) {}
}

fn child_config_for(config: &ChildPolicyConfig, target: &str) -> GracefulSwitchLbConfig {
    match config.parse_for_target(target) {
        Ok(parsed) => GracefulSwitchLbConfig::new(parsed.builder, parsed.config),
        Err(err) => GracefulSwitchLbConfig::from_builder(
            FailingBuilder,
            format!("invalid child policy config for RLS target {target:?}: {err}"),
        ),
    }
}

/// The child policies of the RLS LB policy, keyed by RLS target.
///
/// Only used on the LB policy's work loop and without holding the LB policy's
/// lock. Reference counting and picker reads live under the LB policy's single
/// mutex; the policy calls [`ensure_exists`], [`remove`], and copies changed
/// [`LbState`]s via [`children`] / [`state`] whenever [`take_updated`] is true.
///
/// [`ensure_exists`]: Self::ensure_exists
/// [`remove`]: Self::remove
/// [`children`]: Self::children
/// [`state`]: Self::state
/// [`take_updated`]: Self::take_updated
#[derive(Debug)]
pub(crate) struct ChildPolicyMap {
    children: ChildManager<Arc<str>, GracefulSwitchBuilder>,
    config: ChildPolicyConfig,
    /// Sent to new children. The latest resolver update, but with the endpoints
    /// of the last update that had any, if the latest one had an error.
    latest_update: ResolverUpdate,
}

impl ChildPolicyMap {
    /// Creates a map without children. New children get `update` and `config`,
    /// until [`ChildPolicyMap::update`] replaces them.
    pub(crate) fn new(
        options: LbPolicyOptions,
        update: ResolverUpdate,
        config: ChildPolicyConfig,
    ) -> Self {
        Self {
            children: ChildManager::new(options.runtime, options.work_scheduler),
            config,
            latest_update: update,
        }
    }

    /// Creates a child policy for every target in `targets` that doesn't have
    /// one yet, leaving existing children untouched.
    pub(crate) fn ensure_exists(
        &mut self,
        targets: &[Arc<str>],
        channel_controller: &mut dyn ChannelController,
    ) {
        let mut new_children: Vec<(Arc<str>, GracefulSwitchLbConfig)> = Vec::new();
        for target in targets {
            if self.children.children().all(|(t, _)| t != target)
                && !new_children.iter().any(|(t, _)| t == target)
            {
                new_children.push((target.clone(), child_config_for(&self.config, target)));
            }
        }
        if new_children.is_empty() {
            return;
        }

        let existing: Vec<Arc<str>> = self.children.children().map(|(t, _)| t.clone()).collect();
        let updates = existing
            .into_iter()
            .map(|target| ChildUpdate {
                child_identifier: target,
                child_policy_builder: GracefulSwitchBuilder,
                child_update: None,
            })
            .chain(new_children.iter().map(|(target, cfg)| ChildUpdate {
                child_identifier: target.clone(),
                child_policy_builder: GracefulSwitchBuilder,
                child_update: Some((self.latest_update.clone(), cfg)),
            }));
        if self.children.update(updates, channel_controller).is_err() {
            // There is no resolver update to return the error for, so ask for
            // a new one instead.
            channel_controller.request_resolution();
        }
    }

    /// Sends `update` and `config` to every existing child, and saves them for
    /// new children.
    ///
    /// If `update` has an error instead of endpoints, existing children get the
    /// error, and new children get the last endpoints.
    ///
    /// Returns the errors of all children that reject the update.
    pub(crate) fn update(
        &mut self,
        update: ResolverUpdate,
        config: ChildPolicyConfig,
        channel_controller: &mut dyn ChannelController,
    ) -> Result<(), String> {
        self.config = config;
        self.latest_update = if update.endpoints.is_ok() {
            update.clone()
        } else {
            update.with_endpoints(self.latest_update.endpoints.clone())
        };

        let child_configs: Vec<(Arc<str>, GracefulSwitchLbConfig)> = self
            .children
            .children()
            .map(|(target, _)| (target.clone(), child_config_for(&self.config, target)))
            .collect();
        let updates = child_configs.iter().map(|(target, cfg)| ChildUpdate {
            child_identifier: target.clone(),
            child_policy_builder: GracefulSwitchBuilder,
            child_update: Some((update.clone(), cfg)),
        });
        self.children.update(updates, channel_controller)
    }

    /// Removes the children for `targets`, dropping their child policies.
    pub(crate) fn remove(
        &mut self,
        targets: &[Arc<str>],
        channel_controller: &mut dyn ChannelController,
    ) {
        if targets.is_empty() {
            return;
        }
        let keep: Vec<Arc<str>> = self
            .children
            .children()
            .filter(|(t, _)| !targets.contains(t))
            .map(|(t, _)| t.clone())
            .collect();
        let updates = keep.into_iter().map(|target| ChildUpdate {
            child_identifier: target,
            child_policy_builder: GracefulSwitchBuilder,
            child_update: None,
        });
        let _ = self.children.update(updates, channel_controller);
    }

    /// Passes `data` to the child that scheduled it, or drops it if that child
    /// has been removed.
    ///
    /// The LB policy must handle its own work items first: `data` must have
    /// been scheduled by a child.
    pub(crate) fn work(&mut self, data: WorkData, channel_controller: &mut dyn ChannelController) {
        self.children.work(Some(data), channel_controller);
    }

    /// Asks every child to leave IDLE.
    pub(crate) fn exit_idle(&mut self, channel_controller: &mut dyn ChannelController) {
        self.children.exit_idle(channel_controller);
    }

    /// Returns the target and latest [`LbState`] of every current child.
    pub(crate) fn children(&self) -> impl Iterator<Item = (&Arc<str>, &LbState)> {
        self.children
            .children()
            .map(|(target, child)| (target, child.state()))
    }

    /// Returns the latest [`LbState`] of the child for `target`, if present.
    pub(crate) fn state(&self, target: &str) -> Option<&LbState> {
        self.children
            .children()
            .find(|(t, _)| t.as_ref() == target)
            .map(|(_, child)| child.state())
    }

    /// Returns the connectivity state to report to the channel: the first of
    /// READY, CONNECTING, IDLE and TRANSIENT_FAILURE that a child is in, or
    /// IDLE if there are no children.
    pub(crate) fn aggregate_state(&self) -> ConnectivityState {
        if self.children.children().next().is_none() {
            ConnectivityState::Idle
        } else {
            self.children.aggregate_states()
        }
    }

    /// Returns true if any child reported a new state/picker, or if any child
    /// was added or removed, since the last call.
    pub(crate) fn take_updated(&mut self) -> bool {
        self.children.child_updated()
    }
}

#[cfg(test)]
mod tests {
    use grpc::__unstable::client::load_balancing::GLOBAL_LB_REGISTRY;
    use grpc::__unstable::client::load_balancing::LbConfigJson;
    use grpc::__unstable::client::load_balancing::LbPolicy;
    use grpc::__unstable::client::load_balancing::LbPolicyBuilder;
    use grpc::__unstable::client::load_balancing::Pick;
    use grpc::__unstable::client::load_balancing::PickOptions;
    use grpc::__unstable::client::load_balancing::PickResult;
    use grpc::__unstable::client::load_balancing::Picker;
    use grpc::__unstable::client::load_balancing::QueuingPicker;
    use grpc::__unstable::client::load_balancing::WorkScheduler;
    use grpc::__unstable::client::load_balancing::subchannel::Subchannel;
    use grpc::__unstable::client::load_balancing::subchannel::SubchannelState;
    use grpc::__unstable::client::load_balancing::subchannel::SubchannelUpdate;
    use grpc::__unstable::client::load_balancing::test_utils::TestEnv;
    use grpc::__unstable::client::load_balancing::test_utils::new_request_headers;
    use grpc::__unstable::client::load_balancing::test_utils::schedule_subchannel_update;
    use grpc::__unstable::client::load_balancing::test_utils::test_address;
    use grpc::__unstable::client::name_resolution::Endpoint;
    use grpc::__unstable::client::name_resolution::ResolverUpdateAttributes;
    use grpc::client::CallOptions;
    use grpc::metadata::MetadataMap;
    use grpc::rt::test_runtime;
    use serde::Deserialize;
    use serde_json::Value;
    use serde_json::json;

    use super::*;
    use crate::config::RlsLbConfig;

    /// Names of the child policies registered by [`child_config`].
    const CHILD_POLICY: &str = "rls_child_policy_test";
    const OTHER_CHILD_POLICY: &str = "rls_child_policy_test_other";

    /// Config of [`TestChild`].
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TestChildConfig {
        target: String,
        /// The config is invalid if `target` is this.
        invalid_target: Option<String>,
    }

    /// Added to the subchannel addresses of a [`TestChild`] if present.
    #[derive(Debug)]
    struct TestAttribute(&'static str);

    #[derive(Debug)]
    struct TestChildBuilder(&'static str);

    impl LbPolicyBuilder for TestChildBuilder {
        type LbPolicy = TestChild;

        fn build(&self, options: LbPolicyOptions) -> TestChild {
            TestChild {
                work_scheduler: options.work_scheduler,
                subchannels: Vec::new(),
            }
        }

        fn name(&self) -> &'static str {
            self.0
        }

        fn parse_config(&self, config: &LbConfigJson) -> Result<TestChildConfig, String> {
            let config: TestChildConfig = config.convert_to().map_err(|err| err.to_string())?;
            if config.invalid_target.as_ref() == Some(&config.target) {
                return Err("rejected target".to_string());
            }
            Ok(config)
        }
    }

    /// A child policy that creates a subchannel for each address, named
    /// `<target>/<address>`, and reports the state of any subchannel as its own.
    /// Rejects updates without endpoints.
    #[derive(Debug)]
    struct TestChild {
        work_scheduler: Arc<dyn WorkScheduler>,
        subchannels: Vec<Arc<dyn Subchannel>>,
    }

    impl LbPolicy for TestChild {
        type LbConfig = TestChildConfig;

        fn resolver_update(
            &mut self,
            update: ResolverUpdate,
            config: &TestChildConfig,
            channel_controller: &mut dyn ChannelController,
        ) -> Result<(), String> {
            let suffix = match update.attributes.get::<TestAttribute>() {
                Some(TestAttribute(value)) => format!("/{value}"),
                None => String::new(),
            };
            self.subchannels = update
                .endpoints?
                .iter()
                .flat_map(|endpoint| &endpoint.addresses)
                .map(|address| {
                    let address = test_address(format!("{}/{address}{suffix}", config.target));
                    channel_controller
                        .new_subchannel(&address, self.work_scheduler.clone())
                        .0
                })
                .collect();
            Ok(())
        }

        fn work(&mut self, data: Option<WorkData>, channel_controller: &mut dyn ChannelController) {
            let SubchannelUpdate {
                subchannel, state, ..
            } = data.unwrap().downcast().unwrap();
            let picker: Arc<dyn Picker> = match state.connectivity_state {
                ConnectivityState::Ready => Arc::new(ReadyPicker(subchannel)),
                ConnectivityState::TransientFailure => Arc::new(FailingPicker {
                    error: state.last_connection_error.unwrap(),
                }),
                ConnectivityState::Connecting | ConnectivityState::Idle => Arc::new(QueuingPicker),
            };
            channel_controller.update_picker(LbState {
                connectivity_state: state.connectivity_state,
                picker,
            });
        }

        fn exit_idle(&mut self, _channel_controller: &mut dyn ChannelController) {
            for subchannel in &self.subchannels {
                subchannel.connect();
            }
        }
    }

    #[derive(Debug)]
    struct ReadyPicker(Arc<dyn Subchannel>);

    impl Picker for ReadyPicker {
        fn pick(&self, _options: PickOptions<'_>) -> PickResult {
            PickResult::Pick(Pick {
                subchannel: self.0.clone(),
                metadata: MetadataMap::new(),
                on_complete: None,
            })
        }
    }

    /// Returns a config for the child policy `name`, which must be one of the
    /// test policies, with `fields` as its static config.
    fn child_config(name: &str, fields: Value) -> ChildPolicyConfig {
        GLOBAL_LB_REGISTRY.add_builder(TestChildBuilder(CHILD_POLICY));
        GLOBAL_LB_REGISTRY.add_builder(TestChildBuilder(OTHER_CHILD_POLICY));
        let config: RlsLbConfig = serde_json::from_value(json!({
            "routeLookupConfig": {
                "grpcKeybuilders": [{ "names": [{ "service": "test.Service" }] }],
                "lookupService": "dns:///rls.example.com",
                "cacheSizeBytes": 1000,
            },
            "childPolicy": [{ name: fields }],
            "childPolicyConfigTargetFieldName": "target",
        }))
        .unwrap();
        config.child_policy
    }

    fn default_config() -> ChildPolicyConfig {
        child_config(CHILD_POLICY, json!({}))
    }

    /// Returns a config that is invalid for `target`.
    fn config_rejecting(target: &str) -> ChildPolicyConfig {
        child_config(CHILD_POLICY, json!({ "invalidTarget": target }))
    }

    /// Returns a resolver update with one endpoint, at `address`.
    fn update_with(address: &str) -> ResolverUpdate {
        let mut endpoint = Endpoint::default();
        endpoint.addresses = vec![test_address(address)];
        ResolverUpdate::default().with_endpoints(Ok(vec![endpoint]))
    }

    fn update_with_error(error: &str) -> ResolverUpdate {
        ResolverUpdate::default().with_endpoints(Err(error.to_string()))
    }

    type Env = TestEnv<ChildPolicyMap>;

    /// Returns a map without children, with the default config and a resolver
    /// update that has the address `addr`.
    fn new_env() -> Env {
        new_env_with(update_with("addr"), default_config())
    }

    fn new_env_with(update: ResolverUpdate, config: ChildPolicyConfig) -> Env {
        TestEnv::new(|work_scheduler| {
            let options = LbPolicyOptions {
                work_scheduler,
                runtime: test_runtime(),
            };
            ChildPolicyMap::new(options, update, config)
        })
    }

    fn ensure_exists(env: &mut Env, target: &str) {
        let target: Arc<str> = Arc::from(target);
        env.policy.ensure_exists(&[target], &mut env.tcc);
    }

    /// Creates the child for `target`, and returns its subchannel.
    fn create_child(env: &mut Env, target: &str) -> Arc<dyn Subchannel> {
        ensure_exists(env, target);
        env.expect_new_subchannel_for(&format!("{target}/addr"))
    }

    /// Changes the state of `subchannel`, and delivers it to the map.
    fn set_state(env: &mut Env, subchannel: &Arc<dyn Subchannel>, state: SubchannelState) {
        schedule_subchannel_update(subchannel, state);
        let data = env.expect_schedule_work().unwrap();
        env.policy.work(data, &mut env.tcc);
    }

    fn pick(env: &Env, target: &str) -> PickResult {
        env.policy
            .state(target)
            .unwrap()
            .picker
            .pick(PickOptions::new(
                &new_request_headers(),
                &CallOptions::new(),
            ))
    }

    fn assert_queues(env: &Env, target: &str, want: ConnectivityState) {
        assert_eq!(env.policy.state(target).unwrap().connectivity_state, want);
        assert!(matches!(pick(env, target), PickResult::Queue));
    }

    fn assert_picks(env: &Env, target: &str, subchannel: &Arc<dyn Subchannel>) {
        assert_eq!(
            env.policy.state(target).unwrap().connectivity_state,
            ConnectivityState::Ready
        );
        assert_eq!(&pick(env, target).unwrap_pick().subchannel, subchannel);
    }

    fn assert_fails(env: &Env, target: &str, error: &str) {
        assert_eq!(
            env.policy.state(target).unwrap().connectivity_state,
            ConnectivityState::TransientFailure
        );
        let PickResult::Fail(status) = pick(env, target) else {
            panic!("expected the pick to fail");
        };
        assert_eq!(status.message(), error);
    }

    #[test]
    fn ensure_exists_reuses_existing_child() {
        let mut env = new_env();
        let subchannel = create_child(&mut env, "a");
        ensure_exists(&mut env, "a");
        // The child isn't created or updated again.
        env.expect_no_events();

        set_state(&mut env, &subchannel, SubchannelState::ready());
        assert_picks(&env, "a", &subchannel);
    }

    #[test]
    fn remove_drops_only_named_children() {
        let mut env = new_env();
        let old_subchannel = create_child(&mut env, "a");
        create_child(&mut env, "b");
        assert!(env.policy.take_updated());

        env.policy.remove(&[Arc::from("a")], &mut env.tcc);
        assert!(env.policy.state("a").is_none());
        assert!(env.policy.state("b").is_some());
        assert!(env.policy.take_updated());

        // The other child is still there, so it isn't created again.
        ensure_exists(&mut env, "b");
        env.expect_no_events();

        // The target gets a new child, which doesn't get work of the old one.
        let new_subchannel = create_child(&mut env, "a");
        assert_ne!(&new_subchannel, &old_subchannel);
        set_state(&mut env, &old_subchannel, SubchannelState::ready());
        assert_queues(&env, "a", ConnectivityState::Connecting);
    }

    #[test]
    fn work_is_passed_to_the_child_that_scheduled_it() {
        let mut env = new_env();
        let _subchannel_a = create_child(&mut env, "a");
        let subchannel_b = create_child(&mut env, "b");
        let _subchannel_c = create_child(&mut env, "c");

        set_state(&mut env, &subchannel_b, SubchannelState::ready());
        assert_queues(&env, "a", ConnectivityState::Connecting);
        assert_picks(&env, "b", &subchannel_b);
        assert_queues(&env, "c", ConnectivityState::Connecting);
    }

    #[test]
    fn aggregate_state_cases() {
        let ready = SubchannelState::ready;
        let connecting = SubchannelState::connecting;
        let idle = SubchannelState::idle;
        let failure = || SubchannelState::transient_failure("error");
        let cases = [
            (vec![], ConnectivityState::Idle),
            (
                vec![failure(), idle(), connecting(), ready()],
                ConnectivityState::Ready,
            ),
            (
                vec![failure(), idle(), connecting()],
                ConnectivityState::Connecting,
            ),
            (vec![failure(), idle()], ConnectivityState::Idle),
            (
                vec![failure(), failure()],
                ConnectivityState::TransientFailure,
            ),
        ];
        for (states, want) in cases {
            let mut env = new_env();
            for (i, state) in states.iter().enumerate() {
                let subchannel = create_child(&mut env, &format!("target{i}"));
                set_state(&mut env, &subchannel, state.clone());
            }
            assert_eq!(env.policy.aggregate_state(), want, "states: {states:?}");
        }
    }

    #[test]
    fn invalid_config_fails_only_its_target() {
        const ERROR: &str = "invalid child policy config for RLS target \"bad\": rejected target";

        let mut env = new_env_with(update_with("addr"), config_rejecting("bad"));
        ensure_exists(&mut env, "bad");
        // No child policy was built, and the error isn't one that a new
        // resolver update could fix.
        env.expect_no_events();
        assert_fails(&env, "bad", ERROR);
        create_child(&mut env, "good");
        assert_queues(&env, "good", ConnectivityState::Connecting);
        env.policy.exit_idle(&mut env.tcc);
        env.expect_connect_to("good/addr");
        env.expect_no_events();

        // A valid config builds the child policy as pending; GracefulSwitchPolicy
        // promotes it as soon as it reports its first picker (since the failing
        // policy is not READY).
        env.policy.take_updated();
        env.policy
            .update(update_with("addr"), default_config(), &mut env.tcc)
            .unwrap();
        let subchannel = env.expect_new_subchannel_for("bad/addr");
        env.expect_new_subchannel_for("good/addr");
        assert_fails(&env, "bad", ERROR);
        set_state(&mut env, &subchannel, SubchannelState::connecting());
        assert!(env.policy.take_updated());
        assert_queues(&env, "bad", ConnectivityState::Connecting);
        set_state(&mut env, &subchannel, SubchannelState::ready());
        assert_picks(&env, "bad", &subchannel);

        // An invalid config drops the child policy, even if it was READY.
        env.policy.take_updated();
        env.policy
            .update(update_with("addr"), config_rejecting("bad"), &mut env.tcc)
            .unwrap();
        env.expect_new_subchannel_for("good/addr");
        env.expect_no_events();
        assert!(env.policy.take_updated());
        assert_fails(&env, "bad", ERROR);
        set_state(&mut env, &subchannel, SubchannelState::ready());
        assert_fails(&env, "bad", ERROR);
    }

    #[test]
    fn update_reaches_existing_and_new_children() {
        let mut env = new_env();
        create_child(&mut env, "a");
        create_child(&mut env, "b");

        let mut update = update_with("new");
        update.attributes = ResolverUpdateAttributes::new().add(TestAttribute("attribute"));
        env.policy
            .update(update, default_config(), &mut env.tcc)
            .unwrap();
        env.expect_new_subchannels(&["a/new/attribute", "b/new/attribute"]);

        ensure_exists(&mut env, "c");
        env.expect_new_subchannel_for("c/new/attribute");
        env.expect_no_events();
    }

    #[test]
    fn resolver_error_reaches_only_existing_children() {
        let mut env = new_env();
        create_child(&mut env, "a");
        create_child(&mut env, "b");

        let result = env.policy.update(
            update_with_error("no such host"),
            default_config(),
            &mut env.tcc,
        );
        assert_eq!(
            result,
            Err("child \"a\": no such host; child \"b\": no such host".to_string())
        );
        env.expect_no_events();

        // A new child gets the last endpoints.
        create_child(&mut env, "c");
        env.expect_no_events();
    }

    #[test]
    fn new_child_that_rejects_the_update_requests_resolution() {
        // There are no earlier endpoints to use.
        let mut env = new_env_with(update_with_error("no such host"), default_config());
        ensure_exists(&mut env, "a");
        env.expect_request_resolution();
        env.expect_no_events();
        assert_queues(&env, "a", ConnectivityState::Connecting);

        // The child gets the next update.
        env.policy
            .update(update_with("addr"), default_config(), &mut env.tcc)
            .unwrap();
        env.expect_new_subchannel_for("a/addr");
    }

    #[test]
    fn child_policy_change_keeps_the_old_child_until_the_new_one_is_ready() {
        let mut env = new_env();
        let old_subchannel = create_child(&mut env, "a");
        set_state(&mut env, &old_subchannel, SubchannelState::ready());

        env.policy
            .update(
                update_with("addr"),
                child_config(OTHER_CHILD_POLICY, json!({})),
                &mut env.tcc,
            )
            .unwrap();
        let new_subchannel = env.expect_new_subchannel_for("a/addr");
        assert_picks(&env, "a", &old_subchannel);
        set_state(&mut env, &new_subchannel, SubchannelState::connecting());
        assert_picks(&env, "a", &old_subchannel);
        set_state(&mut env, &new_subchannel, SubchannelState::ready());
        assert_picks(&env, "a", &new_subchannel);
    }

    #[test]
    fn exit_idle_reaches_every_child() {
        let mut env = new_env();
        create_child(&mut env, "a");
        create_child(&mut env, "b");
        env.policy.exit_idle(&mut env.tcc);
        env.expect_connect_to("a/addr");
        env.expect_connect_to("b/addr");
    }
}
