//! Ensures that `Pod`s are configured and running for each [`DruidCluster`][v1alpha1]
//!
//! [v1alpha1]: v1alpha1::DruidCluster
use std::{marker::PhantomData, str::FromStr, sync::Arc};

use const_format::concatcp;
use snafu::{ResultExt, Snafu};
use stackable_operator::{
    cli::OperatorEnvironmentOptions,
    cluster_resources::ClusterResourceApplyStrategy,
    constant,
    crd::listener::v1alpha1::Listener,
    k8s_openapi::api::{
        apps::v1::StatefulSet,
        core::v1::{ConfigMap, Secret, Service, ServiceAccount},
        policy::v1::PodDisruptionBudget,
        rbac::v1::RoleBinding,
    },
    kube::{
        Resource,
        core::{DeserializeGuard, error_boundary},
        runtime::controller::Action,
    },
    logging::controller::ReconcilerError,
    shared::time::Duration,
    v2::types::operator::{ControllerName, OperatorName, ProductName},
};
use strum::{EnumDiscriminants, IntoStaticStr};

use crate::{
    controller::{
        apply::Applier,
        update_status::{update_status, update_status_after_error},
    },
    crd::{APP_NAME, DRUID_OPERATOR_NAME, v1alpha1},
};

mod apply;
mod build;
mod dereference;
mod migrate;
mod update_status;
pub(crate) mod validate;

pub const DRUID_CONTROLLER_NAME: &str = "druidcluster";
pub const FULL_CONTROLLER_NAME: &str = concatcp!(DRUID_CONTROLLER_NAME, '.', DRUID_OPERATOR_NAME);

pub(super) const CONTAINER_IMAGE_BASE_NAME: &str = "druid";

constant!(PRODUCT_NAME: ProductName = APP_NAME);
constant!(OPERATOR_NAME: OperatorName = DRUID_OPERATOR_NAME);
constant!(CONTROLLER_NAME: ControllerName = DRUID_CONTROLLER_NAME);

pub struct Ctx {
    pub client: stackable_operator::client::Client,
    pub operator_environment: OperatorEnvironmentOptions,
}

/// Marker for prepared Kubernetes resources which are not applied yet.
pub struct Prepared;

/// Marker for applied Kubernetes resources.
pub struct Applied;

/// Every Kubernetes resource produced by the build step.
///
/// `T` is a marker that indicates if these resources are only [`Prepared`] or already [`Applied`].
/// The marker is useful e.g. to ensure that the cluster status is updated based on the applied
/// resources.
pub struct KubernetesResources<T> {
    pub stateful_sets: Vec<StatefulSet>,
    pub services: Vec<Service>,
    pub listeners: Vec<Listener>,
    pub config_maps: Vec<ConfigMap>,
    pub pod_disruption_budgets: Vec<PodDisruptionBudget>,
    pub service_accounts: Vec<ServiceAccount>,
    pub role_bindings: Vec<RoleBinding>,
    pub internal_secret: Secret,
    pub status: PhantomData<T>,
}

#[derive(Snafu, Debug, EnumDiscriminants)]
#[strum_discriminants(derive(IntoStaticStr))]
pub enum Error {
    #[snafu(display("failed to apply the Kubernetes resources"))]
    ApplyResources { source: apply::Error },

    #[snafu(display("failed to build the Kubernetes resources"))]
    BuildResources { source: build::Error },

    #[snafu(display("failed to dereference cluster objects"))]
    Dereference { source: dereference::Error },

    #[snafu(display("failed to update the cluster status"))]
    UpdateStatus { source: update_status::Error },

    #[snafu(display("failed to migrate the immutable internal secret"))]
    MigrateInternalSecret { source: migrate::Error },

    #[snafu(display("DruidCluster object is invalid"))]
    InvalidDruidCluster {
        #[snafu(source(from(error_boundary::InvalidObject, Box::new)))]
        source: Box<error_boundary::InvalidObject>,
    },

    #[snafu(display("failed to validate cluster"))]
    ValidateCluster { source: validate::Error },
}

type Result<T, E = Error> = std::result::Result<T, E>;

impl ReconcilerError for Error {
    fn category(&self) -> &'static str {
        ErrorDiscriminants::from(self).into()
    }
}

pub async fn reconcile_druid(
    druid: Arc<DeserializeGuard<v1alpha1::DruidCluster>>,
    ctx: Arc<Ctx>,
) -> Result<Action> {
    tracing::info!("Starting reconcile");

    if druid.meta().deletion_timestamp.is_some() {
        return Ok(Action::await_change());
    }

    let client = &ctx.client;

    // The steps which can fail are run in a block, so that `?` leaves only the block and the
    // status is still updated afterwards.
    let result: Result<(&v1alpha1::DruidCluster, KubernetesResources<Applied>)> = async {
        let druid = druid
            .0
            .as_ref()
            .map_err(error_boundary::InvalidObject::clone)
            .context(InvalidDruidClusterSnafu)?;

        let dereferenced_objects = dereference::dereference(client, druid)
            .await
            .context(DereferenceSnafu)?;

        let validated_cluster =
            validate::validate(druid, &dereferenced_objects, &ctx.operator_environment)
                .context(ValidateClusterSnafu)?;

        let resources = build::build(&validated_cluster).context(BuildResourcesSnafu)?;

        // Temporary migration step; remove together with the [`migrate`] module.
        migrate::delete_immutable_internal_secret(client, &validated_cluster)
            .await
            .context(MigrateInternalSecretSnafu)?;

        let applier = Applier::new(
            client,
            &validated_cluster,
            ClusterResourceApplyStrategy::from(&druid.spec.cluster_operation),
            &druid.spec.object_overrides,
        );

        let applied = applier
            .apply(resources)
            .await
            .context(ApplyResourcesSnafu)?;

        Ok((druid, applied))
    }
    .await;

    let (druid, applied) = match result {
        Ok((druid, applied)) => (druid, applied),
        Err(error) => {
            update_status_after_error(client, &druid).await;
            return Err(error);
        }
    };

    update_status(client, druid, &applied)
        .await
        .context(UpdateStatusSnafu)?;

    Ok(Action::await_change())
}

pub fn error_policy(
    _obj: Arc<DeserializeGuard<v1alpha1::DruidCluster>>,
    error: &Error,
    _ctx: Arc<Ctx>,
) -> Action {
    match error {
        Error::InvalidDruidCluster { .. } => Action::await_change(),
        _ => Action::requeue(*Duration::from_secs(5)),
    }
}

#[cfg(test)]
mod test {
    use std::str::FromStr;

    use stackable_operator::{
        client::Client,
        commons::networking::DomainName,
        kube::{Client as KubeClient, Config, runtime::controller::Action},
        utils::cluster_info::KubernetesClusterInfo,
    };

    use super::{CONTROLLER_NAME, OPERATOR_NAME, PRODUCT_NAME, *};

    #[test]
    fn test_constants() {
        // Test that dereferencing the constants does not panic.
        let _ = *PRODUCT_NAME;
        let _ = *OPERATOR_NAME;
        let _ = *CONTROLLER_NAME;
    }

    /// The client points at a closed port, so any API call would fail the reconciliation: an `Ok`
    /// proves that a cluster being deleted returns before the reconciler touches the Kubernetes
    /// API, and because the spec is invalid, before the [`DeserializeGuard`] is unwrapped.
    #[test]
    fn reconcile_exits_early_for_deleted_cluster() {
        let druid = yaml_serde::from_str(
            r#"
apiVersion: druid.stackable.tech/v1alpha1
kind: DruidCluster
metadata:
  name: druid
  namespace: default
  deletionTimestamp: "2026-08-14T12:00:00Z"
spec: {}
"#,
        )
        .expect("YAML parses; the invalid spec is captured inside the DeserializeGuard");

        let action = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread tokio runtime")
            .block_on(async {
                let ctx = Arc::new(Ctx {
                    client: Client::new(
                        KubeClient::try_from(Config::new(
                            "http://127.0.0.1:1".parse().expect("valid static URI"),
                        ))
                        .expect("client from static config"),
                        None,
                        "default".to_owned(),
                        KubernetesClusterInfo {
                            cluster_domain: DomainName::from_str("cluster.local")
                                .expect("valid cluster domain"),
                        },
                    ),
                    operator_environment: OperatorEnvironmentOptions {
                        operator_namespace: "stackable-operators".to_owned(),
                        operator_service_name: "druid-operator".to_owned(),
                        image_repository: "oci.stackable.tech/sdp".to_owned(),
                    },
                });

                reconcile_druid(Arc::new(druid), ctx).await
            })
            .expect("a deleted cluster reconciles without any API call");

        assert_eq!(action, Action::await_change());
    }
}
