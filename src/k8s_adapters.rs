//! Bidirectional Kubernetes / K3s integration adapters:
//! - **Fabric-on-K8s:** `FabricDaemonSetAdapter` (TPM `hw_pubkey`, `topology.kubernetes.io` -> `FaultDomainTuple`,
//!   `k8s.* <-> fabric.*` OTel mapping, `kubectl drain -> fabric drain`) and `FabricVirtualKubelet` (`fabric-vk`
//!   provider-neutral burst + ClusterIP/CoreDNS adoption)
//! - **K8s-on-Fabric:** `FabricCsiPlugin` (`vol/k8s/<replica_id>`, WAN volume move), `FabricCniPlugin`
//!   (`wg_vip` + CGNAT IPv4, `LoopbackScope::Isolated`), and `K8sPodMicroVmBridge` (`1 Pod = 1 microVM`,
//!   `-EXDEV` `emptyDir` isolation, live ConfigMap/Secret swap, WAN Pod migration)

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use fabric_schema::identity::{
    derive_entity_id, derive_nat64_cgnat_v4, derive_wg_vip, EntityId, FabricId, FaultDomainTuple,
    HostId,
};
use fabric_traits::{ContainerRuntime, FabricError, FabricResult, LoopbackScope, RuntimeHandle};
use serde::{Deserialize, Serialize};

/// Kubernetes Node topology labels bridged by `FabricDaemonSetAdapter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sNodeTopologyLabels {
    pub node_name: String,
    pub cluster_name: String,
    pub region: String,
    pub zone: String,
    pub rack_or_switch: Option<String>,
    pub tpm_hw_pubkey: Vec<u8>,
}

/// Fabric drain command triggered automatically upon `kubectl drain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricDrainAction {
    pub node_name: String,
    pub pool_name: String,
    pub borrow_mode: bool,
    pub anchored_host_entity_id: EntityId,
}

/// Fabric-on-K8s DaemonSet bridge translating K8s node metadata, OTel attributes, and drains into Fabric.
#[derive(Debug, Default)]
pub struct FabricDaemonSetAdapter {
    registered_nodes: Mutex<BTreeMap<String, (K8sNodeTopologyLabels, EntityId)>>,
}

impl FabricDaemonSetAdapter {
    pub fn anchor_k8s_node(
        &self,
        labels: K8sNodeTopologyLabels,
    ) -> FabricResult<(FaultDomainTuple, String, EntityId)> {
        let entity_id = derive_entity_id(&labels.tpm_hw_pubkey, labels.node_name.as_bytes())?;
        let domain = FaultDomainTuple {
            site: labels.zone.clone(),
            host: labels.node_name.clone(),
            rack_or_switch: labels.rack_or_switch.clone(),
            shared_domain_id: Some(format!("k8s-cluster:{}", labels.cluster_name)),
            asn: None,
        };
        let pool_id = format!("pool/k8s/{}", labels.cluster_name);
        let mut map = self
            .registered_nodes
            .lock()
            .map_err(|_| FabricError::InvalidState("daemonset map poisoned".into()))?;
        map.insert(labels.node_name.clone(), (labels, entity_id));
        Ok((domain, pool_id, entity_id))
    }

    /// Translate `k8s.*` resource/span attributes into `fabric.*` OTel conventions.
    pub fn map_k8s_otel_to_fabric(
        k8s_attrs: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (k, v) in k8s_attrs {
            let mapped_key = match k.as_str() {
                "k8s.cluster.name" => "fabric.cluster_id".to_string(),
                "k8s.node.name" => "fabric.host_name".to_string(),
                "k8s.namespace.name" => "fabric.tenant_id".to_string(),
                "k8s.pod.name" => "fabric.workload_id".to_string(),
                "k8s.pod.uid" => "fabric.entity_uid".to_string(),
                other => other.replace("k8s.", "fabric.k8s."),
            };
            out.insert(mapped_key, v.clone());
        }
        out
    }

    /// Translate `kubectl drain <node>` into a `fabric drain` action.
    pub fn translate_kubectl_drain(
        &self,
        node_name: &str,
        borrow: bool,
    ) -> FabricResult<FabricDrainAction> {
        let map = self
            .registered_nodes
            .lock()
            .map_err(|_| FabricError::InvalidState("daemonset map poisoned".into()))?;
        let (labels, eid) = map
            .get(node_name)
            .ok_or_else(|| FabricError::NotFound(format!("unknown K8s node '{node_name}'")))?;
        Ok(FabricDrainAction {
            node_name: node_name.to_string(),
            pool_name: format!("pool/k8s/{}", labels.cluster_name),
            borrow_mode: borrow,
            anchored_host_entity_id: *eid,
        })
    }
}

/// Provider-neutral External Kubernetes Node Bridge (`fabric-vk` / Virtual Kubelet).
#[derive(Debug, Default)]
pub struct FabricVirtualKubelet {
    virtual_nodes: Mutex<BTreeMap<String, Vec<String>>>,
    service_dns_aliases: Mutex<BTreeMap<String, String>>,
}

impl FabricVirtualKubelet {
    pub fn register_cluster_service_alias(&self, k8s_svc_fqdn: &str, fabric_internal_fqdn: &str) {
        if let Ok(mut m) = self.service_dns_aliases.lock() {
            m.insert(k8s_svc_fqdn.to_string(), fabric_internal_fqdn.to_string());
        }
    }

    pub fn resolve_service_bridge(&self, k8s_svc_fqdn: &str) -> Option<String> {
        self.service_dns_aliases
            .lock()
            .ok()
            .and_then(|m| m.get(k8s_svc_fqdn).cloned())
    }

    pub fn burst_schedule_pod(&self, vk_node: &str, pod_uid: &str) -> FabricResult<()> {
        let mut nodes = self
            .virtual_nodes
            .lock()
            .map_err(|_| FabricError::InvalidState("vk lock poisoned".into()))?;
        nodes
            .entry(vk_node.to_string())
            .or_default()
            .push(pod_uid.to_string());
        Ok(())
    }

    pub fn scheduled_pods(&self, vk_node: &str) -> Vec<String> {
        self.virtual_nodes
            .lock()
            .ok()
            .and_then(|m| m.get(vk_node).cloned())
            .unwrap_or_default()
    }
}

/// Volume record maintained by `fabric-csi` (`vol/k8s/<replica_id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsiVolumeAttachment {
    pub volume_id: String,
    pub leasefs_path: String,
    pub attached_host: HostId,
    pub staged_target_path: Option<String>,
    pub published_pod_id: Option<String>,
}

/// `fabric-csi` Kubernetes storage plugin backed by CAS `vol/k8s/<replica_id>`.
#[derive(Debug, Default)]
pub struct FabricCsiPlugin {
    volumes: Mutex<BTreeMap<String, CsiVolumeAttachment>>,
}

impl FabricCsiPlugin {
    pub fn controller_publish_volume(
        &self,
        replica_id: &str,
        host_id: HostId,
    ) -> FabricResult<CsiVolumeAttachment> {
        let volume_id = format!("vol/k8s/{replica_id}");
        let rec = CsiVolumeAttachment {
            volume_id: volume_id.clone(),
            leasefs_path: format!("/cas/volumes/{volume_id}"),
            attached_host: host_id,
            staged_target_path: None,
            published_pod_id: None,
        };
        let mut vols = self
            .volumes
            .lock()
            .map_err(|_| FabricError::InvalidState("csi map poisoned".into()))?;
        vols.insert(volume_id, rec.clone());
        Ok(rec)
    }

    pub fn node_stage_and_publish(
        &self,
        volume_id: &str,
        pod_id: &str,
        target_path: &str,
    ) -> FabricResult<CsiVolumeAttachment> {
        let mut vols = self
            .volumes
            .lock()
            .map_err(|_| FabricError::InvalidState("csi map poisoned".into()))?;
        let v = vols
            .get_mut(volume_id)
            .ok_or_else(|| FabricError::NotFound(format!("CSI volume '{volume_id}' missing")))?;
        v.staged_target_path = Some(format!("/var/lib/kubelet/csi/{pod_id}"));
        v.published_pod_id = Some(pod_id.to_string());
        v.leasefs_path = target_path.to_string();
        Ok(v.clone())
    }

    /// Re-attach CAS volume across hosts during live WAN Pod migration (zero storage copy!).
    pub fn migrate_volume_wan(
        &self,
        volume_id: &str,
        new_host: HostId,
    ) -> FabricResult<CsiVolumeAttachment> {
        let mut vols = self
            .volumes
            .lock()
            .map_err(|_| FabricError::InvalidState("csi map poisoned".into()))?;
        let v = vols
            .get_mut(volume_id)
            .ok_or_else(|| FabricError::NotFound(format!("CSI volume '{volume_id}' missing")))?;
        v.attached_host = new_host;
        Ok(v.clone())
    }
}

/// Pod CNI network allocation (`wg_vip` + CGNAT IPv4, default `LoopbackScope::Isolated`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CniPodNetwork {
    pub pod_id: String,
    pub host_id: HostId,
    pub wg_vip: Ipv6Addr,
    pub cgnat_ipv4: Ipv4Addr,
    pub loopback_scope: LoopbackScope,
    pub l4_cross_host_offload: bool,
}

/// `fabric-cni` Kubernetes CNI plugin assigning stable Pod `wg_vip` across WAN migrations.
#[derive(Debug)]
pub struct FabricCniPlugin {
    fabric_id: FabricId,
    allocations: Mutex<BTreeMap<String, CniPodNetwork>>,
}

impl FabricCniPlugin {
    pub fn new(fabric_id: FabricId) -> Self {
        Self {
            fabric_id,
            allocations: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn add_pod_network(&self, pod_id: &str, host_id: HostId) -> FabricResult<CniPodNetwork> {
        // Stable entity_id derived from fixed cluster seed + pod_id so wg_vip survives WAN moves!
        let entity_id = derive_entity_id(b"k8s-pod-stable-seed", pod_id.as_bytes())?;
        let wg_vip = derive_wg_vip(self.fabric_id, &entity_id);
        let cgnat_ipv4 = derive_nat64_cgnat_v4(wg_vip);
        let net = CniPodNetwork {
            pod_id: pod_id.to_string(),
            host_id,
            wg_vip,
            cgnat_ipv4,
            loopback_scope: LoopbackScope::Isolated,
            l4_cross_host_offload: false,
        };
        let mut guard = self
            .allocations
            .lock()
            .map_err(|_| FabricError::InvalidState("cni map poisoned".into()))?;
        guard.insert(pod_id.to_string(), net.clone());
        Ok(net)
    }

    /// Move an active Pod's CNI routing binding cleanly to `dst_host`, keeping its identical `wg_vip`!
    pub fn migrate_pod_network(
        &self,
        pod_id: &str,
        dst_host: HostId,
    ) -> FabricResult<CniPodNetwork> {
        let mut guard = self
            .allocations
            .lock()
            .map_err(|_| FabricError::InvalidState("cni map poisoned".into()))?;
        let net = guard
            .get_mut(pod_id)
            .ok_or_else(|| FabricError::NotFound(format!("CNI pod '{pod_id}' absent")))?;
        net.host_id = dst_host;
        Ok(net.clone())
    }
}

/// The source of an `emptyDir` in [`ContainerRuntime::attach_bind_mount`]: a new, empty directory on a file system of its own, which goes with the pod.
pub const EMPTY_DIR_SOURCE: &str = "separate-sb://emptydir";

/// Complete `1 Pod = 1 microVM` provisioner coordinating `ContainerRuntime`, `FabricCsiPlugin`,
/// `FabricCniPlugin`, `-EXDEV` separate-sb `emptyDir`, live ConfigMap/Secret swaps, and WAN migration.
#[derive(Debug)]
pub struct K8sPodMicroVmBridge<C: ContainerRuntime> {
    runtime: Arc<C>,
    csi: Arc<FabricCsiPlugin>,
    cni: Arc<FabricCniPlugin>,
}

impl<C: ContainerRuntime> K8sPodMicroVmBridge<C> {
    pub fn new(runtime: Arc<C>, csi: Arc<FabricCsiPlugin>, cni: Arc<FabricCniPlugin>) -> Self {
        Self { runtime, csi, cni }
    }

    /// Provision `1 Pod = 1 microVM` with `CSI` volume, isolated `CNI` `wg_vip`, and `-EXDEV` `emptyDir`.
    pub async fn create_pod(
        &self,
        pod_id: &str,
        image_ref: &str,
        pvc_replica_id: Option<&str>,
        host_id: HostId,
    ) -> FabricResult<(RuntimeHandle, CniPodNetwork, Option<CsiVolumeAttachment>)> {
        let artifact = self.runtime.resolve_oci(image_ref).await?;
        let handle = self.runtime.create_pod_microvm(pod_id, &artifact).await?;
        let net = self.cni.add_pod_network(pod_id, host_id)?;
        let vol = if let Some(rep) = pvc_replica_id {
            let published = self.csi.controller_publish_volume(rep, host_id)?;
            Some(self.csi.node_stage_and_publish(
                &published.volume_id,
                pod_id,
                "/var/lib/pod/data",
            )?)
        } else {
            None
        };
        self.runtime
            .attach_bind_mount(pod_id, EMPTY_DIR_SOURCE, "/emptydir")
            .await?;
        Ok((handle, net, vol))
    }

    /// Guard Pod `emptyDir` superblock isolation (`-EXDEV` on rename across `/emptydir` and `/`).
    pub fn check_emptydir_rename(src_path: &str, dst_path: &str) -> FabricResult<()> {
        let src_empty = src_path.starts_with("/emptydir");
        let dst_empty = dst_path.starts_with("/emptydir");
        if src_empty != dst_empty {
            return Err(FabricError::CrossDevice(format!(
                "-EXDEV: emptyDir separate-sb rename forbidden '{src_path}' -> '{dst_path}'"
            )));
        }
        Ok(())
    }

    /// Live ConfigMap / Secret swap inside the running `1 Pod = 1 microVM` without restart.
    pub async fn rotate_configmap_and_secrets(
        &self,
        pod_id: &str,
        data: BTreeMap<String, Vec<u8>>,
    ) -> FabricResult<()> {
        self.runtime.update_pod_secrets(pod_id, data).await
    }

    /// Migrate a running Pod microVM across WAN hosts while keeping identical `wg_vip` and CAS CSI volume.
    pub fn migrate_pod_wan(
        &self,
        pod_id: &str,
        volume_id: Option<&str>,
        dst_host: HostId,
    ) -> FabricResult<(CniPodNetwork, Option<CsiVolumeAttachment>)> {
        let net = self.cni.migrate_pod_network(pod_id, dst_host)?;
        let vol = match volume_id {
            Some(vid) => Some(self.csi.migrate_volume_wan(vid, dst_host)?),
            None => None,
        };
        Ok((net, vol))
    }
}
