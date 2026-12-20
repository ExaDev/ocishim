//! Pure-Rust Kubernetes DaemonSet, Helm Chart, CSI Driver, RuntimeClass, and CNI 1.0 manifest
//! generators for bidirectional Fabric-on-K8s and K8s-on-Fabric (`1 Pod = 1 microVM`) deployments.

use std::collections::BTreeMap;

/// Emit a validated Kubernetes `DaemonSet` + `RuntimeClass` manifest for Fabric-on-K8s nodes.
pub fn render_fabric_daemonset_yaml(cluster_name: &str, image_ref: &str) -> String {
    format!(
        r#"apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: fabric-node
  namespace: fabric-system
  labels:
    app.kubernetes.io/name: fabric-node
    fabric.exadev.dev/cluster: "{cluster_name}"
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: fabric-node
  template:
    metadata:
      labels:
        app.kubernetes.io/name: fabric-node
    spec:
      hostNetwork: true
      containers:
        - name: fabricd
          image: "{image_ref}"
          env:
            - name: FABRIC_K8S_CLUSTER
              value: "{cluster_name}"
            - name: FABRIC_K8S_NODE_NAME
              valueFrom:
                fieldRef:
                  fieldPath: spec.nodeName
            - name: FABRIC_OTEL_ATTR_MAP
              value: "k8s.cluster.name=fabric.cluster_id,k8s.node.name=fabric.host_name,k8s.namespace.name=fabric.tenant_id,k8s.pod.name=fabric.workload_id"
          lifecycle:
            preStop:
              exec:
                command: ["fabric", "drain", "--borrow"]
          volumeMounts:
            - name: tpm-rm0
              mountPath: /dev/tpmrm0
            - name: run-fabric
              mountPath: /run/fabric
      volumes:
        - name: tpm-rm0
          hostPath:
            path: /dev/tpmrm0
        - name: run-fabric
          hostPath:
            path: /run/fabric
---
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: fabric-microvm
handler: fabric-v2
"#
    )
}

/// Emit a Kubernetes `CSIDriver` manifest for `fabric-csi` (`vol/k8s/<replica_id>`).
pub fn render_csi_driver_yaml() -> String {
    r#"apiVersion: storage.k8s.io/v1
kind: CSIDriver
metadata:
  name: csi.fabric.exadev.dev
spec:
  attachRequired: true
  podInfoOnMount: true
  fsGroupPolicy: File
  volumeLifecycleModes:
    - Persistent
    - Ephemeral
"#
    .to_string()
}

/// Emit a complete pure-Rust generated Helm chart file map (`Chart.yaml`, `values.yaml`, templates).
pub fn render_helm_chart(
    cluster_name: &str,
    chart_version: &str,
    image_ref: &str,
) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    files.insert(
        "Chart.yaml".into(),
        format!(
            "apiVersion: v2\nname: fabric-k8s\ndescription: Bidirectional Fabric-on-K8s and 1-Pod-1-microVM chart\ntype: application\nversion: {chart_version}\nappVersion: \"{chart_version}\"\n"
        ),
    );
    files.insert(
        "values.yaml".into(),
        format!(
            "clusterName: \"{cluster_name}\"\nimage:\n  repository: \"{image_ref}\"\nruntimeClass:\n  name: fabric-microvm\n  handler: fabric-v2\ncsi:\n  driverName: csi.fabric.exadev.dev\ncni:\n  loopbackScope: Isolated\n"
        ),
    );
    files.insert(
        "templates/daemonset.yaml".into(),
        render_fabric_daemonset_yaml(cluster_name, image_ref),
    );
    files.insert("templates/csi-driver.yaml".into(), render_csi_driver_yaml());
    files
}

/// Emit a CNI 1.0 `.conflist` JSON configuration for `fabric-cni`.
pub fn render_cni_conflist_json(fabric_id_hex: &str) -> String {
    serde_json::json!({
        "cniVersion": "1.0.0",
        "name": "fabric-mesh",
        "plugins": [
            {
                "type": "fabric-cni",
                "fabricId": fabric_id_hex,
                "loopbackScope": "Isolated",
                "l4CrossHostOffload": false
            }
        ]
    })
    .to_string()
}
