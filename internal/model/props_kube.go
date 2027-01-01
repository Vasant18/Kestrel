package model

// Properties that only the Kubernetes collector sets.
const (
	// Workloads.
	PropKubeNamespace       = "k8s_namespace"            // string
	PropKubeReplicas        = "k8s_replicas"             // number, as the controller asks for
	PropKubeSystem          = "k8s_system"               // bool, a part of Kubernetes itself
	PropKubeWindows         = "k8s_windows"              // bool, runs on Windows
	PropKubeHostIPC         = "k8s_host_ipc"             // bool
	PropKubeHostPorts       = "k8s_host_ports"           // list, "tcp/8080"
	PropKubeHostPath        = "k8s_host_path"            // bool, mounts a directory of the node
	PropKubeSensitivePath   = "k8s_sensitive_host_path"  // bool, one that gives control over the node
	PropKubeLiteralSecret   = "k8s_literal_secret"       // bool, a credential is written into a variable
	PropKubeEscalation      = "k8s_privilege_escalation" // bool, a process can gain more rights than it started with
	PropKubeAddedCaps       = "k8s_added_capabilities"   // list
	PropKubeUnsafeCaps      = "k8s_unsafe_capabilities"  // bool, adds one that the baseline standard does not allow
	PropKubeDropsAllCaps    = "k8s_drops_all_capabilities"
	PropKubeNetRaw          = "k8s_net_raw"             // bool, can open raw sockets
	PropKubeNonRoot         = "k8s_run_as_non_root"     // bool, the pod refuses to start as root
	PropKubeSeccomp         = "k8s_seccomp"             // string, the weakest of its containers
	PropKubeAppArmorOff     = "k8s_apparmor_unconfined" // bool
	PropKubeSELinuxCustom   = "k8s_selinux_custom"      // bool, an SELinux label the baseline standard does not allow
	PropKubeProcUnmasked    = "k8s_proc_unmasked"       // bool
	PropKubeUnsafeSysctls   = "k8s_unsafe_sysctls"      // bool
	PropKubeHostProcess     = "k8s_host_process"        // bool, a Windows host process
	PropKubeProbeHost       = "k8s_probe_host"          // bool, a probe asks another host
	PropKubeReadOnlyRoot    = "k8s_read_only_root_fs"   // bool, in every container
	PropKubeCPULimit        = "k8s_cpu_limit"           // bool, in every container
	PropKubeMemoryLimit     = "k8s_memory_limit"        // bool, in every container
	PropKubeRequests        = "k8s_resource_requests"   // bool, CPU and memory in every container
	PropKubeLivenessProbe   = "k8s_liveness_probe"      // bool, in every long-running container
	PropKubeReadinessProbe  = "k8s_readiness_probe"     // bool
	PropKubeBatch           = "k8s_batch"               // bool, runs to completion
	PropKubeMutableTag      = "k8s_mutable_tag"         // bool, an image with no tag or with latest
	PropKubeUnpinned        = "k8s_unpinned_image"      // bool, an image named without a digest
	PropKubeSecretEnv       = "k8s_secret_env"          // bool, a Secret is handed over in variables
	PropKubeServiceAccount  = "k8s_service_account"     // string
	PropKubeDefaultAccount  = "k8s_default_account"     // bool
	PropKubeTokenMounted    = "k8s_token_mounted"       // bool
	PropKubePodSecurity     = "k8s_pod_security"        // string, the strictest standard it meets
	PropKubeEnforcedLevel   = "k8s_enforced_level"      // string, what a namespace enforces, "none" when nothing
	PropKubeNamespacePolicy = "k8s_default_deny"        // bool, a policy covers every pod of the namespace
	PropKubeWorkloads       = "k8s_workloads"           // number

	// Identities.
	PropKubeWildcard     = "k8s_wildcard"      // bool, a rule with * for every verb and resource
	PropKubeReadsSecrets = "k8s_reads_secrets" // bool
	PropKubeCreatesPods  = "k8s_creates_pods"  // bool
	PropKubeNodesProxy   = "k8s_nodes_proxy"   // bool
	PropKubeClusterAdmin = "k8s_cluster_admin" // bool, bound to the role cluster-admin
	PropKubeGrants       = "k8s_granted"       // bool, has rights beyond what every caller has
	PropKubeBindings     = "k8s_bindings"      // list, "ClusterRoleBinding/name"
	PropKubeUsedBy       = "k8s_used_by"       // number, workloads that run as it

	// Stores of secrets and clusters.
	PropKubeSecretNames = "k8s_secret_names" // list, only with secret names
	PropKubeVersion     = "k8s_version"      // string
	PropKubeAdmission   = "k8s_admission"    // bool, something can refuse a pod

	// Ingresses, gateways and services of type LoadBalancer.
	PropKubeSourceRanges = "k8s_source_ranges" // bool, a load balancer lets only listed addresses in
	PropKubeTLS          = "k8s_tls"           // bool, an ingress or every listener of a gateway has a certificate
)

var _ = register(map[string]Kind{
	PropKubeNamespace: KindString, PropKubeReplicas: KindNumber, PropKubeSystem: KindBool,
	PropKubeWindows: KindBool, PropKubeHostIPC: KindBool, PropKubeHostPorts: KindList,
	PropKubeHostPath: KindBool, PropKubeSensitivePath: KindBool, PropKubeLiteralSecret: KindBool, PropKubeEscalation: KindBool, PropKubeAddedCaps: KindList,
	PropKubeUnsafeCaps: KindBool, PropKubeDropsAllCaps: KindBool, PropKubeNetRaw: KindBool,
	PropKubeNonRoot: KindBool, PropKubeSeccomp: KindString, PropKubeAppArmorOff: KindBool,
	PropKubeSELinuxCustom: KindBool, PropKubeProcUnmasked: KindBool, PropKubeUnsafeSysctls: KindBool,
	PropKubeHostProcess: KindBool, PropKubeProbeHost: KindBool, PropKubeReadOnlyRoot: KindBool,
	PropKubeCPULimit: KindBool, PropKubeMemoryLimit: KindBool, PropKubeRequests: KindBool,
	PropKubeLivenessProbe: KindBool, PropKubeReadinessProbe: KindBool, PropKubeBatch: KindBool,
	PropKubeMutableTag: KindBool, PropKubeUnpinned: KindBool, PropKubeSecretEnv: KindBool,
	PropKubeServiceAccount: KindString, PropKubeDefaultAccount: KindBool, PropKubeTokenMounted: KindBool,
	PropKubePodSecurity: KindString, PropKubeEnforcedLevel: KindString, PropKubeNamespacePolicy: KindBool,
	PropKubeWorkloads: KindNumber,

	PropKubeWildcard: KindBool, PropKubeReadsSecrets: KindBool, PropKubeCreatesPods: KindBool,
	PropKubeNodesProxy: KindBool, PropKubeClusterAdmin: KindBool,
	PropKubeGrants: KindBool, PropKubeBindings: KindList, PropKubeUsedBy: KindNumber,

	PropKubeSecretNames: KindList, PropKubeVersion: KindString, PropKubeAdmission: KindBool,
	PropKubeSourceRanges: KindBool, PropKubeTLS: KindBool,
})
