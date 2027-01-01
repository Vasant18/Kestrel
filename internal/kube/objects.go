package kube

import "encoding/json"

// The parts of Kubernetes objects that are read. A field that is not named here
// is dropped while parsing, which is what keeps managedFields and the copy of an
// object that kubectl leaves in an annotation out of memory.

// meta is the metadata of an object.
type meta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	UID         string            `json:"uid"`
	Labels      map[string]string `json:"labels"`
	Annotations annotations       `json:"annotations"`
	Owners      []owner           `json:"ownerReferences"`
	Created     string            `json:"creationTimestamp"`
}

type owner struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Controller *bool  `json:"controller"`
}

// The annotations that are read. Every other one is dropped: any of them may
// hold a copy of a secret.
var keptAnnotations = map[string]bool{
	// Cloud identities of service accounts.
	"eks.amazonaws.com/role-arn":        true,
	"azure.workload.identity/client-id": true,
	"iam.gke.io/gcp-service-account":    true,
	// Whether a load balancer faces the internet.
	"service.beta.kubernetes.io/aws-load-balancer-internal":   true,
	"service.beta.kubernetes.io/aws-load-balancer-scheme":     true,
	"service.beta.kubernetes.io/azure-load-balancer-internal": true,
	"networking.gke.io/load-balancer-type":                    true,
	"cloud.google.com/load-balancer-type":                     true,
	"alb.ingress.kubernetes.io/scheme":                        true,
	"kubernetes.io/ingress.class":                             true,
}

// appArmorAnnotation set the AppArmor profile of one container before there was
// a field for it.
const appArmorAnnotation = "container.apparmor.security.beta.kubernetes.io/"

const maxAnnotation = 2048

type annotations map[string]string

func (a *annotations) UnmarshalJSON(data []byte) error {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	for name, raw := range all {
		if !keptAnnotations[name] && !(len(name) > len(appArmorAnnotation) && name[:len(appArmorAnnotation)] == appArmorAnnotation) {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || len(value) > maxAnnotation {
			continue
		}
		if *a == nil {
			*a = annotations{}
		}
		(*a)[name] = value
	}
	return nil
}

type object struct {
	Metadata meta `json:"metadata"`
}

type namespace = object

type serviceAccount struct {
	Metadata  meta  `json:"metadata"`
	Automount *bool `json:"automountServiceAccountToken"`
}

type podTemplate struct {
	Metadata meta    `json:"metadata"`
	Spec     podSpec `json:"spec"`
}

type pod struct {
	Metadata meta      `json:"metadata"`
	Spec     podSpec   `json:"spec"`
	Status   podStatus `json:"status"`
}

type podStatus struct {
	Phase     string            `json:"phase"`
	Regular   []containerStatus `json:"containerStatuses"`
	Init      []containerStatus `json:"initContainerStatuses"`
	Ephemeral []containerStatus `json:"ephemeralContainerStatuses"`
}

type containerStatus struct {
	Name        string `json:"name"`
	Image       string `json:"image"`
	ImageID     string `json:"imageID"`
	ContainerID string `json:"containerID"`
}

type podSpec struct {
	HostNetwork bool        `json:"hostNetwork"`
	HostPID     bool        `json:"hostPID"`
	HostIPC     bool        `json:"hostIPC"`
	Containers  []container `json:"containers"`
	Init        []container `json:"initContainers"`
	Ephemeral   []container `json:"ephemeralContainers"`
	Volumes     []volume    `json:"volumes"`
	NodeName    string      `json:"nodeName"`
	Account     string      `json:"serviceAccountName"`
	Automount   *bool       `json:"automountServiceAccountToken"`
	Security    *security   `json:"securityContext"`
	OS          *struct {
		Name string `json:"name"`
	} `json:"os"`
	NodeSelector map[string]string `json:"nodeSelector"`
}

type container struct {
	Name    string `json:"name"`
	Image   string `json:"image"`
	Env     []env  `json:"env"`
	EnvFrom []struct {
		Secret *struct{} `json:"secretRef"`
	} `json:"envFrom"`
	Ports     []port    `json:"ports"`
	Security  *security `json:"securityContext"`
	Mounts    []mount   `json:"volumeMounts"`
	Resources struct {
		Limits   map[string]json.RawMessage `json:"limits"`
		Requests map[string]json.RawMessage `json:"requests"`
	} `json:"resources"`
	Liveness  *probe `json:"livenessProbe"`
	Readiness *probe `json:"readinessProbe"`
	Startup   *probe `json:"startupProbe"`
	Lifecycle *struct {
		PostStart *probe `json:"postStart"`
		PreStop   *probe `json:"preStop"`
	} `json:"lifecycle"`
	RestartPolicy string `json:"restartPolicy"` // "Always" for a sidecar among the init containers
}

type env struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	From  *struct {
		Secret *struct{} `json:"secretKeyRef"`
	} `json:"valueFrom"`
}

type port struct {
	Name      string `json:"name"`
	Container int    `json:"containerPort"`
	Host      int    `json:"hostPort"`
	Protocol  string `json:"protocol"`
}

type mount struct {
	Name     string `json:"name"`
	Path     string `json:"mountPath"`
	SubPath  string `json:"subPath"`
	ReadOnly bool   `json:"readOnly"`
}

type probe struct {
	HTTP *httpGet   `json:"httpGet"`
	TCP  *tcpSocket `json:"tcpSocket"`
}

type httpGet struct {
	Host string `json:"host"`
}

type tcpSocket struct {
	Host string `json:"host"`
}

// security holds the fields of both the pod's and a container's security context.
type security struct {
	Privileged   *bool  `json:"privileged"`
	RunAsUser    *int64 `json:"runAsUser"`
	RunAsNonRoot *bool  `json:"runAsNonRoot"`
	Escalation   *bool  `json:"allowPrivilegeEscalation"`
	ReadOnlyRoot *bool  `json:"readOnlyRootFilesystem"`
	Capabilities *struct {
		Add  []string `json:"add"`
		Drop []string `json:"drop"`
	} `json:"capabilities"`
	Seccomp  *profile `json:"seccompProfile"`
	AppArmor *profile `json:"appArmorProfile"`
	SELinux  *struct {
		Type string `json:"type"`
		User string `json:"user"`
		Role string `json:"role"`
	} `json:"seLinuxOptions"`
	ProcMount *string `json:"procMount"`
	Windows   *struct {
		HostProcess *bool `json:"hostProcess"`
	} `json:"windowsOptions"`
	Sysctls []struct {
		Name string `json:"name"`
	} `json:"sysctls"`
}

type profile struct {
	Type string `json:"type"`
}

// volume is one volume of a pod. sources holds the names of the kinds it sets.
type volume struct {
	Name      string
	HostPath  string // set for a hostPath volume
	Claim     string
	sources   []string
	apiToken  bool     // hands over a token for the API server
	audiences []string // of the other service account tokens it hands over
}

func (v *volume) UnmarshalJSON(data []byte) error {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return err
	}
	var parts struct {
		Name     string `json:"name"`
		HostPath *struct {
			Path string `json:"path"`
		} `json:"hostPath"`
		Claim *struct {
			Name string `json:"claimName"`
		} `json:"persistentVolumeClaim"`
		Projected *struct {
			Sources []struct {
				Token *struct {
					Audience string `json:"audience"`
				} `json:"serviceAccountToken"`
			} `json:"sources"`
		} `json:"projected"`
	}
	if err := json.Unmarshal(data, &parts); err != nil {
		return err
	}
	v.Name = parts.Name
	for name := range keys {
		if name != "name" {
			v.sources = append(v.sources, name)
		}
	}
	if parts.HostPath != nil {
		v.HostPath = parts.HostPath.Path
	}
	if parts.Claim != nil {
		v.Claim = parts.Claim.Name
	}
	if parts.Projected != nil {
		for _, s := range parts.Projected.Sources {
			switch {
			case s.Token == nil:
			case s.Token.Audience == "":
				v.apiToken = true
			default:
				// A token for someone else than the API server is for a cloud.
				v.audiences = append(v.audiences, s.Token.Audience)
			}
		}
	}
	return nil
}

// controller is a Deployment, StatefulSet, DaemonSet, ReplicaSet or Job.
type controller struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Replicas *int        `json:"replicas"`
		Template podTemplate `json:"template"`
	} `json:"spec"`
}

type cronJob struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Job struct {
			Spec struct {
				Template podTemplate `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}

type node struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		ProviderID string `json:"providerID"`
	} `json:"spec"`
	Status struct {
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
		Info struct {
			OS      string `json:"osImage"`
			Runtime string `json:"containerRuntimeVersion"`
			Kubelet string `json:"kubeletVersion"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

type service struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Type         string            `json:"type"`
		Selector     map[string]string `json:"selector"`
		Ports        []servicePort     `json:"ports"`
		ExternalIPs  []string          `json:"externalIPs"`
		SourceRanges []string          `json:"loadBalancerSourceRanges"`
		Class        *string           `json:"loadBalancerClass"`
	} `json:"spec"`
	Status struct {
		LoadBalancer loadBalancerStatus `json:"loadBalancer"`
	} `json:"status"`
}

type servicePort struct {
	Port     int    `json:"port"`
	NodePort int    `json:"nodePort"`
	Protocol string `json:"protocol"`
}

type loadBalancerStatus struct {
	Ingress []struct {
		IP       string `json:"ip"`
		Hostname string `json:"hostname"`
	} `json:"ingress"`
}

type backend struct {
	Service *struct {
		Name string `json:"name"`
	} `json:"service"`
}

type ingress struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Class   *string  `json:"ingressClassName"`
		Default *backend `json:"defaultBackend"`
		TLS     []struct {
			Hosts []string `json:"hosts"`
		} `json:"tls"`
		Rules []struct {
			Host string `json:"host"`
			HTTP *struct {
				Paths []struct {
					Backend backend `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
	Status struct {
		LoadBalancer loadBalancerStatus `json:"loadBalancer"`
	} `json:"status"`
}

type gateway struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Class     string `json:"gatewayClassName"`
		Listeners []struct {
			Name     string `json:"name"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Allowed  *struct {
				Namespaces *struct {
					From string `json:"from"`
				} `json:"namespaces"`
			} `json:"allowedRoutes"`
		} `json:"listeners"`
	} `json:"spec"`
	Status struct {
		Addresses []struct {
			Value string `json:"value"`
		} `json:"addresses"`
	} `json:"status"`
}

type reference struct {
	Group     *string `json:"group"`
	Kind      *string `json:"kind"`
	Namespace *string `json:"namespace"`
	Name      string  `json:"name"`
}

type route struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Parents []reference `json:"parentRefs"`
		Rules   []struct {
			Backends []reference `json:"backendRefs"`
		} `json:"rules"`
	} `json:"spec"`
}

type referenceGrant struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		From []struct {
			Group     string `json:"group"`
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
		} `json:"from"`
		To []struct {
			Group string  `json:"group"`
			Kind  string  `json:"kind"`
			Name  *string `json:"name"`
		} `json:"to"`
	} `json:"spec"`
}

type labelSelector struct {
	Labels      map[string]string `json:"matchLabels"`
	Expressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values"`
	} `json:"matchExpressions"`
}

type networkPolicy struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Selector labelSelector     `json:"podSelector"`
		Types    []string          `json:"policyTypes"`
		Ingress  []json.RawMessage `json:"ingress"`
	} `json:"spec"`
}

type endpointSlice struct {
	Metadata  meta `json:"metadata"`
	Endpoints []struct {
		Target *struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"targetRef"`
	} `json:"endpoints"`
}

type persistentVolume struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		HostPath *struct {
			Path string `json:"path"`
		} `json:"hostPath"`
		Local *struct {
			Path string `json:"path"`
		} `json:"local"`
		Claim *struct {
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
		} `json:"claimRef"`
	} `json:"spec"`
}

// admissionRule says which requests something is asked about.
type admissionRule struct {
	Groups     []string `json:"apiGroups"`
	Versions   []string `json:"apiVersions"`
	Operations []string `json:"operations"`
	Resources  []string `json:"resources"`
}

type webhookConfiguration struct {
	Metadata meta `json:"metadata"`
	Webhooks []struct {
		Rules []admissionRule `json:"rules"`
	} `json:"webhooks"`
}

type admissionPolicy struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Match struct {
			Rules []admissionRule `json:"resourceRules"`
		} `json:"matchConstraints"`
	} `json:"spec"`
}

type admissionBinding struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Policy  string   `json:"policyName"`
		Actions []string `json:"validationActions"`
	} `json:"spec"`
}
