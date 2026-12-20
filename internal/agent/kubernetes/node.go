package kubernetes

import (
	"context"
	"fmt"
	"time"

	"github.com/acll19/netledger/internal/kubernetes"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type NodeInfo struct {
	Region string
	Zone   string
}

func GetNodeInfo(nodeName string) (NodeInfo, error) {
	clientset, err := kubernetes.GetKubernetesClient()
	if err != nil {
		return NodeInfo{}, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	node, err := clientset.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		return NodeInfo{}, fmt.Errorf("get Kubernetes node %q: %w", nodeName, err)
	}

	info := NodeInfo{
		Region: node.Labels["topology.kubernetes.io/region"],
		Zone:   node.Labels["topology.kubernetes.io/zone"],
	}
	if info.Zone == "" {
		info.Zone = "unknown"
	}
	return info, nil
}
