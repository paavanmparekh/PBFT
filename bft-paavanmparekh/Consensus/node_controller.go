package Consensus

import (
	"fmt"
	"net/rpc"

	"github.com/F25-CSE535/bft-paavanmparekh/Configurations"
)

// SetLiveNodesInCluster sets the live status for all nodes in the cluster
func SetLiveNodesInCluster(liveNodes []int) {
	configs := Configurations.DefaultConfigs()

	for _, cfg := range configs {
		isLive := false
		for _, liveNodeId := range liveNodes {
			if cfg.NodeId == liveNodeId {
				isLive = true
				break
			}
		}

		// Connect to the node and set its live status
		addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
		client, err := rpc.Dial("tcp", addr)
		if err != nil {
			fmt.Printf("Failed to connect to node %d at %s: %v\n", cfg.NodeId, addr, err)
			continue
		}

		var reply string
		err = client.Call("NodeService.SetLiveStatusRPC", isLive, &reply)
		if err != nil {
			fmt.Printf("Failed to set live status for node %d: %v\n", cfg.NodeId, err)
		}

		client.Close()
	}
}

// SetByzantineNodesInCluster sets the byzantine status for all nodes in the cluster
func SetByzantineNodesInCluster(byzantineNodes []int) {
	configs := Configurations.DefaultConfigs()

	for _, cfg := range configs {
		isByzantine := false
		for _, byzantineNodeId := range byzantineNodes {
			if cfg.NodeId == byzantineNodeId {
				isByzantine = true
				break
			}
		}

		// Connect to the node and set its byzantine status
		addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
		client, err := rpc.Dial("tcp", addr)
		if err != nil {
			fmt.Printf("Failed to connect to node %d at %s: %v\n", cfg.NodeId, addr, err)
			continue
		}

		var reply string
		err = client.Call("NodeService.SetByzantineStatusRPC", isByzantine, &reply)
		if err != nil {
			fmt.Printf("Failed to set byzantine status for node %d: %v\n", cfg.NodeId, err)
		}

		client.Close()
	}
}
