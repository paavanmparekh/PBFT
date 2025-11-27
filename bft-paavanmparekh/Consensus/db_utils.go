package Consensus

import (
	"fmt"
	"net/rpc"

	"github.com/F25-CSE535/bft-paavanmparekh/Configurations"
)

// QueryAccountBalance queries the balance of an account from a specific node
func QueryAccountBalance(nodeId int, account string) {
	configs := Configurations.DefaultConfigs()
	var nodeConfig Configurations.NodeConfig
	
	for _, cfg := range configs {
		if cfg.NodeId == nodeId {
			nodeConfig = cfg
			break
		}
	}
	
	addr := fmt.Sprintf("127.0.0.1:%d", nodeConfig.Port)
	client, err := rpc.Dial("tcp", addr)
	if err != nil {
		fmt.Printf("Failed to connect to node %d: %v\n", nodeId, err)
		return
	}
	defer client.Close()
	
	var balance int
	err = client.Call("NodeService.GetAccountBalance", account, &balance)
	if err != nil {
		fmt.Printf("Failed to get balance for %s from node %d: %v\n", account, nodeId, err)
		return
	}
	
	fmt.Printf("Node %d: Account %s has balance %d\n", nodeId, account, balance)
}

// QueryAllAccountBalances queries balances of all accounts from a specific node
func QueryAllAccountBalances(nodeId int) {
	accounts := []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"}
	fmt.Printf("=== Account Balances from Node %d ===\n", nodeId)
	for _, account := range accounts {
		QueryAccountBalance(nodeId, account)
	}
	fmt.Println()
}

// QueryAllNodesBalances queries balances from all nodes for comparison
func QueryAllNodesBalances() {
	configs := Configurations.DefaultConfigs()
	accounts := []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"}
	
	fmt.Println("=== Account Balances Across All Nodes ===")
	for _, account := range accounts {
		fmt.Printf("Account %s:\n", account)
		for _, cfg := range configs {
			QueryAccountBalance(cfg.NodeId, account)
		}
		fmt.Println()
	}
}