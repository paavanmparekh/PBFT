package main

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"log"
	"net"
	"net/rpc"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/F25-CSE535/bft-paavanmparekh/Configurations"
	"github.com/F25-CSE535/bft-paavanmparekh/Consensus"
)

var (
	skipToNext        = make(chan bool, 1)
	currentSetRunning = false
	setMutex          sync.Mutex
)

type FlattenedRow struct {
	SetNumber   int
	Transaction string
	Live        []string
	Byzantine   []string
	Attack      string
}

type TransactionSet struct {
	SetNumber    int
	Transactions []Configurations.Transaction
	Live         []string
	Byzantine    []string
	Attacks      []string
}

type ClientState struct {
	Timestamp     int
	CurrentLeader int
	ClientTimeout time.Duration
	Replies       map[string][]Configurations.Reply
	RetryCount    int
	MaxRetries    int
}

type dispatcher struct {
	mu           sync.Mutex
	m            map[string]chan Configurations.Reply
	clientStates map[string]*ClientState
}

func newDispatcher() *dispatcher {
	return &dispatcher{
		m:            make(map[string]chan Configurations.Reply),
		clientStates: make(map[string]*ClientState),
	}
}

func (d *dispatcher) get(sender string) (chan Configurations.Reply, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	ch, ok := d.m[sender]
	if !ok {
		ch = make(chan Configurations.Reply, 10)
		d.m[sender] = ch
		return ch, true
	}
	return ch, false
}

type ClientService struct {
	disp *dispatcher
}

func (c *ClientService) Reply(r Configurations.Reply, ack *string) error {
	c.disp.mu.Lock()
	if clientState, exists := c.disp.clientStates[r.Txn.Sender]; exists {
		key := fmt.Sprintf("%s_%s_%d_%d", r.Txn.Sender, r.Txn.Receiver, r.Txn.Amount, r.Timestamp)
		clientState.Replies[key] = append(clientState.Replies[key], r)
	}
	c.disp.mu.Unlock()

	ch, _ := c.disp.get(r.Txn.Sender)
	select {
	case ch <- r:
	default:

	}
	*ack = "ok"
	return nil
}

func ValidateReply(reply Configurations.Reply, expectedTxn Configurations.Transaction) bool {
	nodePubKeys, _, _, err := Configurations.LoadKeys("../../Configurations/keys", 0)
	if err != nil {
		return false
	}
	pubKey, ok := nodePubKeys[reply.NodeId]
	if !ok {
		return false
	}

	replyBytes := Configurations.CreateReplyMessageBytes(reply)

	if !Configurations.VerifyBLSSignature(reply.BLSSignature, replyBytes, pubKey) {
		return false
	}

	if reply.Txn.Sender != expectedTxn.Sender ||
		reply.Txn.Receiver != expectedTxn.Receiver ||
		reply.Txn.Amount != expectedTxn.Amount {
		return false
	}

	return true
}

func parseNodeList(nodeStr string) []string {
	if nodeStr == "" {
		return []string{}
	}
	nodeStr = strings.Trim(nodeStr, "[]")
	nodes := strings.Split(nodeStr, ",")
	for i, node := range nodes {
		nodes[i] = strings.TrimSpace(node)
	}
	return nodes
}

func parseTransaction(txnStr string) Configurations.Transaction {
	txnStr = strings.Trim(txnStr, "()")
	parts := strings.Split(txnStr, ",")

	if len(parts) == 1 {
		return Configurations.Transaction{
			Sender:   strings.TrimSpace(parts[0]),
			Receiver: "",
			Amount:   0,
		}
	} else if len(parts) == 3 {
		amount, _ := strconv.Atoi(strings.TrimSpace(parts[2]))
		return Configurations.Transaction{
			Sender:   strings.TrimSpace(parts[0]),
			Receiver: strings.TrimSpace(parts[1]),
			Amount:   amount,
		}
	}
	return Configurations.Transaction{}
}

func parseAttacks(attackStr string) []string {
	if attackStr == "" {
		return []string{}
	}
	attackStr = strings.Trim(attackStr, "[]")
	attacks := strings.Split(attackStr, ";")
	for i, attack := range attacks {
		attacks[i] = strings.TrimSpace(attack)
	}
	return attacks
}

func applyAttacks(attacks []string, byzantineNodes []string) {
	if len(attacks) == 0 || len(byzantineNodes) == 0 {
		return
	}
	cfg := Configurations.AttackConfig{}
	for _, a := range attacks {
		a = strings.ToLower(strings.TrimSpace(a))
		a = strings.TrimPrefix(a, "[")
		a = strings.TrimSuffix(a, "]")
		if a == "sign" {
			cfg.Sign = true
		} else if a == "crash" {
			cfg.Crash = true
		} else if a == "time" {
			cfg.TimeDelayMs = 500 / 32
		} else if strings.HasPrefix(a, "dark(") && strings.HasSuffix(a, ")") {
			inner := strings.TrimSuffix(strings.TrimPrefix(a, "dark("), ")")
			if inner != "" {
				parts := strings.Split(inner, ",")
				for _, p := range parts {
					p = strings.TrimSpace(p)
					p = strings.TrimPrefix(p, "n")
					if id, err := strconv.Atoi(p); err == nil {
						cfg.DarkTargets = append(cfg.DarkTargets, id)
					}
				}
			}
		} else if strings.HasPrefix(a, "equivocation(") && strings.HasSuffix(a, ")") {
			inner := strings.TrimSuffix(strings.TrimPrefix(a, "equivocation("), ")")
			if inner != "" {
				parts := strings.Split(inner, ",")
				for _, p := range parts {
					p = strings.TrimSpace(p)
					p = strings.TrimPrefix(p, "n")
					if id, err := strconv.Atoi(p); err == nil {
						cfg.EquivocationTargets = append(cfg.EquivocationTargets, id)
					}
				}
			}
		}
	}
	for _, nodeStr := range byzantineNodes {
		nodeStr = strings.TrimPrefix(strings.TrimSpace(nodeStr), "n")
		nodeId, err := strconv.Atoi(nodeStr)
		if err != nil {
			continue
		}
		addr := fmt.Sprintf("127.0.0.1:%d", 8000+nodeId)
		client, err := rpc.Dial("tcp", addr)
		if err != nil {
			continue
		}
		var reply string
		client.Call("NodeService.SetAttackConfigRPC", cfg, &reply)
		client.Close()
	}
}

func flattenCSV(filename string) ([]FlattenedRow, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	reader := csv.NewReader(file)
	records, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}

	var flattened []FlattenedRow
	var currentSet int
	var currentLive []string
	var currentByzantine []string
	var currentAttack string

	for i := 1; i < len(records); i++ {
		record := records[i]
		if len(record) < 5 {
			continue
		}

		if record[0] != "" {
			setNum, err := strconv.Atoi(record[0])
			if err != nil {
				continue
			}
			currentSet = setNum
		}

		if record[2] != "" {
			currentLive = parseNodeList(record[2])
		}

		if record[3] != "" {
			currentByzantine = parseNodeList(record[3])
		}

		if record[4] != "" {
			currentAttack = record[4]
		}

		if record[1] != "" {
			flattened = append(flattened, FlattenedRow{
				SetNumber:   currentSet,
				Transaction: record[1],
				Live:        currentLive,
				Byzantine:   currentByzantine,
				Attack:      currentAttack,
			})
		}
	}

	return flattened, nil
}

func organizeTransactionSets(flattened []FlattenedRow) map[int]TransactionSet {
	sets := make(map[int]TransactionSet)

	for _, row := range flattened {
		parsedTxn := parseTransaction(row.Transaction)
		attacks := parseAttacks(row.Attack)

		if set, exists := sets[row.SetNumber]; exists {
			set.Transactions = append(set.Transactions, parsedTxn)
			sets[row.SetNumber] = set
		} else {
			sets[row.SetNumber] = TransactionSet{
				SetNumber:    row.SetNumber,
				Transactions: []Configurations.Transaction{parsedTxn},
				Live:         row.Live,
				Byzantine:    row.Byzantine,
				Attacks:      attacks,
			}
		}
	}
	return sets
}

func organizeByClient(transactions []Configurations.Transaction) map[string][]Configurations.Transaction {
	clientTxns := make(map[string][]Configurations.Transaction)
	for _, txn := range transactions {
		clientTxns[txn.Sender] = append(clientTxns[txn.Sender], txn)
	}
	return clientTxns
}

func isReadOnlyTransaction(txn Configurations.Transaction) bool {
	return txn.Receiver == "" && txn.Amount == 0
}

func sendReadOnlyRequestFastPath(clientID string, txn Configurations.Transaction, clientState *ClientState, disp *dispatcher) bool {
	request := Configurations.Request{
		Txn: Configurations.Transaction{
			Sender:   txn.Sender,
			Receiver: txn.Receiver,
			Amount:   txn.Amount,
		},
		Timestamp: clientState.Timestamp,
		ReplyAddr: "127.0.0.1:9000",
	}

	privKey, _, err := Configurations.LoadClientPrivateKey("../../Configurations/keys", clientID)
	if err != nil {
		return false
	}
	signature, err := Configurations.SignRequest(request, privKey)
	if err != nil {
		return false
	}
	request.Signature = signature
	for nodeId := 1; nodeId <= 7; nodeId++ {
		go func(nId int) {
			nodeAddr := fmt.Sprintf("127.0.0.1:%d", 8000+nId)
			client, err := rpc.Dial("tcp", nodeAddr)
			if err != nil {
				return
			}
			defer client.Close()

			var ack Configurations.Reply
			client.Call("NodeService.ClientRequest", request, &ack)
		}(nodeId)
	}

	return waitForReadOnlyReplies(clientID, clientState, disp, request.Txn)
}

func sendReadOnlyRequestSlowPath(clientID string, txn Configurations.Transaction, clientState *ClientState) bool {
	request := Configurations.Request{
		Txn: Configurations.Transaction{
			Sender:   txn.Sender,
			Receiver: txn.Receiver,
			Amount:   txn.Amount,
		},
		Timestamp: clientState.Timestamp,
		ReplyAddr: "127.0.0.1:9000",
	}

	privKey, _, err := Configurations.LoadClientPrivateKey("../../Configurations/keys", clientID)
	if err != nil {
		return false
	}
	signature, err := Configurations.SignRequest(request, privKey)
	if err != nil {
		return false
	}
	request.Signature = signature

	leaderAddr := fmt.Sprintf("127.0.0.1:%d", 8000+clientState.CurrentLeader)
	client, err := rpc.Dial("tcp", leaderAddr)
	if err != nil {
		fmt.Printf("[Client %s] Failed to dial leader %d: %v\n", clientID, clientState.CurrentLeader, err)
		return false
	}
	defer client.Close()

	var ack Configurations.Reply
	err = client.Call("NodeService.ClientRequest", request, &ack)
	if err != nil {
		fmt.Printf("[Client %s] RPC error: %v\n", clientID, err)
		return false
	}

	return true
}

func sendTransaction(clientID string, txn Configurations.Transaction, clientState *ClientState) bool {
	request := Configurations.Request{
		Txn: Configurations.Transaction{
			Sender:   txn.Sender,
			Receiver: txn.Receiver,
			Amount:   txn.Amount,
		},
		Timestamp: clientState.Timestamp,
		ReplyAddr: "127.0.0.1:9000",
	}

	privKey, _, err := Configurations.LoadClientPrivateKey("../../Configurations/keys", clientID)
	if err != nil {
		return false
	}
	signature, err := Configurations.SignRequest(request, privKey)
	if err != nil {
		return false
	}
	request.Signature = signature

	leaderAddr := fmt.Sprintf("127.0.0.1:%d", 8000+clientState.CurrentLeader)
	client, err := rpc.Dial("tcp", leaderAddr)
	if err != nil {
		return false
	}
	defer client.Close()

	var ack Configurations.Reply
	err = client.Call("NodeService.ClientRequest", request, &ack)
	if err != nil {
		return false
	}

	return true
}

func waitForReadOnlyReplies(clientID string, clientState *ClientState, disp *dispatcher, expectedTxn Configurations.Transaction) bool {
	ch, _ := disp.get(clientID)
	replyCount := 0
	balanceReplies := make(map[int][]Configurations.Reply)
	fastPathTimeout := 25 * time.Second

	for {
		select {
		case r := <-ch:
			replyCount++

			if ValidateReply(r, expectedTxn) {
				balanceReplies[r.Balance] = append(balanceReplies[r.Balance], r)

				for balance, matchingReplies := range balanceReplies {
					if len(matchingReplies) >= 5 {
						ids := make([]int, 0, len(matchingReplies))
						for _, mr := range matchingReplies {
							ids = append(ids, mr.NodeId)
						}
						fmt.Printf("[Client %s] Read-only OK: balance=%d view=%d from nodes=%v ts=%d\n", clientID, balance, r.View, ids, r.Timestamp)
						clientState.CurrentLeader = r.NodeId
						return true
					}
				}
			}

		case <-time.After(fastPathTimeout):
			return false
		}
	}
}

func waitForReply(clientID string, clientState *ClientState, disp *dispatcher, expectedTxn Configurations.Transaction) bool {
	ch, _ := disp.get(clientID)
	replyCount := 0
	validReplies := make(map[bool][]Configurations.Reply)
	timeoutCount := 0
	maxTimeouts := 3
	for {
		select {
		case r := <-ch:
			replyCount++

			if ValidateReply(r, expectedTxn) {
				validReplies[r.Result] = append(validReplies[r.Result], r)

				for result, matchingReplies := range validReplies {
					if len(matchingReplies) >= 3 {
						ids := make([]int, 0, len(matchingReplies))
						for _, mr := range matchingReplies {
							ids = append(ids, mr.NodeId)
						}
						fmt.Printf("[Client %s] Accepted: view=%d result=%v from nodes=%v txn=%s->%s amt=%d ts=%d\n",
							clientID, r.View, result, ids, r.Txn.Sender, r.Txn.Receiver, r.Txn.Amount, r.Timestamp)
						clientState.CurrentLeader = r.NodeId
						return true
					}
				}
			}

		case <-time.After(clientState.ClientTimeout):
			timeoutCount++
			if timeoutCount >= maxTimeouts {
				return false
			}
			request := Configurations.Request{
				Txn:       expectedTxn,
				Timestamp: clientState.Timestamp,
				ReplyAddr: "127.0.0.1:9000",
			}
			privKey, _, err := Configurations.LoadClientPrivateKey("../../Configurations/keys", clientID)
			if err != nil {
				return false
			}
			signature, err := Configurations.SignRequest(request, privKey)
			if err != nil {
				return false
			}
			request.Signature = signature
			for nodeId := 1; nodeId <= 7; nodeId++ {
				go func(nId int) {
					nodeAddr := fmt.Sprintf("127.0.0.1:%d", 8000+nId)
					client, err := rpc.Dial("tcp", nodeAddr)
					if err != nil {
						return
					}
					defer client.Close()

					var ack Configurations.Reply
					client.Call("NodeService.ClientRequest", request, &ack)
				}(nodeId)
			}
		}
	}
}

func processClientTransactions(clientID string, leader int, transactions []Configurations.Transaction, disp *dispatcher, wg *sync.WaitGroup) {
	defer wg.Done()

	clientState := ClientState{
		Timestamp:     1,
		CurrentLeader: leader,
		ClientTimeout: 35 * time.Second,
		Replies:       make(map[string][]Configurations.Reply),
		RetryCount:    0,
		MaxRetries:    1,
	}

	disp.mu.Lock()
	disp.clientStates[clientID] = &clientState
	disp.mu.Unlock()

	fmt.Printf("[Client %s] Processing %d transactions\n", clientID, len(transactions))

	for _, txn := range transactions {
		clientState.RetryCount = 0
		for clientState.RetryCount < clientState.MaxRetries {
			success := false
			if isReadOnlyTransaction(txn) {
				fmt.Printf("[Client %s] Read-only transaction\n", clientID)
				if !sendReadOnlyRequestFastPath(clientID, txn, &clientState, disp) {
					fmt.Printf("[Client %s] Fallback to slow path\n", clientID)
					if sendReadOnlyRequestSlowPath(clientID, txn, &clientState) {
						success = waitForReply(clientID, &clientState, disp, Configurations.Transaction(txn))
					}
				} else {
					success = true
				}
			} else {
				if sendTransaction(clientID, txn, &clientState) {
					success = waitForReply(clientID, &clientState, disp, Configurations.Transaction{
						Sender:   txn.Sender,
						Receiver: txn.Receiver,
						Amount:   txn.Amount,
					})
				} else {
					fmt.Printf("[Client %s] Failed to send to leader; broadcasting to all nodes\n", clientID)
					request := Configurations.Request{
						Txn:       txn,
						Timestamp: clientState.Timestamp,
						ReplyAddr: "127.0.0.1:9000",
					}
					privKey, _, err := Configurations.LoadClientPrivateKey("../../Configurations/keys", clientID)
					if err != nil {
						return
					}
					signature, err := Configurations.SignRequest(request, privKey)
					if err != nil {
						return
					}
					request.Signature = signature
					for nodeId := 1; nodeId <= 7; nodeId++ {
						go func(nId int) {
							nodeAddr := fmt.Sprintf("127.0.0.1:%d", 8000+nId)
							client, err := rpc.Dial("tcp", nodeAddr)
							if err != nil {
								return
							}
							defer client.Close()
							var ack Configurations.Reply
							err = client.Call("NodeService.ClientRequest", request, &ack)
							if err != nil {
								fmt.Printf("[Client %s] RPC error from n%d: %v\n", clientID, nId, err)
							}
						}(nodeId)
					}
					success = waitForReply(clientID, &clientState, disp, txn)
				}
			}
			if success {
				break
			}
			clientState.RetryCount++
			if clientState.RetryCount >= clientState.MaxRetries {
				fmt.Printf("[Client %s] Max retries (%d) reached for transaction, skipping\n", clientID, clientState.MaxRetries)
				break
			}
		}
		clientState.Timestamp++
	}
}

func flushClientState(disp *dispatcher) {
	disp.mu.Lock()
	defer disp.mu.Unlock()

	for sender := range disp.m {
		close(disp.m[sender])
	}
	disp.m = make(map[string]chan Configurations.Reply)
	disp.clientStates = make(map[string]*ClientState)
}

func flushNodeStates() {
	for nodeId := 1; nodeId <= 7; nodeId++ {
		nodeAddr := fmt.Sprintf("127.0.0.1:%d", 8000+nodeId)
		client, err := rpc.Dial("tcp", nodeAddr)
		if err != nil {
			continue
		}
		var reply string
		client.Call("NodeService.FlushState", true, &reply)
		client.Close()
	}
}

func processSet(setNum int, set TransactionSet, disp *dispatcher) {
	fmt.Printf("\n=== Processing Set %d ===\n", setNum)

	// Flush all states before processing new set
	if setNum > 1 {
		flushClientState(disp)
		flushNodeStates()
	}

	fmt.Printf("[Set %d] Live=%v Byzantine=%v Attacks=%v\n", setNum, set.Live, set.Byzantine, set.Attacks)

	liveNodeIds := make([]int, 0)
	for _, nodeStr := range set.Live {
		nodeStr = strings.TrimPrefix(nodeStr, "n")
		if nodeId, err := strconv.Atoi(nodeStr); err == nil {
			liveNodeIds = append(liveNodeIds, nodeId)
		}
	}
	Consensus.SetLiveNodesInCluster(liveNodeIds)

	byzantineNodeIds := make([]int, 0)
	for _, nodeStr := range set.Byzantine {
		nodeStr = strings.TrimPrefix(nodeStr, "n")
		if nodeId, err := strconv.Atoi(nodeStr); err == nil {
			byzantineNodeIds = append(byzantineNodeIds, nodeId)
		}
	}
	Consensus.SetByzantineNodesInCluster(byzantineNodeIds)

	applyAttacks(set.Attacks, set.Byzantine)

	clientTxns := organizeByClient(set.Transactions)
	var leader = 1
	var wg sync.WaitGroup
	for clientID := 'A'; clientID <= 'J'; clientID++ {
		client := string(clientID)
		if txns, exists := clientTxns[client]; exists {
			wg.Add(1)
			go processClientTransactions(client, leader, txns, disp, &wg)
		}
	}
	wg.Wait()
	fmt.Printf("=== Set %d completed ===\n", setNum)
}

func askUserConfirmation(setNum int) bool {
	fmt.Printf("\nProceed to Set %d? (y/n): ", setNum)
	reader := bufio.NewReader(os.Stdin)
	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(strings.ToLower(input))
	return input == "y" || input == "yes"
}

func main() {
	flattened, err := flattenCSV("../../Input/input.csv")
	if err != nil {
		log.Fatalf("Error reading CSV: %v", err)
	}

	transactionSets := organizeTransactionSets(flattened)

	disp := newDispatcher()
	cs := &ClientService{disp: disp}
	_ = rpc.RegisterName("ClientService", cs)
	ln, err := net.Listen("tcp", "127.0.0.1:9000")
	if err != nil {
		log.Fatalf("client listen error: %v", err)
	}
	fmt.Println("[Client] Listening for Reply RPCs on 127.0.0.1:9000")

	shutdown := make(chan bool)
	go func() {
		for {
			select {
			case <-shutdown:
				return
			default:
				conn, err := ln.Accept()
				if err != nil {
					log.Println("[Client] accept error:", err)
					continue
				}
				go rpc.ServeConn(conn)
			}
		}
	}()

	for setNum := 1; setNum <= len(transactionSets); setNum++ {
		if set, exists := transactionSets[setNum]; exists {
			if !askUserConfirmation(setNum) {
				fmt.Println("[Client] Stopping execution.")
				break
			}
			processSet(setNum, set, disp)
		}
	}

	fmt.Println("[Client] All transaction sets completed!")

	fmt.Print("Press Enter to exit...")
	bufio.NewReader(os.Stdin).ReadBytes('\n')
	fmt.Println("[Client] Closing client connection...")
	close(shutdown)
	ln.Close()
	os.Exit(0)
}
