package Consensus

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/rpc"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/F25-CSE535/bft-paavanmparekh/Configurations"
	_ "modernc.org/sqlite"
)

type LogEntry struct {
	Request            Configurations.Request
	PrePrepare         *Configurations.PrePrepare
	Prepare            *Configurations.Prepare
	Commit             *Configurations.Commit
	ViewChange         *Configurations.ViewChange
	Checkpoint         *Configurations.Checkpoint
	Executed           bool
	Checkpointed       bool
	CheckpointId       int
	PreparedBroadcast  bool
	CommittedBroadcast bool
}

type NodeService struct {
	Config                 Configurations.NodeConfig
	Active                 bool
	IsByzantine            bool
	AttackCfg              Configurations.AttackConfig
	timerMu                sync.Mutex
	requestTimer           *time.Timer
	timerRunning           bool
	timerDuration          time.Duration
	pendingRequests        map[string]*Configurations.Request
	accepted               map[int]map[int][]byte
	priv                   *ecdsa.PrivateKey
	pub                    *ecdsa.PublicKey
	lastSeq                int
	lowWatermark           int
	windowSize             int
	publicKeys             map[int]*ecdsa.PublicKey
	clientPublicKeys       map[string]*ecdsa.PublicKey
	log                    map[string]*LogEntry
	lastStableCheckpoint   int
	logFile                *os.File
	IsInViewChange         bool
	viewChangeMessages     map[int]map[int]Configurations.ViewChange
	viewChangeMu           sync.Mutex
	viewChangeTimer        *time.Timer
	viewChangeTimeout      time.Duration
	baseTimeout            time.Duration
	timeoutMultiplier      int
	receivedViewChanges    map[int][]Configurations.ViewChange
	waitingForNewView      bool
	viewChangeTimerMu      sync.Mutex
	logMu                  sync.Mutex
	db                     *sql.DB
	prepareCollectors      map[string]*Configurations.SignatureCollector
	commitCollectors       map[string]*Configurations.SignatureCollector
	viewChangeCollectors   map[string]*Configurations.SignatureCollector
	checkpointCollectors   map[string]*Configurations.SignatureCollector
	collectorMu            sync.Mutex
	processedViewChanges   map[string]bool
	viewChangeInitiated    map[int]bool
	rpcMu                  sync.Mutex
	loggedTxns             map[string]bool
	newViewsLog            []Configurations.NewView
	newViewsMu             sync.Mutex
	bufferedClientRequests map[string]Configurations.Request
	bufferedMu             sync.Mutex
}

func (n *NodeService) StartRPCListener() {
	_ = rpc.RegisterName("NodeService", n)
	addr := fmt.Sprintf("0.0.0.0:%d", n.Config.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		n.logPrintf("Failed to listen on %s: %v\n", addr, err)
		return
	}
	n.logPrintf("Node %d: Started RPC listener\n", n.Config.NodeId)
	for {
		conn, err := ln.Accept()
		if err != nil {
			n.logPrintf("Accept error: %v\n", err)
			continue
		}
		go rpc.ServeConn(conn)
	}
}

func (n *NodeService) ClientRequest(m Configurations.Request, ack *Configurations.Reply) error {
	if !n.Active {
		return fmt.Errorf("node is failed")
	}
	if n.IsInViewChange {
		key := fmt.Sprintf("%s_%s_%d_%d", m.Txn.Sender, m.Txn.Receiver, m.Txn.Amount, m.Timestamp)
		n.bufferedMu.Lock()
		if n.bufferedClientRequests == nil {
			n.bufferedClientRequests = make(map[string]Configurations.Request)
		}
		if _, exists := n.bufferedClientRequests[key]; !exists {
			n.bufferedClientRequests[key] = m
			n.logPrintf("Node %d: Buffered client request during VC (%s->%s amt=%d t=%d)\n", n.Config.NodeId, m.Txn.Sender, m.Txn.Receiver, m.Txn.Amount, m.Timestamp)
		}
		n.bufferedMu.Unlock()
		n.addPendingRequest(&m)
		return nil
	}
	n.logPrintf("Node %d: Received request (%s->%s amt=%d t=%d)\n", n.Config.NodeId, m.Txn.Sender, m.Txn.Receiver, m.Txn.Amount, m.Timestamp)

	if clientPubKey, exists := n.clientPublicKeys[m.Txn.Sender]; exists {
		if !Configurations.VerifyRequestSignature(m, clientPubKey) {
			return fmt.Errorf("invalid client signature")
		}
	} else {
		return fmt.Errorf("unknown client")
	}

	if m.Timestamp <= n.Config.LastReply[m.Txn.Sender].Timestamp {
		return nil
	}

	if reply, ok := n.Config.TxnsProcessed[&m]; ok {
		go func(clientAddr string, txn Configurations.Transaction) {
			c, err := rpc.Dial("tcp", clientAddr)
			if err != nil {
				return
			}
			defer c.Close()
			r := Configurations.Reply{View: reply.View, NodeId: reply.NodeId, Txn: reply.Txn, Result: reply.Result, Timestamp: reply.Timestamp}
			var rply string
			_ = c.Call("ClientService.Reply", r, &rply)
		}(m.ReplyAddr, m.Txn)

		return nil
	}
	if n.isReadOnlyRequest(m) {
		return n.executeReadOnlyRequest(m)
	}

	primary := n.primaryForView(n.Config.View)

	if primary == n.Config.NodeId {
		n.rpcMu.Lock()
		defer n.rpcMu.Unlock()

		txnKey := fmt.Sprintf("%s_%s_%d_%d", m.Txn.Sender, m.Txn.Receiver, m.Txn.Amount, m.Timestamp)
		if n.loggedTxns == nil {
			n.loggedTxns = make(map[string]bool)
		}
		if n.loggedTxns[txnKey] {
			return nil
		}
		n.loggedTxns[txnKey] = true

		if n.IsByzantine && len(n.AttackCfg.EquivocationTargets) > 0 {
			seqN := n.lastSeq + 1
			seqN1 := seqN + 1
			n.lastSeq = seqN1

			txnDigest := Configurations.ComputeDigest(m.Txn)

			ppN := Configurations.PrePrepare{
				View:      n.Config.View,
				SeqNum:    seqN,
				Digest:    txnDigest,
				Signature: nil,
				Request:   m,
			}
			mdN := Configurations.ComputeMessageDigest(ppN)
			sigN, err := Configurations.SignDigest(mdN, n.priv)
			if err != nil {
				return err
			}
			if n.AttackCfg.Sign && len(sigN) > 0 {
				sigN[0] ^= 0xFF
			}
			ppN.Signature = sigN

			ppN1 := Configurations.PrePrepare{
				View:      n.Config.View,
				SeqNum:    seqN1,
				Digest:    txnDigest,
				Signature: nil,
				Request:   m,
			}
			mdN1 := Configurations.ComputeMessageDigest(ppN1)
			sigN1, err := Configurations.SignDigest(mdN1, n.priv)
			if err != nil {
				return err
			}
			if n.AttackCfg.Sign && len(sigN1) > 0 {
				sigN1[0] ^= 0xFF
			}
			ppN1.Signature = sigN1

			n.addPendingRequest(&m)

			n.logMu.Lock()
			keyN := fmt.Sprintf("%d_%d", ppN.View, ppN.SeqNum)
			if n.log[keyN] == nil {
				n.log[keyN] = &LogEntry{}
			}
			n.log[keyN].Request = m
			n.log[keyN].PrePrepare = &ppN

			keyN1 := fmt.Sprintf("%d_%d", ppN1.View, ppN1.SeqNum)
			if n.log[keyN1] == nil {
				n.log[keyN1] = &LogEntry{}
			}
			n.log[keyN1].Request = m
			n.log[keyN1].PrePrepare = &ppN1
			n.logMu.Unlock()

			n.logPrintf("[ATTACK-equiv] Node %d: splitting PP for t=%d: seq=%d to targets %v, seq=%d to others\n", n.Config.NodeId, m.Timestamp, seqN, n.AttackCfg.EquivocationTargets, seqN1)

			n.logPrintf("[DBG-PP] Node %d: Equiv path: Assigned seq=%d (targets get %d) for %s->%s amt=%d t=%d\n", n.Config.NodeId, ppN1.SeqNum, ppN.SeqNum, m.Txn.Sender, m.Txn.Receiver, m.Txn.Amount, m.Timestamp)
			n.broadcastPrePrepare(ppN1)
			prepare := Configurations.Prepare{
				View:      n.Config.View,
				SeqNum:    ppN1.SeqNum,
				Digest:    ppN1.Digest,
				Id:        n.Config.NodeId,
				Signature: nil,
			}
			mdPrep := Configurations.ComputeMessageDigest(prepare)
			psig, err := Configurations.SignWithBLS(mdPrep, n.priv, n.pub)
			if err == nil {
				prepare.Signature = psig
				n.sendToCollector("NodeService.Prepare_1", prepare)
			}
			return nil
		}

		n.lastSeq += 1
		txnDigest := Configurations.ComputeDigest(m.Txn)
		var PP = Configurations.PrePrepare{
			View:      n.Config.View,
			SeqNum:    n.lastSeq,
			Digest:    txnDigest,
			Signature: nil,
			Request:   m,
		}
		msgDigest := Configurations.ComputeMessageDigest(PP)
		sig, err := Configurations.SignDigest(msgDigest, n.priv)
		if err != nil {
			return err
		}
		if n.IsByzantine && n.AttackCfg.Sign && len(sig) > 0 {
			sig[0] ^= 0xFF
			n.logPrintf("[ATTACK-sign] Node %d: forging invalid PrePrepare signature v=%d s=%d\n", n.Config.NodeId, PP.View, PP.SeqNum)
		}
		PP.Signature = sig

		n.addPendingRequest(&m)
		n.logMu.Lock()
		key := fmt.Sprintf("%d_%d", PP.View, PP.SeqNum)
		if n.log[key] == nil {
			n.log[key] = &LogEntry{}
		}
		n.log[key].Request = m
		n.log[key].PrePrepare = &PP
		n.logMu.Unlock()
		n.logPrintf("[DBG-PP] Node %d: Assigned seq=%d to %s->%s amt=%d t=%d\n", n.Config.NodeId, PP.SeqNum, m.Txn.Sender, m.Txn.Receiver, m.Txn.Amount, m.Timestamp)
		n.broadcastPrePrepare(PP)

		prepare := Configurations.Prepare{
			View:      n.Config.View,
			SeqNum:    PP.SeqNum,
			Digest:    PP.Digest,
			Id:        n.Config.NodeId,
			Signature: nil,
		}
		msgDigest = Configurations.ComputeMessageDigest(prepare)
		psig, err := Configurations.SignWithBLS(msgDigest, n.priv, n.pub)
		if err == nil {
			prepare.Signature = psig
			n.sendToCollector("NodeService.Prepare_1", prepare)
		}

		return nil
	}

	n.logPrintf("Node %d: Forwarding client request to primary %d\n", n.Config.NodeId, primary)
	addr := fmt.Sprintf("127.0.0.1:%d", 8000+primary)
	if n.IsByzantine && len(n.AttackCfg.DarkTargets) > 0 && containsInt(n.AttackCfg.DarkTargets, primary) {
		n.logPrintf("[ATTACK-dark] Node %d: dropping ClientRequest forward to n%d\n", n.Config.NodeId, primary)
		n.addPendingRequest(&m)
		return nil
	}
	client, err := rpc.Dial("tcp", addr)
	if err != nil {
		n.addPendingRequest(&m)
		return nil
	}
	defer client.Close()
	var rep Configurations.Reply
	_ = client.Call("NodeService.ClientRequest", m, &rep)
	n.addPendingRequest(&m)

	return nil
}

func (n *NodeService) PrePrepare(pp Configurations.PrePrepare, reply *string) error {
	n.rpcMu.Lock()
	defer n.rpcMu.Unlock()

	// Check if node is live
	if !n.Active {
		n.logPrintf("[DBG-PrePrepare] Node %d: inactive; ignoring PrePrepare v=%d s=%d\n", n.Config.NodeId, pp.View, pp.SeqNum)
		*reply = "node_failed"
		return nil
	}
	// STEP 1: View-change handling with grace-accept for current view
	n.viewChangeTimerMu.Lock()
	inVC := n.IsInViewChange
	n.viewChangeTimerMu.Unlock()
	if inVC {
		if pp.View == n.Config.View {
			n.logPrintf("[GRACE] Node %d: accepting PrePrepare during view change for v=%d s=%d\n", n.Config.NodeId, pp.View, pp.SeqNum)
		} else {
			n.logPrintf("Node %d: Rejecting PrePrepare - view change mode (pp.v=%d, cur=%d)\n", n.Config.NodeId, pp.View, n.Config.View)
			*reply = "view_change_in_progress"
			return nil
		}
	}
	n.logPrintf("Node %d: Received PrePrepare v=%d seq=%d (%s->%s amt=%d t=%d)\n", n.Config.NodeId, pp.View, pp.SeqNum, pp.Request.Txn.Sender, pp.Request.Txn.Receiver, pp.Request.Txn.Amount, pp.Request.Timestamp)

	// Verify that the PrePrepare came from the expected primary for req.View
	expectedPrimary := n.primaryForView(pp.View)

	// check signature in the request as well
	if !Configurations.VerifyRequestSignature(pp.Request, n.clientPublicKeys[pp.Request.Txn.Sender]) {
		n.logPrintf("[DBG-PrePrepare] Node %d: dropping PrePrepare - invalid client request signature for %s->%s t=%d\n", n.Config.NodeId, pp.Request.Txn.Sender, pp.Request.Txn.Receiver, pp.Request.Timestamp)
		*reply = "dropped"
		return nil
	}
	//check if d is the digest of m
	digest := Configurations.ComputeDigest(pp.Request.Txn)
	if !bytes.Equal(digest, pp.Digest) {
		n.logPrintf("[DBG-PrePrepare] Node %d: dropping PrePrepare - digest mismatch v=%d s=%d\n", n.Config.NodeId, pp.View, pp.SeqNum)
		*reply = "dropped"
		return nil
	}

	// check signature over complete PrePrepare message
	msgDigest := Configurations.ComputeMessageDigest(pp)
	if !Configurations.VerifySignature(pp.Signature, msgDigest, n.publicKeys[expectedPrimary]) {
		n.logPrintf("[DBG-PrePrepare] Node %d: dropping PrePrepare - invalid primary signature v=%d s=%d\n", n.Config.NodeId, pp.View, pp.SeqNum)
		*reply = "dropped"
		return nil
	}

	//check if backup is in view v
	if n.Config.View != pp.View {
		n.logPrintf("[DBG-PrePrepare] Node %d: dropping PrePrepare - view mismatch (pp.v=%d cur=%d) s=%d\n", n.Config.NodeId, pp.View, n.Config.View, pp.SeqNum)
		*reply = "dropped"
		return nil
	}

	highwatermark := n.lowWatermark + n.windowSize
	if pp.SeqNum <= n.lowWatermark || pp.SeqNum > highwatermark {
		*reply = "dropped"
		return nil
	}
	if _, ok := n.accepted[pp.View]; !ok {
		n.accepted[pp.View] = make(map[int][]byte)
	}
	if existingDigest, exists := n.accepted[pp.View][pp.SeqNum]; exists && !bytes.Equal(existingDigest, pp.Digest) {
		*reply = "dropped"
		return nil
	}
	n.accepted[pp.View][pp.SeqNum] = pp.Digest
	*reply = "ok"
	n.addPendingRequest(&pp.Request)
	n.refreshRequestTimer()

	n.logMu.Lock()
	key := fmt.Sprintf("%d_%d", pp.View, pp.SeqNum)
	if n.log[key] == nil {
		n.log[key] = &LogEntry{}
	}
	n.log[key].Request = pp.Request
	n.log[key].PrePrepare = &pp
	n.logMu.Unlock()

	var PrepareReq = Configurations.Prepare{
		View:      n.Config.View,
		SeqNum:    pp.SeqNum,
		Digest:    pp.Digest,
		Id:        n.Config.NodeId,
		Signature: nil,
	}
	msgDigest = Configurations.ComputeMessageDigest(PrepareReq)
	Sig, err := Configurations.SignWithBLS(msgDigest, n.priv, n.pub)
	if err != nil {
		n.logPrintf("[Node %d] failed to sign Prepare with BLS: %v\n", n.Config.NodeId, err)
		return err
	}
	if n.IsByzantine && n.AttackCfg.Sign && len(Sig) > 0 {
		Sig[0] ^= 0xFF
		n.logPrintf("[ATTACK-sign] Node %d: forging invalid Prepare_1 signature v=%d s=%d\n", n.Config.NodeId, n.Config.View, pp.SeqNum)
	}
	PrepareReq.Signature = Sig

	if n.IsByzantine && n.AttackCfg.Crash {
		n.logPrintf("[ATTACK-crash] Node %d: suppressing Prepare_1 send v=%d s=%d\n", n.Config.NodeId, n.Config.View, pp.SeqNum)
		return nil
	}
	n.logPrintf("[DBG-Send] Node %d: Sending Prepare_1 v=%d s=%d to primary\n", n.Config.NodeId, n.Config.View, pp.SeqNum)
	n.sendToCollector("NodeService.Prepare_1", PrepareReq)
	return nil
}

func (n *NodeService) broadcastPrePrepare(PP Configurations.PrePrepare) {
	n.logPrintf("[DBG-Send] Node %d: Broadcasting PrePrepare v=%d s=%d\n", n.Config.NodeId, PP.View, PP.SeqNum)
	n.broadcastRPC("NodeService.PrePrepare", PP)
}

func (n *NodeService) primaryForView(view int) int {
	configs := Configurations.DefaultConfigs()
	if view%len(configs) == 0 {
		return 7
	}
	return view % len(configs)
}

func computeNullDigest(seq int) []byte {
	h := sha256.New()
	h.Write([]byte("null"))
	h.Write([]byte("null"))
	h.Write([]byte("0"))
	h.Write([]byte(strconv.Itoa(seq)))
	return h.Sum(nil)
}

func shortDigest(d []byte) string {
	if d == nil {
		return "nil"
	}
	s := hex.EncodeToString(d)
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func containsInt(list []int, target int) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func (n *NodeService) selectExecEntry(seq int) *LogEntry {
	n.logMu.Lock()
	defer n.logMu.Unlock()

	// Rule 1: Always check current view's O_set first (from NEW-VIEW PrePrepares)
	currentViewKey := fmt.Sprintf("%d_%d", n.Config.View, seq)
	if entry := n.log[currentViewKey]; entry != nil && entry.PrePrepare != nil {
		// Found O_set entry for current view
		if entry.PrePrepare.Request.Txn.Sender == "null" {
			// O_set says this should be null - find any matching Commit_2
			nullDigest := computeNullDigest(seq)
			for _, e := range n.log {
				if e != nil && e.Commit != nil && e.Commit.SeqNum == seq && !e.Executed {
					if bytes.Equal(e.Commit.Digest, nullDigest) {
						// Merge null request into committed entry
						e.Request = entry.PrePrepare.Request
						e.PrePrepare = entry.PrePrepare
						n.logPrintf("[SELECTOR] Node %d: Matched O_set null entry with Commit_2 for seq=%d\n", n.Config.NodeId, seq)
						return e
					}
				}
			}
		} else {
			// O_set has real request - find matching Commit_2 by digest
			osetDigest := entry.PrePrepare.Digest
			for _, e := range n.log {
				if e != nil && e.Commit != nil && e.Commit.SeqNum == seq && !e.Executed {
					if bytes.Equal(e.Commit.Digest, osetDigest) {
						// Merge O_set request into committed entry
						e.Request = entry.PrePrepare.Request
						e.PrePrepare = entry.PrePrepare
						n.logPrintf("[SELECTOR] Node %d: Matched O_set request with Commit_2 for seq=%d\n", n.Config.NodeId, seq)
						return e
					}
				}
			}
		}
	}

	// Rule 2: Fallback to any committed entry that already has request
	for _, e := range n.log {
		if e == nil || e.Executed || e.Commit == nil || e.Commit.SeqNum != seq {
			continue
		}
		if e.Request.Txn.Sender != "" {
			n.logPrintf("[SELECTOR] Node %d: Using committed entry with request for seq=%d\n", n.Config.NodeId, seq)
			return e
		}
	}

	// Rule 3: Nothing executable yet
	return nil
}

func (n *NodeService) markSeqExecuted(seq int) {
	n.logMu.Lock()
	for _, e := range n.log {
		if e != nil && e.Commit != nil && e.Commit.SeqNum == seq {
			e.Executed = true
		}
	}
	n.logMu.Unlock()
}

func (n *NodeService) logViewChangeSummary(tag string, vc Configurations.ViewChange) {
	cPresent := "no"
	if vc.C != nil {
		cPresent = fmt.Sprintf("yes(seq=%d,d=%s)", vc.C.SeqNum, shortDigest(vc.C.Digest))
	}
	n.logPrintf("[VC-%s] Node %d: VC from n%d for v=%d n=%d C=%s P_count=%d\n",
		tag, n.Config.NodeId, vc.I, vc.V, vc.N, cPresent, len(vc.P))
	for key, ps := range vc.P {
		if ps != nil && ps.PrePrepare != nil {
			n.logPrintf("[VC-%s]   P[%s]: pp(v=%d,s=%d,d=%s) prepares=%d\n",
				tag, key, ps.PrePrepare.View, ps.PrePrepare.SeqNum, shortDigest(ps.PrePrepare.Digest), len(ps.Prepares))
		} else {
			n.logPrintf("[VC-%s]   P[%s]: <nil>\n", tag, key)
		}
	}
}

func (n *NodeService) logNewViewSummary(tag string, nv Configurations.NewView) {
	n.logPrintf("[NV-%s] Node %d: NEW-VIEW v=%d V_count=%d O_count=%d\n",
		tag, n.Config.NodeId, nv.V, len(nv.V_set), len(nv.O))
	if len(nv.V_set) > 0 {
		n.logPrintf("[NV-%s]   V_set: ", tag)
		for i, vc := range nv.V_set {
			if i > 0 {
				n.logPrintf(", ")
			}
			n.logPrintf("n%d(v=%d)", vc.I, vc.V)
		}
		n.logPrintf("\n")
	}
	for _, pp := range nv.O {
		n.logPrintf("[NV-%s]   O: pp(v=%d,s=%d,d=%s)\n", tag, pp.View, pp.SeqNum, shortDigest(pp.Digest))
	}
}

func (n *NodeService) Prepare_2(req Configurations.Prepare, reply *string) error {
	if !n.Active {
		*reply = "node_failed"
		return nil
	}
	n.viewChangeTimerMu.Lock()
	inVC := n.IsInViewChange
	n.viewChangeTimerMu.Unlock()
	if inVC {
		if req.View == n.Config.View {
			n.logPrintf("[GRACE] Node %d: accepting Prepare_2 during view change for v=%d\n", n.Config.NodeId, req.View)
		} else {
			*reply = "view_change_in_progress"
			return nil
		}
	}

	if req.View != n.Config.View {
		*reply = "dropped"
		return nil
	}
	highwatermark := n.lowWatermark + n.windowSize
	if req.SeqNum <= n.lowWatermark || req.SeqNum > highwatermark {
		*reply = "dropped"
		return nil
	}

	key := fmt.Sprintf("%d_%d", req.View, req.SeqNum)
	var hasReq bool
	var sdr, rcv string
	var amt, ts int

	n.logMu.Lock()
	if n.log[key] == nil {
		n.log[key] = &LogEntry{}
	}
	if n.log[key].Prepare != nil {
		n.logPrintf("[DBG-Prepare2] Node %d: duplicate Prepare_2 v=%d s=%d\n", n.Config.NodeId, req.View, req.SeqNum)
		n.logMu.Unlock()
		*reply = "duplicate"
		return nil
	}
	if n.IsByzantine && n.AttackCfg.Crash {
		n.logPrintf("[ATTACK-crash] Node %d: suppressing prepared state and Commit_1 v=%d s=%d\n", n.Config.NodeId, req.View, req.SeqNum)
		n.logMu.Unlock()
		*reply = "ok"
		return nil
	}
	// Persist Prepare_2
	n.log[key].Prepare = &req
	hasReq = n.log[key] != nil && n.log[key].Request.Txn.Sender != ""
	if hasReq {
		sdr = n.log[key].Request.Txn.Sender
		rcv = n.log[key].Request.Txn.Receiver
		amt = n.log[key].Request.Txn.Amount
		ts = n.log[key].Request.Timestamp
	}
	n.logMu.Unlock()

	if hasReq {
		n.logPrintf("Node %d: Received Prepare_2 v=%d seq=%d (%s->%s amt=%d t=%d)\n", n.Config.NodeId, req.View, req.SeqNum, sdr, rcv, amt, ts)
	} else {
		n.logPrintf("Node %d: Received Prepare_2 v=%d seq=%d (no request data)\n", n.Config.NodeId, req.View, req.SeqNum)
	}

	// progress observed; refresh timer to avoid spurious VC
	n.refreshRequestTimer()

	// Build and sign Commit_1 without holding logMu
	Commit_1Req := Configurations.Commit{View: req.View, SeqNum: req.SeqNum, Digest: req.Digest, Id: n.Config.NodeId}
	msgDigest := Configurations.ComputeMessageDigest(Commit_1Req)
	Sig, err := Configurations.SignWithBLS(msgDigest, n.priv, n.pub)
	if err != nil {
		n.logPrintf("[Node %d] failed to sign Commit_1 with BLS: %v\n", n.Config.NodeId, err)
		return err
	}
	if n.IsByzantine && n.AttackCfg.Sign && len(Sig) > 0 {
		Sig[0] ^= 0xFF
		n.logPrintf("[ATTACK-sign] Node %d: forging invalid Commit_1 signature v=%d s=%d\n", n.Config.NodeId, req.View, req.SeqNum)
	}
	Commit_1Req.Signature = Sig

	if hasReq {
		n.logPrintf("Node %d: Sending Commit_1 v=%d seq=%d (%s->%s amt=%d t=%d)\n", n.Config.NodeId, req.View, req.SeqNum, sdr, rcv, amt, ts)
	} else {
		n.logPrintf("Node %d: Sending Commit_1 v=%d seq=%d (no request data)\n", n.Config.NodeId, req.View, req.SeqNum)
	}
	n.logPrintf("[DBG-Send] Node %d: Sending Commit_1 v=%d s=%d to primary\n", n.Config.NodeId, req.View, req.SeqNum)
	n.sendToCollector("NodeService.Commit_1", Commit_1Req)
	*reply = "ok"
	return nil
}

func (n *NodeService) Prepare_1(req Configurations.Prepare, reply *string) error {
	// Check if node is live
	n.logPrintf("[DBG-Prepare1] Node %d: Received Prepare_1 v=%d s=%d from n%d\n", n.Config.NodeId, req.View, req.SeqNum, req.Id)
	if !n.Active {
		//n.logPrintf("[Node %d] node is failed, not processing Prepare_1\n", n.Config.NodeId)
		*reply = "node_failed"
		return nil
	}

	// Verify BLS signature over complete Prepare message
	msgDigest := Configurations.ComputeMessageDigest(req)
	if !Configurations.VerifyBLSSignature(req.Signature, msgDigest, n.publicKeys[req.Id]) {
		n.logPrintf("[Node %d] dropping Prepare_1: invalid BLS signature from node %d\n", n.Config.NodeId, req.Id)
		*reply = "dropped"
		return nil
	}

	// Check view and sequence number
	if req.View != n.Config.View {
		n.logPrintf("[DBG-Prepare1] Node %d: dropping Prepare_1 - view mismatch (req.v=%d cur=%d) s=%d\n", n.Config.NodeId, req.View, n.Config.View, req.SeqNum)
		*reply = "dropped"
		return nil
	}
	highwatermark := n.lowWatermark + n.windowSize
	if req.SeqNum <= n.lowWatermark || req.SeqNum > highwatermark {
		n.logPrintf("[DBG-Prepare1] Node %d: dropping Prepare_1 - out of window (lw=%d hw=%d) s=%d\n", n.Config.NodeId, n.lowWatermark, highwatermark, req.SeqNum)
		*reply = "dropped"
		return nil
	}
	n.logPrintf("Waiting to acquire logMu in Prepare_1 v=%d s=%d\n", req.View, req.SeqNum)
	n.logMu.Lock()
	n.logPrintf("Acquired logMu in Prepare_1 v=%d s=%d\n", req.View, req.SeqNum)

	key := fmt.Sprintf("%d_%d", req.View, req.SeqNum)
	if n.log[key] == nil {
		n.log[key] = &LogEntry{}
	}

	if n.log[key] != nil && n.log[key].Request.Txn.Sender != "" {
		n.logPrintf("Node %d: Received Prepare_1 v=%d seq=%d (%s->%s amt=%d t=%d)\n", n.Config.NodeId, req.View, req.SeqNum, n.log[key].Request.Txn.Sender, n.log[key].Request.Txn.Receiver, n.log[key].Request.Txn.Amount, n.log[key].Request.Timestamp)
	} else {
		n.logPrintf("Node %d: Received Prepare_1 v=%d seq=%d (no request data)\n", n.Config.NodeId, req.View, req.SeqNum)
	}
	// release logMu before touching collectors
	n.logMu.Unlock()

	// Add to BLS signature collector
	n.collectorMu.Lock()
	if n.prepareCollectors[key] == nil {
		// Aggregation threshold for Prepare_2 (using unified 2f+1 threshold)
		n.prepareCollectors[key] = Configurations.NewSignatureCollector(Configurations.ThresholdSignatures)
	}
	n.prepareCollectors[key].AddSignature(req.Signature, req.Id)
	// Debug: track prepare collection progress on primary
	count := len(n.prepareCollectors[key].Signers)
	n.collectorMu.Unlock()
	n.logPrintf("[DBG-Collect] Node %d: Prepare_1 collected v=%d s=%d count=%d/5 (from n%d)\n",
		n.Config.NodeId, req.View, req.SeqNum, count, req.Id)
	// progress observed; refresh timer
	n.refreshRequestTimer()

	// Check threshold without holding logMu
	n.collectorMu.Lock()
	canCreate := n.prepareCollectors[key].CanCreateThreshold()
	n.collectorMu.Unlock()

	if canCreate {
		// Flip PreparedBroadcast under logMu
		n.logMu.Lock()
		already := n.log[key].PreparedBroadcast
		if !already {
			n.log[key].PreparedBroadcast = true
		}
		n.logMu.Unlock()
		if already {
			*reply = "ok"
			return nil
		}

		// Aggregate Prepare signatures
		n.collectorMu.Lock()
		aggSig, signers, err := n.prepareCollectors[key].CreateAggregatedSignature()
		n.collectorMu.Unlock()
		if err != nil {
			n.logPrintf("[Node %d] failed to create aggregated Prepare signature: %v\n", n.Config.NodeId, err)
			return err
		}
		n.logPrintf("Node %d: Created threshold Prepare_2 from %d nodes\n", n.Config.NodeId, len(signers))

		// Create Prepare_2 and store in log under short lock
		Prepare2Req := Configurations.Prepare{View: req.View, SeqNum: req.SeqNum, Digest: req.Digest, Id: n.Config.NodeId, Signature: aggSig}
		var hasReq bool
		var sdr, rcv string
		var amt, ts int
		n.logMu.Lock()
		n.log[key].Prepare = &Prepare2Req
		hasReq = n.log[key] != nil && n.log[key].Request.Txn.Sender != ""
		if hasReq {
			sdr = n.log[key].Request.Txn.Sender
			rcv = n.log[key].Request.Txn.Receiver
			amt = n.log[key].Request.Txn.Amount
			ts = n.log[key].Request.Timestamp
		}
		n.logMu.Unlock()
		if hasReq {
			n.logPrintf("Node %d: Broadcasting Prepare_2 v=%d seq=%d (%s->%s amt=%d t=%d)\n", n.Config.NodeId, req.View, req.SeqNum, sdr, rcv, amt, ts)
		} else {
			n.logPrintf("Node %d: Broadcasting Prepare_2 v=%d seq=%d (no request data)\n", n.Config.NodeId, req.View, req.SeqNum)
		}
		n.logPrintf("[DBG-Send] Node %d: Broadcasting Prepare_2 v=%d s=%d\n", n.Config.NodeId, req.View, req.SeqNum)
		n.broadcastRPC("NodeService.Prepare_2", Prepare2Req)

		// Leader contributes Commit_1
		Commit_1Req := Configurations.Commit{View: req.View, SeqNum: req.SeqNum, Digest: req.Digest, Id: n.Config.NodeId}
		msgDigest := Configurations.ComputeMessageDigest(Commit_1Req)
		if csig, err := Configurations.SignWithBLS(msgDigest, n.priv, n.pub); err == nil {
			if n.IsByzantine && n.AttackCfg.Sign && len(csig) > 0 {
				csig[0] ^= 0xFF
				n.logPrintf("[ATTACK-sign] Node %d: forging invalid Commit_1 signature v=%d s=%d\n", n.Config.NodeId, req.View, req.SeqNum)
			}
			Commit_1Req.Signature = csig
			n.logPrintf("[DBG-Send] Node %d: Sending Commit_1 v=%d s=%d to primary (self)\n", n.Config.NodeId, req.View, req.SeqNum)
			n.sendToCollector("NodeService.Commit_1", Commit_1Req)
		}
	}

	*reply = "ok"
	return nil
}

func (n *NodeService) Commit_1(req Configurations.Commit, reply *string) error {
	// Check if node is live
	if !n.Active {
		//n.logPrintf("[Node %d] node is failed, not processing Commit_1\n", n.Config.NodeId)
		*reply = "node_failed"
		return nil
	}

	if n.IsInViewChange {
		n.logPrintf("[Node %d] rejecting Commit_1 - in view change mode\n", n.Config.NodeId)
		*reply = "view_change_in_progress"
		return nil
	}

	// Verify BLS signature over complete Commit message
	msgDigest := Configurations.ComputeMessageDigest(req)
	if !Configurations.VerifyBLSSignature(req.Signature, msgDigest, n.publicKeys[req.Id]) {
		n.logPrintf("[Node %d] dropping Commit_1: invalid BLS signature from node %d\n", n.Config.NodeId, req.Id)
		*reply = "dropped"
		return nil
	}
	// Check view and sequence number
	if req.View != n.Config.View {
		n.logPrintf("[DBG-Commit1] Node %d: dropping Commit_1 - view mismatch (req.v=%d cur=%d) s=%d\n", n.Config.NodeId, req.View, n.Config.View, req.SeqNum)
		*reply = "dropped"
		return nil
	}
	highwatermark := n.lowWatermark + n.windowSize
	if req.SeqNum <= n.lowWatermark || req.SeqNum > highwatermark {
		n.logPrintf("[DBG-Commit1] Node %d: dropping Commit_1 - out of window (lw=%d hw=%d) s=%d\n", n.Config.NodeId, n.lowWatermark, highwatermark, req.SeqNum)
		*reply = "dropped"
		return nil
	}

	n.logMu.Lock()

	key := fmt.Sprintf("%d_%d", req.View, req.SeqNum)
	if n.log[key] == nil {
		n.log[key] = &LogEntry{}
	}

	if n.log[key] != nil && n.log[key].Request.Txn.Sender != "" {
		n.logPrintf("Node %d: Received Commit_1 v=%d seq=%d (%s->%s amt=%d t=%d)\n", n.Config.NodeId, req.View, req.SeqNum, n.log[key].Request.Txn.Sender, n.log[key].Request.Txn.Receiver, n.log[key].Request.Txn.Amount, n.log[key].Request.Timestamp)
	} else {
		n.logPrintf("Node %d: Received Commit_1 v=%d seq=%d (no request data)\n", n.Config.NodeId, req.View, req.SeqNum)
	}

	// Skip processing if already executed
	if n.log[key].Executed {
		n.logMu.Unlock()
		*reply = "already_executed"
		return nil
	}
	// release logMu before touching collectors
	n.logMu.Unlock()

	// Add to BLS signature collector
	n.collectorMu.Lock()
	if n.commitCollectors[key] == nil {
		n.commitCollectors[key] = Configurations.NewSignatureCollector(Configurations.ThresholdSignatures)
	}
	n.commitCollectors[key].AddSignature(req.Signature, req.Id)
	cnt := len(n.commitCollectors[key].Signers)
	canCreate := n.commitCollectors[key].CanCreateThreshold()
	n.collectorMu.Unlock()
	// Debug: track commit collection progress on primary
	n.logPrintf("[DBG-Collect] Node %d: Commit_1 collected v=%d s=%d count=%d/5 (from n%d)\n",
		n.Config.NodeId, req.View, req.SeqNum, cnt, req.Id)
	// progress observed; refresh timer
	n.refreshRequestTimer()

	// Check if we can create aggregated signature and execute
	if canCreate {
		// If crashing leader, do not execute or broadcast Commit_2
		if n.IsByzantine && n.AttackCfg.Crash {
			n.logPrintf("[ATTACK-crash] Node %d: suppressing execute and Commit_2 broadcast v=%d s=%d\n", n.Config.NodeId, req.View, req.SeqNum)
			*reply = "ok"
			return nil
		}
		var hasReq bool
		var sdr, rcv string
		var amt, ts int
		n.logMu.Lock()
		hasReq = n.log[key] != nil && n.log[key].Request.Txn.Sender != ""
		if hasReq {
			sdr = n.log[key].Request.Txn.Sender
			rcv = n.log[key].Request.Txn.Receiver
			amt = n.log[key].Request.Txn.Amount
			ts = n.log[key].Request.Timestamp
		}
		n.logMu.Unlock()
		if hasReq {
			n.logPrintf("Node %d: Commit threshold reached v=%d seq=%d (%s->%s amt=%d t=%d)\n", n.Config.NodeId, req.View, req.SeqNum, sdr, rcv, amt, ts)
		} else {
			n.logPrintf("Node %d: Commit threshold reached v=%d seq=%d (no request data)\n", n.Config.NodeId, req.View, req.SeqNum)
		}
		var entryToExec *LogEntry
		n.logMu.Lock()
		if e := n.log[key]; e != nil && !e.Executed {
			entryToExec = e
		}
		n.logMu.Unlock()
		if entryToExec != nil {
			n.executeRequest(req.SeqNum, entryToExec)
			go n.catchUpCommitted()
		}
		// Aggregate signatures without holding logMu
		n.collectorMu.Lock()
		aggSig, signers, err := n.commitCollectors[key].CreateAggregatedSignature()
		n.collectorMu.Unlock()
		if err != nil {
			n.logPrintf("[Node %d] failed to create aggregated Commit signature: %v\n", n.Config.NodeId, err)
			return err
		}
		n.logPrintf("Node %d: Created threshold Commit_2 from %d nodes\n", n.Config.NodeId, len(signers))

		// Ensure single broadcast and persist Commit_2 under short logMu
		Commit_2Req := Configurations.Commit{View: req.View, SeqNum: req.SeqNum, Digest: req.Digest, Id: n.Config.NodeId, Signature: aggSig}
		n.logMu.Lock()
		if n.log[key].CommittedBroadcast {
			n.logMu.Unlock()
			*reply = "ok"
			return nil
		}
		n.log[key].CommittedBroadcast = true
		n.log[key].Commit = &Commit_2Req
		hasReq = n.log[key] != nil && n.log[key].Request.Txn.Sender != ""
		if hasReq {
			sdr = n.log[key].Request.Txn.Sender
			rcv = n.log[key].Request.Txn.Receiver
			amt = n.log[key].Request.Txn.Amount
			ts = n.log[key].Request.Timestamp
		}
		n.logMu.Unlock()
		if hasReq {
			n.logPrintf("Node %d: Broadcasting Commit_2 v=%d seq=%d (%s->%s amt=%d t=%d)\n", n.Config.NodeId, req.View, req.SeqNum, sdr, rcv, amt, ts)
		} else {
			n.logPrintf("Node %d: Broadcasting Commit_2 v=%d seq=%d (no request data)\n", n.Config.NodeId, req.View, req.SeqNum)
		}
		n.broadcastRPC("NodeService.Commit_2", Commit_2Req)
	} else {
		// no threshold yet; collectorMu was already unlocked
	}
	*reply = "ok"
	return nil
}

// executeRequest executes a request and sends reply to client
func (n *NodeService) executeRequest(seqNum int, entry *LogEntry) {
	n.rpcMu.Lock()
	defer n.rpcMu.Unlock()

	if seqNum == n.Config.LastExecuted+1 {
		n.Config.LastExecuted = seqNum
		entry.Executed = true
		// Mark all entries for this sequence as executed across all views
		n.markSeqExecuted(seqNum)

		// Execute the transaction in the database
		result, message := n.executeTransaction(entry.Request.Txn)
		n.logPrintf("Node %d: Executed seq=%d (%s->%s amt=%d t=%d) result=%v\n", n.Config.NodeId, seqNum, entry.Request.Txn.Sender, entry.Request.Txn.Receiver, entry.Request.Txn.Amount, entry.Request.Timestamp, result)

		n.removePendingRequest(&entry.Request)

		// Store executed request in TxnsProcessed for duplicate detection
		reply := Configurations.Reply{
			View:      n.Config.View,
			NodeId:    n.Config.NodeId,
			Txn:       entry.Request.Txn,
			Result:    result,
			Timestamp: entry.Request.Timestamp,
		}
		n.Config.TxnsProcessed[&entry.Request] = reply
		n.Config.LastReply[entry.Request.Txn.Sender] = reply
		n.logPrintf("Node %d: Stored executed request in TxnsProcessed for duplicate detection\n", n.Config.NodeId)

		if entry.Request.ReplyAddr != "" {
			go func(clientAddr string, txn Configurations.Transaction, success bool, msg string) {
				c, err := rpc.Dial("tcp", clientAddr)
				if err != nil {
					n.logPrintf("[Node %d] failed to dial client %s: %v\n", n.Config.NodeId, clientAddr, err)
					return
				}
				defer c.Close()
				r := Configurations.Reply{View: n.Config.View, NodeId: n.Config.NodeId, Txn: txn, Result: success, Timestamp: entry.Request.Timestamp}

				// Add BLS signature to reply
				replyBytes := Configurations.CreateReplyMessageBytes(r)
				blsSig, err := Configurations.SignWithBLS(replyBytes, n.priv, n.pub)
				if err != nil {
					n.logPrintf("[Node %d] failed to sign reply with BLS: %v\n", n.Config.NodeId, err)
					return
				}
				// ATTACK: invalid signature forging for client reply (BLS)
				if n.IsByzantine && n.AttackCfg.Sign && len(blsSig) > 0 {
					blsSig[0] ^= 0xFF
					n.logPrintf("[ATTACK-sign] Node %d: forging invalid client reply signature t=%d\n", n.Config.NodeId, entry.Request.Timestamp)
				}
				r.BLSSignature = blsSig

				var rply string
				_ = c.Call("ClientService.Reply", r, &rply)
			}(entry.Request.ReplyAddr, entry.Request.Txn, result, message)
		}
		// Garbage Collection: Check if checkpoint should be created
		if seqNum%10 == 0 {
			n.createCheckpoint(seqNum)
		}
	}
	if seqNum != n.Config.LastExecuted+1 {
		n.logPrintf("[DBG-Execute] Node %d: not executing seq=%d (LastExecuted=%d). Waiting for gap to close.\n", n.Config.NodeId, seqNum, n.Config.LastExecuted)
	}
}

// catchUpCommitted executes any already-committed (Commit_2 present) entries
// immediately following the current LastExecuted, enforcing in-order execution.
// It scans forward from LastExecuted+1 and runs until a gap is encountered.
func (n *NodeService) catchUpCommitted() {
	for {
		next := n.Config.LastExecuted + 1
		// Prefer/merge to an executable entry (may adopt Request from O-set)
		nextEntry := n.selectExecEntry(next)
		if nextEntry == nil {
			break
		}
		// Execute next committed entry; this may enable further catch-up.
		n.executeRequest(next, nextEntry)
		// Loop will re-check for next+1 on subsequent iteration.
	}
}

// isReadOnlyRequest checks if a request is read-only
func (n *NodeService) isReadOnlyRequest(req Configurations.Request) bool {
	return req.Txn.Receiver == "" && req.Txn.Amount == 0
}

// executeReadOnlyRequest executes a read-only request and sends reply to client
func (n *NodeService) executeReadOnlyRequest(req Configurations.Request) error {
	balance, err := n.getBalance(req.Txn.Sender)
	if err != nil {
		n.logPrintf("[Node %d] Failed to get balance for %s: %v\n", n.Config.NodeId, req.Txn.Sender, err)
		return err
	}

	n.logPrintf("Node %d: Read-only result %s balance=%d\n", n.Config.NodeId, req.Txn.Sender, balance)

	// Send reply directly to client
	go func(clientAddr string) {
		c, err := rpc.Dial("tcp", clientAddr)
		if err != nil {
			n.logPrintf("[Node %d] failed to dial client %s: %v\n", n.Config.NodeId, clientAddr, err)
			return
		}
		defer c.Close()

		r := Configurations.Reply{
			View:      n.Config.View,
			NodeId:    n.Config.NodeId,
			Txn:       req.Txn,
			Result:    true,
			Balance:   balance,
			Timestamp: req.Timestamp,
		}

		// Update LastReply for timestamp checking
		//n.Config.LastReply[req.Txn.Sender] = r

		// Add BLS signature to reply
		replyBytes := Configurations.CreateReplyMessageBytes(r)
		blsSig, err := Configurations.SignWithBLS(replyBytes, n.priv, n.pub)
		if err != nil {
			n.logPrintf("[Node %d] failed to sign read-only reply with BLS: %v\n", n.Config.NodeId, err)
			return
		}
		// ATTACK: invalid signature forging for client read-only reply (BLS)
		if n.IsByzantine && n.AttackCfg.Sign && len(blsSig) > 0 {
			blsSig[0] ^= 0xFF
			n.logPrintf("[ATTACK-sign] Node %d: forging invalid read-only reply signature t=%d\n", n.Config.NodeId, req.Timestamp)
		}
		r.BLSSignature = blsSig

		var rply string
		err = c.Call("ClientService.Reply", r, &rply)
		if err != nil {
			n.logPrintf("[Node %d] RPC error sending read-only reply: %v\n", n.Config.NodeId, err)
		}
	}(req.ReplyAddr)

	return nil
}

// createCheckpoint creates and broadcasts a checkpoint message
func (n *NodeService) createCheckpoint(seqNum int) {
	// Create actual digest for database state
	stateDigest := n.computeDatabaseStateDigest()
	checkpoint := Configurations.Checkpoint{
		SeqNum:    seqNum,
		Digest:    stateDigest,
		Id:        n.Config.NodeId,
		Signature: nil, // Will be set after computing message digest
	}
	// Compute digest over complete Checkpoint message
	msgDigest := Configurations.ComputeMessageDigest(checkpoint)
	sig, err := Configurations.SignWithBLS(msgDigest, n.priv, n.pub)
	if err != nil {
		n.logPrintf("[Node %d] failed to sign checkpoint: %v\n", n.Config.NodeId, err)
		return
	}
	// ATTACK: invalid signature forging for checkpoint (BLS)
	if n.IsByzantine && n.AttackCfg.Sign && len(sig) > 0 {
		sig[0] ^= 0xFF
		n.logPrintf("[ATTACK-sign] Node %d: forging invalid Checkpoint signature seq=%d\n", n.Config.NodeId, seqNum)
	}
	checkpoint.Signature = sig
	n.logPrintf("Node %d: Creating checkpoint seq=%d\n", n.Config.NodeId, seqNum)
	n.broadcastRPC("NodeService.Checkpoint", checkpoint)
}

// computeDatabaseStateDigest computes digest of current database state
func (n *NodeService) computeDatabaseStateDigest() []byte {
	rows, err := n.db.Query("SELECT sender, balance FROM accounts ORDER BY sender")
	if err != nil {

		return []byte{}
	}
	defer rows.Close()

	h := sha256.New()
	for rows.Next() {
		var sender string
		var balance int
		if err := rows.Scan(&sender, &balance); err != nil {
			continue
		}
		h.Write([]byte(sender))
		h.Write([]byte(fmt.Sprintf("%d", balance)))
	}
	return h.Sum(nil)
}

// Checkpoint handles incoming checkpoint messages
func (n *NodeService) Checkpoint(req Configurations.Checkpoint, reply *string) error {
	// Check if node is live
	if !n.Active {
		//n.logPrintf("[Node %d] node is failed, not processing Checkpoint\n", n.Config.NodeId)
		*reply = "node_failed"
		return nil
	}
	// Verify BLS signature over complete Checkpoint message
	msgDigest := Configurations.ComputeMessageDigest(req)
	if !Configurations.VerifyBLSSignature(req.Signature, msgDigest, n.publicKeys[req.Id]) {
		n.logPrintf("[Node %d] dropping Checkpoint: invalid BLS signature from node %d\n", n.Config.NodeId, req.Id)
		*reply = "dropped"
		return nil
	}

	n.logPrintf("Node %d: Received checkpoint seq=%d\n", n.Config.NodeId, req.SeqNum)

	// Add to BLS signature collector
	key := fmt.Sprintf("%d", req.SeqNum)
	n.collectorMu.Lock()
	if n.checkpointCollectors[key] == nil {
		n.checkpointCollectors[key] = Configurations.NewSignatureCollector(Configurations.ThresholdSignatures)
	}
	n.checkpointCollectors[key].AddSignature(req.Signature, req.Id)

	// Check if we can create TSS checkpoint (threshold-1 since we don't send to self)
	if len(n.checkpointCollectors[key].Signatures) >= Configurations.ThresholdSignatures-1 {
		n.collectorMu.Unlock()

		// Create TSS checkpoint signature
		aggSig, signers, err := n.checkpointCollectors[key].CreateAggregatedSignature()
		if err != nil {
			n.logPrintf("[Node %d] failed to create TSS Checkpoint signature: %v\n", n.Config.NodeId, err)
			return err
		}

		n.logPrintf("Node %d: Created threshold checkpoint from %d nodes seq=%d\n", n.Config.NodeId, len(signers), req.SeqNum)

		// Create TSS checkpoint
		tssCheckpoint := Configurations.Checkpoint{
			SeqNum:    req.SeqNum,
			Digest:    req.Digest,
			Id:        n.Config.NodeId, // Node creating TSS
			Signature: aggSig,
		}

		// Store TSS checkpoint in log
		logKey := fmt.Sprintf("checkpoint_%d", req.SeqNum)
		n.logMu.Lock()
		if n.log[logKey] == nil {
			n.log[logKey] = &LogEntry{}
		}
		n.log[logKey].Checkpoint = &tssCheckpoint
		n.logMu.Unlock()

		// Check if stable checkpoint condition is satisfied
		n.logPrintf("Node %d: Checkpoint stable seq=%d\n", n.Config.NodeId, req.SeqNum)
		n.garbageCollect(req.SeqNum)
	} else {
		n.collectorMu.Unlock()
	}

	*reply = "ok"
	return nil
}

// logPrintf logs to both console and file
func (n *NodeService) logPrintf(format string, args ...interface{}) {
	// Prepend timestamp for logs; write only to file (suppress console spam)
	ts := time.Now().Format("15:04:05")
	msg := fmt.Sprintf(format, args...)
	message := fmt.Sprintf("[%s] %s", ts, msg)
	if n.logFile != nil {
		n.logFile.WriteString(message)
		n.logFile.Sync()
	}
}

// garbageCollect marks old log entries as checkpointed instead of removing them
func (n *NodeService) garbageCollect(seqNum int) {
	n.logMu.Lock()
	entriesMarked := 0
	// Mark all log entries with sequence number <= seqNum as checkpointed
	for key, entry := range n.log {
		var view, seq int
		fmt.Sscanf(key, "%d_%d", &view, &seq)
		if seq <= seqNum && entry != nil {
			entry.Checkpointed = true
			entry.CheckpointId = seqNum
			entriesMarked++
		}
	}
	n.logMu.Unlock()
	// Update watermarks
	n.lastStableCheckpoint = seqNum
	n.lowWatermark = seqNum
	n.windowSize = 30
	n.logPrintf("Node %d: Garbage collection completed, watermark=%d, entries marked as checkpointed: %d\n", n.Config.NodeId, n.lowWatermark, entriesMarked)
}

func (n *NodeService) Commit_2(req Configurations.Commit, reply *string) error {
	// Check if node is live
	if !n.Active {
		//n.logPrintf("[Node %d] node is failed, not processing Commit_2\n", n.Config.NodeId)
		*reply = "node_failed"
		return nil
	}
	// STEP 1: View-change handling with grace accept for aggregated certs
	n.viewChangeTimerMu.Lock()
	inVC := n.IsInViewChange
	n.viewChangeTimerMu.Unlock()
	if inVC {
		// Grace accept: if this Commit_2 matches our current view, process it
		if req.View == n.Config.View {
			n.logPrintf("[GRACE] Node %d: accepting Commit_2 during view change for v=%d\n", n.Config.NodeId, req.View)
		} else {
			n.logPrintf("[Node %d] rejecting Commit_2 - in view change mode\n", n.Config.NodeId)
			*reply = "view_change_in_progress"
			return nil
		}
	}

	// TSS: Threshold signature provides authorization - no need to verify
	// A 2f+1 threshold signature = 2f+1 matching signed messages
	// Check view and sequence number
	if req.View != n.Config.View {
		n.logPrintf("[DBG-Commit2] Node %d: dropping Commit_2 - view mismatch (req.v=%d cur=%d) s=%d\n", n.Config.NodeId, req.View, n.Config.View, req.SeqNum)
		*reply = "dropped"
		return nil
	}
	highwatermark := n.lowWatermark + n.windowSize
	if req.SeqNum <= n.lowWatermark || req.SeqNum > highwatermark {
		n.logPrintf("[DBG-Commit2] Node %d: dropping Commit_2 - out of window (lw=%d hw=%d) s=%d\n", n.Config.NodeId, n.lowWatermark, highwatermark, req.SeqNum)
		*reply = "dropped"
		return nil
	}

	n.logMu.Lock()

	key := fmt.Sprintf("%d_%d", req.View, req.SeqNum)
	if n.log[key] == nil {
		n.log[key] = &LogEntry{}
	}
	// Progress observed at final phase; refresh timer to avoid spurious VC
	n.refreshRequestTimer()
	// Check if we already have TSS commit
	if n.log[key].Commit != nil {
		n.logPrintf("[DBG-Commit2] Node %d: duplicate Commit_2 v=%d s=%d\n", n.Config.NodeId, req.View, req.SeqNum)
		n.logMu.Unlock()
		*reply = "duplicate"
		return nil
	}

	if n.log[key] != nil && n.log[key].Request.Txn.Sender != "" {
		n.logPrintf("Node %d: Received Commit_2 v=%d seq=%d (%s->%s amt=%d t=%d)\n", n.Config.NodeId, req.View, req.SeqNum, n.log[key].Request.Txn.Sender, n.log[key].Request.Txn.Receiver, n.log[key].Request.Txn.Amount, n.log[key].Request.Timestamp)
	} else {
		n.logPrintf("Node %d: Received Commit_2 v=%d seq=%d (no request data)\n", n.Config.NodeId, req.View, req.SeqNum)
	}
	n.log[key].Commit = &req

	// Skip processing if already executed
	if n.log[key].Executed {
		n.logMu.Unlock()
		*reply = "already_executed"
		return nil
	}
	// Release logMu before selecting an entry to execute (may merge across views)
	n.logMu.Unlock()
	entryToExec := n.selectExecEntry(req.SeqNum)
	if entryToExec != nil {
		n.executeRequest(req.SeqNum, entryToExec)
		// Attempt contiguous catch-up for already-committed higher sequences.
		// Run in background to avoid holding logMu while scanning.
		go n.catchUpCommitted()
	}
	*reply = "ok"
	return nil
}

// addPendingRequest adds a request to pending map and starts timer if needed
func (n *NodeService) addPendingRequest(req *Configurations.Request) {
	n.timerMu.Lock()
	defer n.timerMu.Unlock()

	// Create unique key for request
	key := fmt.Sprintf("%s_%s_%d_%d", req.Txn.Sender, req.Txn.Receiver, req.Txn.Amount, req.Timestamp)
	n.pendingRequests[key] = req
	n.logPrintf("Node %d: Added pending request (queue=%d)\n", n.Config.NodeId, len(n.pendingRequests))

	// Start timer if not running; otherwise refresh to avoid spurious timeouts during progress
	if !n.timerRunning || n.requestTimer == nil {
		if n.timerDuration == 0 {
			n.timerDuration = 6 * time.Second
		}
		n.requestTimer = time.AfterFunc(n.timerDuration, func() {
			n.onRequestTimeout()
		})
		n.timerRunning = true
		n.logPrintf("Node %d: Started request timer\n", n.Config.NodeId)
	} else {
		// refresh when a new pending request arrives while timer is running
		n.requestTimer.Reset(n.timerDuration)
	}
}

// refreshRequestTimer resets the request timer to avoid spurious view changes
// while a request is making progress (PrePrepare/Prepare/Commit phases).
//

// removePendingRequest removes executed request from map and manages timer
func (n *NodeService) removePendingRequest(req *Configurations.Request) {
	n.timerMu.Lock()
	defer n.timerMu.Unlock()

	// Create key and remove from map
	key := fmt.Sprintf("%s_%s_%d_%d", req.Txn.Sender, req.Txn.Receiver, req.Txn.Amount, req.Timestamp)
	if _, exists := n.pendingRequests[key]; exists {
		delete(n.pendingRequests, key)
		n.logPrintf("Node %d: Removed executed request (queue=%d)\n", n.Config.NodeId, len(n.pendingRequests))
	}

	// Manage timer based on remaining pending requests
	if len(n.pendingRequests) == 0 {
		// No more pending requests, stop timer
		if n.requestTimer != nil {
			n.requestTimer.Stop()
		}
		n.timerRunning = false
		n.logPrintf("Node %d: Stopped timer - no pending requests\n", n.Config.NodeId)
	} else {
		// Still have pending requests, restart timer
		if n.requestTimer != nil {
			n.requestTimer.Reset(n.timerDuration)
		} else {
			n.requestTimer = time.AfterFunc(n.timerDuration, func() {
				n.onRequestTimeout()
			})
		}
		n.timerRunning = true
		n.logPrintf("Node %d: Restarted timer (%d pending)\n", n.Config.NodeId, len(n.pendingRequests))
	}
}

// collectStableCheckpoints collects TSS checkpoint for the last stable checkpoint
func (n *NodeService) collectStableCheckpoints() *Configurations.Checkpoint {
	if n.lastStableCheckpoint == 0 {
		return nil
	}
	key := fmt.Sprintf("checkpoint_%d", n.lastStableCheckpoint)
	entry, exists := n.log[key]
	if !exists || entry.Checkpoint == nil {
		return nil
	}

	return entry.Checkpoint
}

// collectPreparedSets collects prepared sets for requests with seq > lastStableCheckpoint
func (n *NodeService) collectPreparedSets() map[string]*Configurations.PreparedSet {
	preparedSets := make(map[string]*Configurations.PreparedSet)
	for key, entry := range n.log {
		// Skip checkpoint entries
		if len(key) > 10 && key[:10] == "checkpoint" {
			continue
		}
		// Parse view_seq format
		var view, seq int
		if _, err := fmt.Sscanf(key, "%d_%d", &view, &seq); err != nil {
			continue
		}
		// Only include entries with seq > lastStableCheckpoint
		if seq <= n.lastStableCheckpoint {
			continue
		}
		// Check if entry has valid PrePrepare and TSS Prepare
		if entry.PrePrepare != nil && entry.Prepare != nil {
			// Verify TSS prepare matches PrePrepare
			if entry.Prepare.View == entry.PrePrepare.View && entry.Prepare.SeqNum == entry.PrePrepare.SeqNum &&
				bytes.Equal(entry.Prepare.Digest, entry.PrePrepare.Digest) {
				preparedSets[key] = &Configurations.PreparedSet{
					PrePrepare: entry.PrePrepare,
					Prepares:   []Configurations.Prepare{*entry.Prepare}, // Single TSS prepare
				}

			}
		}
	}

	return preparedSets
}

// onRequestTimeout is called when the request timer expires. It will initiate
// a view change by broadcasting a ViewChange message to all nodes.
func (n *NodeService) onRequestTimeout() {
	n.logPrintf("Node %d: REQUEST TIMEOUT - initiating view change\n", n.Config.NodeId)
	n.timerMu.Lock()
	// mark timer as not running
	n.timerRunning = false
	// pendingCount := len(n.pendingRequests)
	// var firstPending *Configurations.Request
	// if pendingCount > 0 {
	// 	// Get first request from map
	// 	for _, req := range n.pendingRequests {
	// 		firstPending = req
	// 		break
	// 	}
	// }
	currentView := n.Config.View
	n.timerMu.Unlock()

	//n.logPrintf("[Node %d] TIMER: *** REQUEST TIMER EXPIRED *** (current view=%d, pending requests=%d)\n", n.Config.NodeId, currentView, pendingCount)
	// if firstPending != nil {
	// 	n.logPrintf("[Node %d] TIMER: timed out waiting for requests (first: %s->%s %d)\n", n.Config.NodeId, firstPending.Txn.Sender, firstPending.Txn.Receiver, firstPending.Txn.Amount)
	// }

	// STEP 2: Construct proper ViewChange message
	newView := currentView + 1

	// Check if already initiated ViewChange for this view
	if n.viewChangeInitiated[newView] {
		n.logPrintf("Node %d: ViewChange already initiated for v=%d, ignoring timeout\n", n.Config.NodeId, newView)
		return
	}
	n.viewChangeInitiated[newView] = true
	n.logPrintf("Node %d: Constructing ViewChange v=%d->%d\n", n.Config.NodeId, currentView, newView)

	// Collect stable checkpoint (C)
	stableCheckpoint := n.collectStableCheckpoints()

	// Collect prepared sets (P)
	preparedSets := n.collectPreparedSets()

	// Create ViewChange message and sign with normal signature
	vc := Configurations.ViewChange{
		V:   newView,
		N:   n.lastStableCheckpoint,
		C:   stableCheckpoint,
		P:   preparedSets,
		I:   n.Config.NodeId,
		Sig: nil, // Will be set after computing message digest
	}
	// Compute digest over complete ViewChange message
	msgDigest := Configurations.ComputeMessageDigest(vc)
	Sig, err := Configurations.SignDigest(msgDigest, n.priv)
	if err != nil {
		n.logPrintf("[Node %d] failed to sign ViewChange: %v\n", n.Config.NodeId, err)
		return
	}
	// ATTACK: invalid signature forging for ViewChange (ECDSA)
	if n.IsByzantine && n.AttackCfg.Sign && len(Sig) > 0 {
		Sig[0] ^= 0xFF
		n.logPrintf("[ATTACK-sign] Node %d: forging invalid ViewChange signature v=%d->%d\n", n.Config.NodeId, currentView, newView)
	}
	vc.Sig = Sig

	// checkpointCount := 0
	// if stableCheckpoint != nil {
	// 	checkpointCount = 1
	// }
	// Debug: VC summary before broadcast
	n.logViewChangeSummary("TIMEOUT", vc)
	n.logPrintf("Node %d: Broadcasting ViewChange v=%d->%d\n", n.Config.NodeId, currentView, newView)
	go n.broadcastViewChange(vc)
}

// ViewChange is the RPC handler for incoming view change requests from other nodes.
func (n *NodeService) ViewChange(vc Configurations.ViewChange, reply *string) error {
	// Check if node is live
	if !n.Active {
		//n.logPrintf("[Node %d] node is failed, not processing ViewChange\n", n.Config.NodeId)
		*reply = "node_failed"
		return nil
	}

	// Verify ViewChange signature over complete message
	msgDigest := Configurations.ComputeMessageDigest(vc)
	if !Configurations.VerifySignature(vc.Sig, msgDigest, n.publicKeys[vc.I]) {
		n.logPrintf("[VIEW-CHANGE] Node %d: INVALID signature from n%d for v=%d - DROPPED\n", n.Config.NodeId, vc.I, vc.V)
		*reply = "dropped"
		return nil
	}

	n.logPrintf("[VIEW-CHANGE] Node %d: Received ViewChange from n%d for v=%d (current_view=%d)\n", n.Config.NodeId, vc.I, vc.V, n.Config.View)
	n.logPrintf("[VIEW-CHANGE] Node %d: Signature verified for ViewChange from n%d v=%d\n", n.Config.NodeId, vc.I, vc.V)
	// Debug: print compact summary of VC (P and C contents)
	n.logViewChangeSummary("RECV", vc)

	// ViewChange deduplication: Check if already processed
	key := fmt.Sprintf("%d_%d", vc.I, vc.V)
	if n.processedViewChanges[key] {
		*reply = "already_processed"
		return nil
	}
	n.processedViewChanges[key] = true

	// Check if this node is the primary for the new view
	newViewPrimary := n.primaryForView(vc.V)
	if newViewPrimary == n.Config.NodeId {
		n.logPrintf("[VIEW-CHANGE] Node %d: I AM PRIMARY for v=%d, handling as primary\n", n.Config.NodeId, vc.V)
		// Primary collects ViewChange messages for TSS
		n.handleViewChangeAsPrimary(vc)
	} else {
		n.logPrintf("[VIEW-CHANGE] Node %d: I am backup for v=%d (primary=n%d), handling as backup\n", n.Config.NodeId, vc.V, newViewPrimary)
		// Non-primary: Track ViewChange messages per PBFT 4.5.2
		n.handleViewChangeAsNonPrimary(vc)
	}

	*reply = "ok"
	return nil
}

// handleViewChangeAsPrimary processes ViewChange messages when this node is primary for new view
func (n *NodeService) handleViewChangeAsPrimary(vc Configurations.ViewChange) {
	n.viewChangeMu.Lock()
	defer n.viewChangeMu.Unlock()

	// Ensure bucket for this target view exists
	if n.viewChangeMessages[vc.V] == nil {
		n.viewChangeMessages[vc.V] = make(map[int]Configurations.ViewChange)
	}
	// Check if already have ViewChange from this node for this view
	if _, exists := n.viewChangeMessages[vc.V][vc.I]; exists {
		n.logPrintf("[PRIMARY] Node %d: Already have ViewChange from n%d for v=%d - IGNORING\n", n.Config.NodeId, vc.I, vc.V)
		return
	}

	// Store the ViewChange message in its view bucket
	n.viewChangeMessages[vc.V][vc.I] = vc
	n.logPrintf("[PRIMARY] Node %d: Stored ViewChange from n%d for v=%d (total=%d/%d needed in v=%d)\n", n.Config.NodeId, vc.I, vc.V, len(n.viewChangeMessages[vc.V]), Configurations.ThresholdSignatures, vc.V)

	// Check if we have unified threshold ViewChange messages for this target view
	if len(n.viewChangeMessages[vc.V]) >= Configurations.ThresholdSignatures-1 {
		// If crashing leader, do not create NEW-VIEW
		if n.IsByzantine && n.AttackCfg.Crash {
			n.logPrintf("[ATTACK-crash] Node %d: suppressing NEW-VIEW creation for v=%d\n", n.Config.NodeId, vc.V)
			return
		}
		n.logPrintf("[PRIMARY] Node %d: THRESHOLD REACHED! %d ViewChanges collected for v=%d - CREATING NEW-VIEW\n", n.Config.NodeId, len(n.viewChangeMessages[vc.V]), vc.V)
		n.createNewView(vc.V)

	} else {
		n.logPrintf("[PRIMARY] Node %d: Need %d more ViewChanges for v=%d (have %d/5)\n", n.Config.NodeId, 5-len(n.viewChangeMessages[vc.V]), vc.V, len(n.viewChangeMessages[vc.V]))
	}
}

// handleViewChangeAsNonPrimary processes ViewChange messages when this node is not primary
func (n *NodeService) handleViewChangeAsNonPrimary(vc Configurations.ViewChange) {
	n.viewChangeTimerMu.Lock()
	defer n.viewChangeTimerMu.Unlock()

	// Store ViewChange message
	if n.receivedViewChanges[vc.V] == nil {
		n.receivedViewChanges[vc.V] = make([]Configurations.ViewChange, 0)
	}
	n.receivedViewChanges[vc.V] = append(n.receivedViewChanges[vc.V], vc)
	n.logPrintf("[BACKUP] Node %d: Stored ViewChange from n%d for v=%d (total=%d)\n", n.Config.NodeId, vc.I, vc.V, len(n.receivedViewChanges[vc.V]))
	//done := false
	// Check for f+1 ViewChanges for views > current view (immediate trigger)
	if vc.V > n.Config.View {
		higherViewChanges := n.countHigherViewChanges()
		n.logPrintf("[BACKUP] Node %d: Checking f+1 rule - have %d ViewChanges for views > %d\n", n.Config.NodeId, higherViewChanges, n.Config.View)
		if higherViewChanges >= 3 { // f+1 = 3
			smallestView := n.findSmallestHigherView()
			// Check if ViewChange already initiated for this view
			if !n.viewChangeInitiated[smallestView] {
				n.viewChangeInitiated[smallestView] = true
				n.logPrintf("[BACKUP] Node %d: f+1 RULE TRIGGERED! %d higher ViewChanges detected, triggering view change to v=%d\n", n.Config.NodeId, higherViewChanges, smallestView)
				go n.triggerViewChange(smallestView)
				return
			} else {
				n.logPrintf("[BACKUP] Node %d: ViewChange already initiated for v=%d, ignoring f+1 rule\n", n.Config.NodeId, smallestView)
			}
		}
	}

	// Check if we have 2f+1 ViewChanges for the target view; always start NEW-VIEW timer
	// regardless of whether we've already initiated our own VC for this view.
	//latest run
	if len(n.receivedViewChanges[vc.V]) >= Configurations.ThresholdSignatures-1 && !n.waitingForNewView {
		n.logPrintf("[BACKUP] Node %d: ViewChanges received for v=%d (%d/%d), starting NEW-VIEW timer\n", n.Config.NodeId, vc.V, len(n.receivedViewChanges[vc.V]), Configurations.ThresholdSignatures)
		n.waitingForNewView = true
		n.startViewChangeTimer(vc.V)
	} else if len(n.receivedViewChanges[vc.V]) < Configurations.ThresholdSignatures {
		n.logPrintf("[BACKUP] Node %d: Need %d more ViewChanges for v=%d (have %d/%d)\n", n.Config.NodeId, Configurations.ThresholdSignatures-len(n.receivedViewChanges[vc.V]), vc.V, len(n.receivedViewChanges[vc.V]), Configurations.ThresholdSignatures)
	}
}

// countHigherViewChanges counts ViewChange messages for views > current view
func (n *NodeService) countHigherViewChanges() int {
	count := 0
	for view, viewChanges := range n.receivedViewChanges {
		if view > n.Config.View {
			count += len(viewChanges)
		}
	}
	return count
}

// findSmallestHigherView finds the smallest view > current view with ViewChanges
func (n *NodeService) findSmallestHigherView() int {
	smallest := n.Config.View + 1
	for view := range n.receivedViewChanges {
		if view > n.Config.View && view < smallest {
			smallest = view
		}
	}
	return smallest
}

// startViewChangeTimer starts the view change timer with exponential backoff
func (n *NodeService) startViewChangeTimer(targetView int) {
	if n.baseTimeout == 0 {
		n.baseTimeout = 3 * time.Second // base NEW-VIEW wait (Option A)
		n.timeoutMultiplier = 1
	}

	n.viewChangeTimeout = time.Duration(n.timeoutMultiplier) * n.baseTimeout
	n.logPrintf("[TIMER] Node %d: Starting NEW-VIEW wait timer for v=%d (timeout=%v, multiplier=%d)\n", n.Config.NodeId, targetView, n.viewChangeTimeout, n.timeoutMultiplier)

	n.viewChangeTimer = time.AfterFunc(n.viewChangeTimeout, func() {
		n.onViewChangeTimeout(targetView)
	})
}

// onViewChangeTimeout handles view change timer expiration
func (n *NodeService) onViewChangeTimeout(targetView int) {
	n.viewChangeTimerMu.Lock()
	defer n.viewChangeTimerMu.Unlock()

	// Guard against stale timers if we've already moved to a newer view
	if n.Config.View >= targetView {
		return
	}
	// Only act if we are actually waiting for a NEW-VIEW for this target
	if !n.waitingForNewView {
		return
	}

	n.logPrintf("[TIMER] Node %d: NEW-VIEW timer EXPIRED for v=%d! No NEW-VIEW received, escalating to v=%d\n", n.Config.NodeId, targetView, targetView+1)

	// Double the timeout for next view change
	n.timeoutMultiplier *= 2
	n.waitingForNewView = false

	// Start view change for next view
	nextView := targetView + 1
	// Check if ViewChange already initiated for next view
	if !n.viewChangeInitiated[nextView] {
		n.viewChangeInitiated[nextView] = true
		n.logPrintf("[TIMER] Node %d: Timeout multiplier increased to %d, triggering view change to v=%d\n", n.Config.NodeId, n.timeoutMultiplier, nextView)
		go n.triggerViewChange(nextView)
	} else {
		n.logPrintf("[TIMER] Node %d: ViewChange already initiated for v=%d, ignoring timeout\n", n.Config.NodeId, nextView)
	}
}

// triggerViewChange initiates a view change to the specified view
func (n *NodeService) triggerViewChange(newView int) {
	n.logPrintf("[TRIGGER] Node %d: TRIGGERING ViewChange v=%d->%d\n", n.Config.NodeId, n.Config.View, newView)

	// Collect stable checkpoint and prepared sets
	stableCheckpoint := n.collectStableCheckpoints()
	preparedSets := n.collectPreparedSets()
	n.logPrintf("[TRIGGER] Node %d: Collected checkpoint n=%d, prepared sets=%d\n", n.Config.NodeId, n.lastStableCheckpoint, len(preparedSets))

	// Create and sign ViewChange message
	vc := Configurations.ViewChange{
		V:   newView,
		N:   n.lastStableCheckpoint,
		C:   stableCheckpoint,
		P:   preparedSets,
		I:   n.Config.NodeId,
		Sig: nil,
	}
	msgDigest := Configurations.ComputeMessageDigest(vc)
	sig, err := Configurations.SignDigest(msgDigest, n.priv)
	if err != nil {
		n.logPrintf("[TRIGGER] Node %d: Failed to sign ViewChange: %v\n", n.Config.NodeId, err)
		return
	}
	if n.IsByzantine && n.AttackCfg.Sign && len(sig) > 0 {
		sig[0] ^= 0xFF
		n.logPrintf("[ATTACK-sign] Node %d: forging invalid ViewChange signature (trigger) v=%d\n", n.Config.NodeId, newView)
	}
	vc.Sig = sig

	// Debug: VC summary before broadcast
	n.logViewChangeSummary("TRIGGER", vc)
	n.logPrintf("[TRIGGER] Node %d: Broadcasting ViewChange v=%d->%d to all nodes\n", n.Config.NodeId, n.Config.View, newView)
	n.broadcastViewChange(vc)
	n.logPrintf("[TRIGGER] Node %d: Entering VIEW CHANGE mode for v=%d\n", n.Config.NodeId, newView)
}

// createNewView creates and broadcasts NEW-VIEW message
func (n *NodeService) createNewView(newView int) {
	n.logPrintf("[NEW-VIEW] Node %d: CREATING NEW-VIEW for v=%d\n", n.Config.NodeId, newView)

	// Step 1: Collect ViewChange messages (V set)
	bucket := n.viewChangeMessages[newView]
	viewChangeSet := make([]Configurations.ViewChange, 0, len(bucket))
	for nodeId, vcMsg := range bucket {
		viewChangeSet = append(viewChangeSet, vcMsg)
		n.logPrintf("[NEW-VIEW] Node %d: Including ViewChange from n%d in V_set\n", n.Config.NodeId, nodeId)
	}
	n.logPrintf("[NEW-VIEW] Node %d: V_set contains %d ViewChange messages\n", n.Config.NodeId, len(viewChangeSet))
	// Debug: print summaries of all VCs in V_set
	for _, vc := range viewChangeSet {
		n.logViewChangeSummary("VSET", vc)
	}

	// Step 2: Determine sequence range (min-s to max-s)
	minS, maxS := n.computeSequenceRange(viewChangeSet)
	n.logPrintf("[NEW-VIEW] Node %d: Computed sequence range min-s=%d, max-s=%d\n", n.Config.NodeId, minS, maxS)

	// Step 3: Generate PrePrepare messages (O set)
	prePrepareSet := n.generatePrePrepares(newView, minS, maxS, viewChangeSet)
	n.logPrintf("[NEW-VIEW] Node %d: Generated %d PrePrepare messages for O_set\n", n.Config.NodeId, len(prePrepareSet))

	// Step 4: Create and sign NEW-VIEW message
	nv := Configurations.NewView{
		V:     newView,
		V_set: viewChangeSet,
		O:     prePrepareSet,
		Sig:   nil, // Will be set after computing message digest
	}
	// Compute digest over complete NewView message
	msgDigest := Configurations.ComputeMessageDigest(nv)
	sig, err := Configurations.SignDigest(msgDigest, n.priv)
	if err != nil {
		n.logPrintf("[NEW-VIEW] Node %d: FAILED to sign NEW-VIEW: %v\n", n.Config.NodeId, err)
		return
	}
	if n.IsByzantine && n.AttackCfg.Sign && len(sig) > 0 {
		sig[0] ^= 0xFF
		n.logPrintf("[ATTACK-sign] Node %d: forging invalid NEW-VIEW signature v=%d\n", n.Config.NodeId, newView)
	}
	nv.Sig = sig
	n.logPrintf("[NEW-VIEW] Node %d: NEW-VIEW message signed successfully\n", n.Config.NodeId)
	// Record NEW-VIEW being sent
	n.newViewsMu.Lock()
	n.newViewsLog = append(n.newViewsLog, nv)
	n.newViewsMu.Unlock()
	// Debug: print summary of NEW-VIEW before broadcast
	n.logNewViewSummary("SEND", nv)

	n.logPrintf("[NEW-VIEW] Node %d: BROADCASTING NEW-VIEW v=%d to all nodes\n", n.Config.NodeId, newView)
	n.broadcastRPC("NodeService.NewView", nv)
	n.logPrintf("[NEW-VIEW] Node %d: NEW-VIEW broadcast completed for v=%d\n", n.Config.NodeId, newView)
	// Step 5: Update own state and broadcast
	n.logPrintf("[NEW-VIEW] Node %d: ENTERING NEW VIEW v=%d\n", n.Config.NodeId, newView)
	n.IsInViewChange = false
	n.enterNewView(newView, prePrepareSet)
}

// computeSequenceRange finds min-s and max-s from ViewChange messages
func (n *NodeService) computeSequenceRange(viewChangeSet []Configurations.ViewChange) (int, int) {
	minS := n.lastStableCheckpoint
	maxS := minS

	// Find latest stable checkpoint (min-s)
	for _, vc := range viewChangeSet {
		if vc.N > minS {
			minS = vc.N
		}
	}

	// Find highest sequence in prepared sets (max-s)
	for _, vc := range viewChangeSet {
		for key := range vc.P {
			var view, seq int
			if _, err := fmt.Sscanf(key, "%d_%d", &view, &seq); err == nil {
				if seq > maxS {
					maxS = seq
				}
			}
		}
	}

	return minS, maxS
}

// generatePrePrepares creates PrePrepare messages for sequences min-s to max-s
func (n *NodeService) generatePrePrepares(newView, minS, maxS int, viewChangeSet []Configurations.ViewChange) []Configurations.PrePrepare {
	prePrepares := make([]Configurations.PrePrepare, 0)

	for seq := minS + 1; seq <= maxS; seq++ {
		// Find prepared set with highest view for this sequence
		highestView := -1
		var selectedDigest []byte
		var selectedReq Configurations.Request
		found := false

		for _, vc := range viewChangeSet {
			for key, prepSet := range vc.P {
				var view, s int
				if _, err := fmt.Sscanf(key, "%d_%d", &view, &s); err == nil && s == seq {
					if view > highestView {
						highestView = view
						selectedDigest = prepSet.PrePrepare.Digest
						// carry over the request if present in the prepared set's PrePrepare
						if prepSet.PrePrepare != nil {
							selectedReq = prepSet.PrePrepare.Request
						}
						found = true
					}
				}
			}
		}

		var digest []byte
		if found {
			// Case 1: Use digest from highest view prepared set
			digest = selectedDigest
			n.logPrintf("[NEW-VIEW] Node %d: O_set choose seq=%d from view=%d d=%s\n", n.Config.NodeId, seq, highestView, shortDigest(digest))
		} else {
			// Case 2: Create null request digest
			digest = computeNullDigest(seq)
			n.logPrintf("[NEW-VIEW] Node %d: O_set choose NULL for seq=%d d=%s\n", n.Config.NodeId, seq, shortDigest(digest))
			// synthesize null request for gap
			selectedReq = Configurations.Request{
				Txn: Configurations.Transaction{
					Sender:   "null",
					Receiver: "null",
					Amount:   0,
				},
				Timestamp: seq,
			}
		}

		// Sign the PrePrepare
		sig, err := Configurations.SignDigest(digest, n.priv)
		if err != nil {
			n.logPrintf("[Node %d] failed to sign PrePrepare for seq=%d: %v\n", n.Config.NodeId, seq, err)
			continue
		}
		// ATTACK: invalid signature forging for rebuilt PrePrepare (ECDSA)
		if n.IsByzantine && n.AttackCfg.Sign && len(sig) > 0 {
			sig[0] ^= 0xFF
			n.logPrintf("[ATTACK-sign] Node %d: forging invalid PrePrepare (O_set) v=%d s=%d\n", n.Config.NodeId, newView, seq)
		}

		pp := Configurations.PrePrepare{
			View:      newView,
			SeqNum:    seq,
			Digest:    digest,
			Signature: sig,
			Request:   selectedReq,
		}
		prePrepares = append(prePrepares, pp)
	}

	return prePrepares
}

// enterNewView updates node state to new view
func (n *NodeService) enterNewView(newView int, prePrepares []Configurations.PrePrepare) {
	oldView := n.Config.View
	n.Config.View = newView
	n.logPrintf("[ENTER-VIEW] Node %d: Updating view %d->%d\n", n.Config.NodeId, oldView, newView)

	// After a view change, the new primary must start assigning sequence numbers
	// from a point greater than the last stable checkpoint and any re-proposed
	// requests from the O set. We reset lastSeq to the highest known sequence number.
	maxSeqInO := n.lastStableCheckpoint
	for _, pp := range prePrepares {
		if pp.SeqNum > maxSeqInO {
			maxSeqInO = pp.SeqNum
		}
	}
	n.lastSeq = maxSeqInO
	n.logPrintf("[ENTER-VIEW] Node %d: Reset lastSeq to %d based on new view state\n", n.Config.NodeId, n.lastSeq)

	// Add PrePrepares to log
	for _, pp := range prePrepares {
		key := fmt.Sprintf("%d_%d", pp.View, pp.SeqNum)
		if n.log[key] == nil {
			n.log[key] = &LogEntry{}
		}
		n.log[key].PrePrepare = &pp
		// also set Request so execution does not rely on old view log lookups
		n.log[key].Request = pp.Request
		n.logPrintf("[ENTER-VIEW] Node %d: Added PrePrepare to log v=%d seq=%d\n", n.Config.NodeId, pp.View, pp.SeqNum)
		// Debug: show if this is a null digest
		if bytes.Equal(pp.Digest, computeNullDigest(pp.SeqNum)) {
			n.logPrintf("[ENTER-VIEW] Node %d: PrePrepare v=%d seq=%d is NULL\n", n.Config.NodeId, pp.View, pp.SeqNum)
		}
		// // Check if this is a null request and create corresponding Request
		// nullDigest := computeNullDigest(pp.SeqNum)
		// if bytes.Equal(pp.Digest, nullDigest) {
		// 	// Create null request
		// 	nullRequest := Configurations.Request{
		// 		Txn: Configurations.Transaction{
		// 			Sender:   "null",
		// 			Receiver: "null",
		// 			Amount:   0,
		// 		},
		// 		Timestamp: pp.SeqNum,
		// 		ReplyAddr: "",
		// 	}
		// 	n.log[key].Request = nullRequest
		// 	n.logPrintf("[ENTER-VIEW] Node %d: Created null request for seq=%d\n", n.Config.NodeId, pp.SeqNum)
		// }
	}

	// Clear ViewChange messages and f+1 rule tracking
	n.viewChangeMu.Lock()
	cleared := 0
	if m, ok := n.viewChangeMessages[newView]; ok {
		cleared = len(m)
	}
	n.viewChangeMessages = make(map[int]map[int]Configurations.ViewChange)
	n.viewChangeMu.Unlock()
	// Reset ViewChange initiation tracking for new view
	n.viewChangeInitiated = make(map[int]bool)
	n.logPrintf("[ENTER-VIEW] Node %d: Cleared %d ViewChange messages and reset ViewChange tracking\n", n.Config.NodeId, cleared)

	// Reset view change timer state
	n.viewChangeTimerMu.Lock()
	if n.viewChangeTimer != nil {
		n.viewChangeTimer.Stop()
		n.viewChangeTimer = nil
		n.logPrintf("[ENTER-VIEW] Node %d: Stopped view change timer\n", n.Config.NodeId)
	}
	n.waitingForNewView = false
	n.timeoutMultiplier = 1 // Reset timeout multiplier
	n.viewChangeTimerMu.Unlock()

	// Also stop any in-flight request timer and clear old pending requests
	n.timerMu.Lock()
	if n.requestTimer != nil {
		n.requestTimer.Stop()
		n.requestTimer = nil
		n.logPrintf("[ENTER-VIEW] Node %d: Stopped request timer\n", n.Config.NodeId)
	}
	n.timerRunning = false
	n.pendingRequests = make(map[string]*Configurations.Request)
	n.timerMu.Unlock()

	n.logPrintf("[ENTER-VIEW] Node %d: Successfully entered NEW VIEW v=%d\n", n.Config.NodeId, newView)
	// Flush any buffered client requests to the new primary
	go n.flushBufferedClientRequests()
}

// flushBufferedClientRequests forwards buffered client requests to the primary after a view change
func (n *NodeService) flushBufferedClientRequests() {
	n.bufferedMu.Lock()
	if len(n.bufferedClientRequests) == 0 {
		n.bufferedMu.Unlock()
		return
	}
	// snapshot and clear
	toSend := make([]Configurations.Request, 0, len(n.bufferedClientRequests))
	for _, r := range n.bufferedClientRequests {
		toSend = append(toSend, r)
	}
	n.bufferedClientRequests = make(map[string]Configurations.Request)
	n.bufferedMu.Unlock()

	primary := n.primaryForView(n.Config.View)
	addr := fmt.Sprintf("127.0.0.1:%d", 8000+primary)
	for _, r := range toSend {
		req := r
		go func() {
			c, err := rpc.Dial("tcp", addr)
			if err != nil {
				n.logPrintf("[ENTER-VIEW] Node %d: Failed to dial primary n%d for buffered request: %v\n", n.Config.NodeId, primary, err)
				return
			}
			defer c.Close()
			var ack Configurations.Reply
			_ = c.Call("NodeService.ClientRequest", req, &ack)
			n.logPrintf("[ENTER-VIEW] Node %d: Forwarded buffered request (%s->%s amt=%d t=%d) to n%d\n", n.Config.NodeId, req.Txn.Sender, req.Txn.Receiver, req.Txn.Amount, req.Timestamp, primary)
		}()
	}
}

// NewView handles incoming NEW-VIEW messages from primary
func (n *NodeService) NewView(nv Configurations.NewView, reply *string) error {
	// Check if node is live
	if !n.Active {
		//n.logPrintf("[Node %d] node is failed, not processing NewView\n", n.Config.NodeId)
		*reply = "node_failed"
		return nil
	}
	n.logPrintf("[NEW-VIEW-RCV] Node %d: Received NEW-VIEW v=%d (current_view=%d)\n", n.Config.NodeId, nv.V, n.Config.View)

	// Step 1: Verify NEW-VIEW came from correct primary
	expectedPrimary := n.primaryForView(nv.V)
	n.logPrintf("[NEW-VIEW-RCV] Node %d: Expected primary for v=%d is n%d\n", n.Config.NodeId, nv.V, expectedPrimary)
	// Verify signature over complete NewView message
	msgDigest := Configurations.ComputeMessageDigest(nv)
	if !Configurations.VerifySignature(nv.Sig, msgDigest, n.publicKeys[expectedPrimary]) {
		n.logPrintf("[NEW-VIEW-RCV] Node %d: INVALID signature from n%d for NEW-VIEW v=%d - DROPPED\n", n.Config.NodeId, expectedPrimary, nv.V)
		*reply = "dropped"
		return nil
	}
	n.logPrintf("[NEW-VIEW-RCV] Node %d: NEW-VIEW signature verified from n%d\n", n.Config.NodeId, expectedPrimary)

	// Step 2: Validate ViewChange messages in V_set
	n.logPrintf("[NEW-VIEW-RCV] Node %d: Validating %d ViewChange messages in V_set\n", n.Config.NodeId, len(nv.V_set))
	if !n.validateViewChangeMessages(nv.V_set, nv.V) {
		n.logPrintf("[NEW-VIEW-RCV] Node %d: V_set validation FAILED - DROPPED\n", n.Config.NodeId)
		*reply = "dropped"
		return nil
	}
	n.logPrintf("[NEW-VIEW-RCV] Node %d: V_set validation PASSED\n", n.Config.NodeId)

	// Step 3: Verify correctness of O set by recomputing
	n.logPrintf("[NEW-VIEW-RCV] Node %d: Verifying O_set correctness (%d PrePrepares)\n", n.Config.NodeId, len(nv.O))
	if !n.verifyOSetCorrectness(nv.O, nv.V_set, nv.V) {
		n.logPrintf("[NEW-VIEW-RCV] Node %d: O_set verification FAILED - DROPPED\n", n.Config.NodeId)
		*reply = "dropped"
		return nil
	}
	n.logPrintf("[NEW-VIEW-RCV] Node %d: O_set verification PASSED\n", n.Config.NodeId)
	// Debug: print summary of NEW-VIEW received
	n.logNewViewSummary("RCV", nv)

	// Step 4: Accept NEW-VIEW and enter new view
	n.logPrintf("[NEW-VIEW-RCV] Node %d: NEW-VIEW ACCEPTED! Entering view %d\n", n.Config.NodeId, nv.V)
	// Clear view-change mode before processing further messages so we don't reject aggregated traffic
	n.viewChangeTimerMu.Lock()
	n.IsInViewChange = false
	n.viewChangeTimerMu.Unlock()
	n.enterNewView(nv.V, nv.O)
	// Step 5: Stop view change timer since we received valid NEW-VIEW
	n.viewChangeTimerMu.Lock()
	if n.viewChangeTimer != nil {
		n.viewChangeTimer.Stop()
		n.viewChangeTimer = nil
		n.logPrintf("[NEW-VIEW-RCV] Node %d: Stopped NEW-VIEW wait timer\n", n.Config.NodeId)
	}
	n.waitingForNewView = false
	n.viewChangeTimerMu.Unlock()

	// Record NEW-VIEW for later inspection
	n.newViewsMu.Lock()
	n.newViewsLog = append(n.newViewsLog, nv)
	n.newViewsMu.Unlock()
	// Step 6: Multicast prepare for each message in O
	n.logPrintf("[NEW-VIEW-RCV] Node %d: Broadcasting prepares for %d PrePrepares in O_set\n", n.Config.NodeId, len(nv.O))
	n.broadcastPreparesForNewView(nv.O)

	n.logPrintf("[NEW-VIEW-RCV] Node %d: Successfully entered view %d\n", n.Config.NodeId, nv.V)
	*reply = "accepted"
	return nil
}

// validateViewChangeMessages validates ViewChange messages for correctness
func (n *NodeService) validateViewChangeMessages(viewChanges []Configurations.ViewChange, newView int) bool {
	if len(viewChanges) < Configurations.ThresholdSignatures-1 { //recent change, we reduced view change thrd to 2f, since we are not sending self view change in v set we will not have our own view change
		return false
	}

	for _, vc := range viewChanges {
		// Check view number
		if vc.V != newView {

			return false
		}
		// Verify signature over complete ViewChange message
		msgDigest := Configurations.ComputeMessageDigest(vc)
		if !Configurations.VerifySignature(vc.Sig, msgDigest, n.publicKeys[vc.I]) {
			return false
		}
	}

	return true
}

// verifyOSetCorrectness verifies O set by recomputing it like primary did
func (n *NodeService) verifyOSetCorrectness(oSet []Configurations.PrePrepare, viewChanges []Configurations.ViewChange, newView int) bool {
	// Recompute what O should be
	minS, maxS := n.computeSequenceRange(viewChanges)
	expectedO := n.generatePrePrepares(newView, minS, maxS, viewChanges)

	// Compare lengths
	if len(oSet) != len(expectedO) {

		return false
	}

	// Compare each PrePrepare
	for i, pp := range oSet {
		expected := expectedO[i]
		if pp.View != expected.View || pp.SeqNum != expected.SeqNum || !bytes.Equal(pp.Digest, expected.Digest) {

			return false
		}
	}

	return true
}

// broadcastPreparesForNewView sends prepare messages to collector for each PrePrepare in O
func (n *NodeService) broadcastPreparesForNewView(prePrepares []Configurations.PrePrepare) {
	for _, pp := range prePrepares {
		// Create and sign prepare message with BLS
		prepare := Configurations.Prepare{
			View:      pp.View,
			SeqNum:    pp.SeqNum,
			Digest:    pp.Digest,
			Id:        n.Config.NodeId,
			Signature: nil, // Will be set after computing message digest
		}
		// Compute digest over complete Prepare message
		msgDigest := Configurations.ComputeMessageDigest(prepare)
		sig, err := Configurations.SignWithBLS(msgDigest, n.priv, n.pub)
		if err != nil {
			continue
		}
		// ATTACK: invalid signature forging for Prepare_1 (BLS) in new view
		if n.IsByzantine && n.AttackCfg.Sign && len(sig) > 0 {
			sig[0] ^= 0xFF
			n.logPrintf("[ATTACK-sign] Node %d: forging invalid Prepare_1 (new view) v=%d s=%d\n", n.Config.NodeId, pp.View, pp.SeqNum)
		}
		prepare.Signature = sig

		// Add to own log
		n.logMu.Lock()
		key := fmt.Sprintf("%d_%d", pp.View, pp.SeqNum)
		if n.log[key] == nil {
			n.log[key] = &LogEntry{}
		}
		// Note: Individual prepare will be collected by Prepare_1 handler
		//n.log[key].Prepare = &prepare
		n.logMu.Unlock()
		n.logPrintf("[NEW-VIEW] Node %d: Added Prepare to log v=%d seq=%d\n", n.Config.NodeId, pp.View, pp.SeqNum)
		// Send to collector (primary) only
		if n.IsByzantine && n.AttackCfg.Crash {
			n.logPrintf("[ATTACK-crash] Node %d: suppressing Prepare_1 (new view) v=%d s=%d\n", n.Config.NodeId, pp.View, pp.SeqNum)
			continue
		}
		n.sendToCollector("NodeService.Prepare_1", prepare)
	}
}

func (n *NodeService) broadcastViewChange(vc Configurations.ViewChange) {
	n.viewChangeTimerMu.Lock()
	n.IsInViewChange = true
	n.viewChangeTimerMu.Unlock()
	n.logPrintf("Node %d: Entering VIEW CHANGE mode\n", n.Config.NodeId)

	// Suspend any in-flight request timer while we wait for NEW-VIEW.
	// This ensures the NEW-VIEW wait (with exponential backoff) governs
	// escalation, rather than the per-request timeout from the previous view.
	n.timerMu.Lock()
	if n.requestTimer != nil {
		n.requestTimer.Stop()
		n.requestTimer = nil
		n.logPrintf("[VIEW-CHANGE] Node %d: Stopped request timer during VC\n", n.Config.NodeId)
	}
	n.timerRunning = false
	// Keep pendingRequests as-is; they will be cleared on enterNewView.
	n.timerMu.Unlock()

	n.broadcastRPC("NodeService.ViewChange", vc)
}

// sendToCollector sends an RPC call to the primary node only
func (n *NodeService) sendToCollector(rpcMethod string, arg interface{}) {
	configs := Configurations.DefaultConfigs()
	primary := n.primaryForView(n.Config.View)
	var primaryCfg Configurations.NodeConfig
	for _, cfg := range configs {
		if cfg.NodeId == primary {
			primaryCfg = cfg
			break
		}
	}
	// ATTACK-time: delay leader's sends (including self-dials) if enabled
	if n.IsByzantine && n.AttackCfg.TimeDelayMs > 0 && n.Config.NodeId == primary {
		delay := time.Duration(n.AttackCfg.TimeDelayMs) * time.Millisecond
		n.logPrintf("[ATTACK-time] Node %d: delaying %s by %v\n", n.Config.NodeId, rpcMethod, delay)
		time.Sleep(delay)
	}
	// ATTACK-dark: malicious node may drop sends to selected targets (primary)
	if n.IsByzantine && len(n.AttackCfg.DarkTargets) > 0 && containsInt(n.AttackCfg.DarkTargets, primaryCfg.NodeId) {
		n.logPrintf("[ATTACK-dark] Node %d: dropping %s to n%d\n", n.Config.NodeId, rpcMethod, primaryCfg.NodeId)
		return
	}
	addr := fmt.Sprintf("127.0.0.1:%d", primaryCfg.Port)
	go func(a, method string, aArg interface{}) {
		client, err := rpc.Dial("tcp", a)
		if err != nil {
			n.logPrintf("[Node %d] failed to dial primary %s for %s: %v\n", n.Config.NodeId, a, method, err)
			return
		}
		defer client.Close()
		var reply string
		if err := client.Call(method, aArg, &reply); err != nil {
			n.logPrintf("[Node %d] RPC call error to primary %s for %s: %v\n", n.Config.NodeId, a, method, err)
		}
	}(addr, rpcMethod, arg)
}

// SetAttackConfigRPC sets the attack configuration for this node (per set)
func (n *NodeService) SetAttackConfigRPC(cfg Configurations.AttackConfig, reply *string) error {
	n.AttackCfg = cfg
	n.logPrintf("Node %d: AttackConfig updated Sign=%v Crash=%v Dark=%v TimeDelayMs=%d Equiv=%v\n",
		n.Config.NodeId, cfg.Sign, cfg.Crash, cfg.DarkTargets, cfg.TimeDelayMs, cfg.EquivocationTargets)
	// New crash semantics: treat crash as node failure for the set
	if cfg.Crash {
		n.logPrintf("[ATTACK-crash] Node %d: Activating crash -> marking node FAILED and stopping timers\n", n.Config.NodeId)
		// Mark node as failed
		n.UpdateLiveStatus(false)
		// Stop request timer if running
		n.timerMu.Lock()
		if n.requestTimer != nil {
			n.requestTimer.Stop()
		}
		n.timerRunning = false
		n.timerMu.Unlock()
		// Stop view-change wait timer if running
		n.viewChangeTimerMu.Lock()
		if n.viewChangeTimer != nil {
			n.viewChangeTimer.Stop()
			n.viewChangeTimer = nil
		}
		n.waitingForNewView = false
		n.viewChangeTimerMu.Unlock()
	}
	*reply = "ok"
	return nil
}

// broadcastRPC is a generic helper to broadcast an RPC call (method) with
// the provided argument to all configured nodes. It prints dial errors so
// unreachable peers are visible in logs.
func (n *NodeService) broadcastRPC(rpcMethod string, arg interface{}) {
	// ATTACK-time: delay leader's broadcasts if enabled
	if n.IsByzantine && n.AttackCfg.TimeDelayMs > 0 && n.Config.NodeId == n.primaryForView(n.Config.View) {
		delay := time.Duration(n.AttackCfg.TimeDelayMs) * time.Millisecond
		n.logPrintf("[ATTACK-time] Node %d: delaying %s by %v\n", n.Config.NodeId, rpcMethod, delay)
		time.Sleep(delay)
	}
	configs := Configurations.DefaultConfigs()
	for _, cfg := range configs {
		// do not send the RPC to ourselves; only other nodes should receive it
		if cfg.NodeId == n.Config.NodeId {
			continue
		}
		// ATTACK-dark: malicious node may drop sends to selected targets
		if n.IsByzantine && len(n.AttackCfg.DarkTargets) > 0 && containsInt(n.AttackCfg.DarkTargets, cfg.NodeId) {
			n.logPrintf("[ATTACK-dark] Node %d: dropping %s to n%d\n", n.Config.NodeId, rpcMethod, cfg.NodeId)
			continue
		}
		// ATTACK-equivocation: malicious leader sends PrePrepare with seq-1 to target nodes
		sendArg := arg
		if rpcMethod == "NodeService.PrePrepare" && n.IsByzantine && n.Config.NodeId == n.primaryForView(n.Config.View) && len(n.AttackCfg.EquivocationTargets) > 0 {
			if pre, ok := arg.(Configurations.PrePrepare); ok {
				if containsInt(n.AttackCfg.EquivocationTargets, cfg.NodeId) {
					alt := pre
					// Use seq-1 for targets
					alt.SeqNum = pre.SeqNum - 1
					// Re-sign with ECDSA for altered message
					md := Configurations.ComputeMessageDigest(alt)
					sig, err := Configurations.SignDigest(md, n.priv)
					if err == nil {
						// If sign attack also enabled, forge it consistently
						if n.AttackCfg.Sign && len(sig) > 0 {
							sig[0] ^= 0xFF
						}
						alt.Signature = sig
						sendArg = alt
						n.logPrintf("[ATTACK-equiv] Node %d: sending PrePrepare seq=%d to n%d (targets)\n", n.Config.NodeId, alt.SeqNum, cfg.NodeId)
					}
				} else {
					// Non-targets get the original pre (already signed)
					n.logPrintf("[ATTACK-equiv] Node %d: sending PrePrepare seq=%d to n%d (others)\n", n.Config.NodeId, pre.SeqNum, cfg.NodeId)
				}
			}
		}
		addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
		n.logPrintf("[DBG-Send] Node %d: dialing n%d for %s\n", n.Config.NodeId, cfg.NodeId, rpcMethod)
		go func(a, method string, aArg interface{}) {
			client, err := rpc.Dial("tcp", a)
			if err != nil {
				n.logPrintf("[Node %d] failed to dial %s for %s: %v\n", n.Config.NodeId, a, method, err)
				return
			}
			defer client.Close()
			var reply string
			if err := client.Call(method, aArg, &reply); err != nil {
				n.logPrintf("[Node %d] RPC call error to %s for %s: %v\n", n.Config.NodeId, a, method, err)
			} else {
				n.logPrintf("[DBG-Reply] Node %d: %s -> %s reply=%s\n", n.Config.NodeId, method, a, reply)
			}
		}(addr, rpcMethod, sendArg)
	}
}

// refreshRequestTimer safely refreshes the per-request timer while making progress
func (n *NodeService) refreshRequestTimer() {
	// Refresh per-request timer when making progress to avoid spurious timeouts
	n.timerMu.Lock()
	defer n.timerMu.Unlock()
	if n.IsInViewChange {
		return
	}
	if len(n.pendingRequests) == 0 {
		return
	}
	if n.requestTimer != nil {
		n.requestTimer.Reset(n.timerDuration)
		n.timerRunning = true
	} else {
		n.requestTimer = time.AfterFunc(n.timerDuration, func() { n.onRequestTimeout() })
		n.timerRunning = true
	}
}

// SetLiveNodes sets the Active status for nodes based on the live nodes set
// func SetLiveNodes(liveNodes []int) {
// 	configs := Configurations.DefaultConfigs()
// 	for _, cfg := range configs {
// 		isLive := false
// 		for _, liveNodeId := range liveNodes {
// 			if cfg.NodeId == liveNodeId {
// 				isLive = true
// 				break
// 			}
// 		}
// 		// This would need to be applied to actual running nodes
// 		// For now, this is just a helper function
// 		fmt.Printf("Node %d live status: %v\n", cfg.NodeId, isLive)
// 	}
// }

// SetByzantineNodes sets the IsByzantine status for nodes based on the byzantine nodes set
// func SetByzantineNodes(byzantineNodes []int) {
// 	configs := Configurations.DefaultConfigs()
// 	for _, cfg := range configs {
// 		isByzantine := false
// 		for _, byzantineNodeId := range byzantineNodes {
// 			if cfg.NodeId == byzantineNodeId {
// 				isByzantine = true
// 				break
// 			}
// 		}
// 		// This would need to be applied to actual running nodes
// 		// For now, this is just a helper function
// 		fmt.Printf("Node %d byzantine status: %v\n", cfg.NodeId, isByzantine)
// 	}
// }

// UpdateLiveStatus updates the Active status of this node
func (n *NodeService) UpdateLiveStatus(isLive bool) {
	n.Active = isLive
	if isLive {
		n.logPrintf("Node %d: Status changed to LIVE\n", n.Config.NodeId)
	} else {
		n.logPrintf("Node %d: Status changed to FAILED\n", n.Config.NodeId)
	}
}

// UpdateByzantineStatus updates the IsByzantine status of this node
func (n *NodeService) UpdateByzantineStatus(isByzantine bool) {
	n.IsByzantine = isByzantine
	if isByzantine {
		n.logPrintf("Node %d: Status changed to BYZANTINE\n", n.Config.NodeId)
	} else {
		n.logPrintf("Node %d: Status changed to NON-BYZANTINE\n", n.Config.NodeId)
	}
}

// SetLiveStatusRPC is an RPC method to set the live status of this node
func (n *NodeService) SetLiveStatusRPC(isLive bool, reply *string) error {
	n.UpdateLiveStatus(isLive)
	*reply = "ok"
	return nil
}

// SetByzantineStatusRPC is an RPC method to set the byzantine status of this node
func (n *NodeService) SetByzantineStatusRPC(isByzantine bool, reply *string) error {
	n.UpdateByzantineStatus(isByzantine)
	*reply = "ok"
	return nil
}

// initDatabase initializes the SQLite database for this node
func (n *NodeService) initDatabase() error {
	// Create database directory
	dbDir := "Database"
	if err := os.MkdirAll(dbDir, 0755); err != nil {
		return fmt.Errorf("failed to create database directory: %v", err)
	}

	// Delete existing database file to ensure fresh start
	dbPath := fmt.Sprintf("%s/node_%d.db", dbDir, n.Config.NodeId)
	os.Remove(dbPath)

	// Open database connection
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return fmt.Errorf("failed to open database: %v", err)
	}
	n.db = db

	// Create accounts table
	createTable := `
	CREATE TABLE IF NOT EXISTS accounts (
		sender TEXT PRIMARY KEY,
		balance INTEGER NOT NULL
	);
	`
	if _, err := n.db.Exec(createTable); err != nil {
		return fmt.Errorf("failed to create accounts table: %v", err)
	}

	// Initialize accounts with 10 units each
	n.initializeAccounts()
	//n.logPrintf("[Node %d] Database initialized at %s\n", n.Config.NodeId, dbPath)
	return nil
}

// initializeAccounts sets up initial balances for all accounts
func (n *NodeService) initializeAccounts() {
	accounts := []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"}
	for _, account := range accounts {
		_, err := n.db.Exec("INSERT OR REPLACE INTO accounts (sender, balance) VALUES (?, ?)", account, 10)
		if err != nil {
			n.logPrintf("[Node %d] Failed to initialize account %s: %v\n", n.Config.NodeId, account, err)
		}
	}
	n.logPrintf("Node %d: Database initialized\n", n.Config.NodeId)
}

// getBalance retrieves the balance for a given sender
func (n *NodeService) getBalance(sender string) (int, error) {
	var balance int
	err := n.db.QueryRow("SELECT balance FROM accounts WHERE sender = ?", sender).Scan(&balance)
	if err == sql.ErrNoRows {
		return 0, fmt.Errorf("account not found")
	}
	return balance, err
}

// updateBalance updates the balance for a given sender
func (n *NodeService) updateBalance(sender string, newBalance int) error {
	_, err := n.db.Exec("UPDATE accounts SET balance = ? WHERE sender = ?", newBalance, sender)
	return err
}

// executeTransaction executes a transaction and updates the database
func (n *NodeService) executeTransaction(txn Configurations.Transaction) (bool, string) {
	// Check if it's a null transaction
	if txn.Sender == "null" || txn.Receiver == "null" {
		n.logPrintf("Node %d: Executing null transaction\n", n.Config.NodeId)
		return true, "Null transaction executed successfully"
	}

	// Get sender balance
	senderBalance, err := n.getBalance(txn.Sender)
	if err != nil {

		return false, "Account not found"
	}

	// Check sufficient balance
	if senderBalance < txn.Amount {

		return false, "Insufficient balance"
	}

	// Get receiver balance
	receiverBalance, err := n.getBalance(txn.Receiver)
	if err != nil {

		return false, "Receiver account not found"
	}

	// Update balances
	if err := n.updateBalance(txn.Sender, senderBalance-txn.Amount); err != nil {

		return false, "Failed to update sender balance"
	}

	if err := n.updateBalance(txn.Receiver, receiverBalance+txn.Amount); err != nil {

		return false, "Failed to update receiver balance"
	}

	n.logPrintf("Node %d: Transaction %s->%s %d executed\n", n.Config.NodeId, txn.Sender, txn.Receiver, txn.Amount)
	return true, "Transaction executed successfully"
}

// PrintDB prints the current state of the database in a simple table format
func (n *NodeService) PrintDB() {
	rows, err := n.db.Query("SELECT sender, balance FROM accounts ORDER BY sender")
	if err != nil {
		fmt.Printf("[Node %d] Failed to query database: %v\n", n.Config.NodeId, err)
		return
	}
	defer rows.Close()

	fmt.Printf("\n=== Node %d Database ===\n", n.Config.NodeId)
	fmt.Printf("Account | Balance\n")
	fmt.Printf("--------|--------\n")

	for rows.Next() {
		var sender string
		var balance int
		if err := rows.Scan(&sender, &balance); err != nil {
			continue
		}
		fmt.Printf("   %s    |   %2d\n", sender, balance)
	}
	fmt.Printf("========================\n\n")
}

// GetAccountBalance is an RPC method to query account balance
func (n *NodeService) GetAccountBalance(sender string, reply *int) error {
	if !n.Active {
		//n.logPrintf("[Node %d] node is failed, not processing GetAccountBalance\n", n.Config.NodeId)
		return fmt.Errorf("node is failed")
	}

	balance, err := n.getBalance(sender)
	if err != nil {

		return err
	}

	*reply = balance

	return nil
}

// FlushState clears all node state for fresh start
func (n *NodeService) FlushState(flush bool, reply *string) error {
	n.logMu.Lock()
	defer n.logMu.Unlock()

	// Clear all logs and state
	n.log = make(map[string]*LogEntry)
	n.accepted = make(map[int]map[int][]byte)
	n.viewChangeMessages = make(map[int]map[int]Configurations.ViewChange)
	n.pendingRequests = make(map[string]*Configurations.Request)
	n.viewChangeInitiated = make(map[int]bool)
	n.loggedTxns = make(map[string]bool)
	// Reset NEW-VIEW record
	n.newViewsMu.Lock()
	n.newViewsLog = nil
	n.newViewsMu.Unlock()
	n.receivedViewChanges = make(map[int][]Configurations.ViewChange)
	n.processedViewChanges = make(map[string]bool)

	// Reset collector state
	n.prepareCollectors = make(map[string]*Configurations.SignatureCollector)
	n.commitCollectors = make(map[string]*Configurations.SignatureCollector)
	n.viewChangeCollectors = make(map[string]*Configurations.SignatureCollector)
	n.checkpointCollectors = make(map[string]*Configurations.SignatureCollector)

	// Reset client reply caches to avoid timestamp-based drops
	n.Config.TxnsProcessed = make(map[*Configurations.Request]Configurations.Reply)
	n.Config.LastReply = make(map[string]Configurations.Reply)

	// Reset database to initial state
	n.initializeAccounts()

	// Reset counters
	n.lastSeq = 0
	n.Config.LastExecuted = 0
	n.lastStableCheckpoint = 0
	n.lowWatermark = 0

	// Reset view and view change state
	n.Config.View = 1
	n.IsInViewChange = false
	// reset attack configuration
	n.AttackCfg = Configurations.AttackConfig{}

	// Stop any running timer
	n.timerMu.Lock()
	if n.requestTimer != nil {
		n.requestTimer.Stop()
	}
	n.timerRunning = false
	n.timerMu.Unlock()

	// Stop any view-change wait timers
	n.viewChangeTimerMu.Lock()
	if n.viewChangeTimer != nil {
		n.viewChangeTimer.Stop()
		n.viewChangeTimer = nil
	}
	n.waitingForNewView = false
	n.timeoutMultiplier = 1
	n.viewChangeTimerMu.Unlock()

	n.logPrintf("Node %d: State flushed\n", n.Config.NodeId)
	*reply = "ok"
	return nil
}

// Start reads the active node id from os.Args and starts the node.
// Usage: program <nodeId> [liveNodes] [byzantineNodes]
func Start() {
	args := os.Args
	if len(args) < 2 {
		fmt.Println("usage: program <nodeId>")
		return
	}
	id, err := strconv.Atoi(args[1])
	if err != nil {
		fmt.Println("nodeId must be an integer")
		return
	}

	configs := Configurations.DefaultConfigs()
	var cfg Configurations.NodeConfig
	found := false
	for _, c := range configs {
		if c.NodeId == id {
			cfg = c
			found = true
			break
		}
	}
	if !found {
		fmt.Printf("node %d not found in configurations\n", id)
		return
	}
	node := &NodeService{Config: cfg, Active: true, IsByzantine: false}
	// initialize Config maps
	node.Config.TxnsProcessed = make(map[*Configurations.Request]Configurations.Reply)
	node.Config.LastReply = make(map[string]Configurations.Reply)
	// initialize accepted map and window/watermarks
	node.accepted = make(map[int]map[int][]byte)
	node.lowWatermark = 0
	node.lastSeq = 0
	node.windowSize = 30
	node.Config.LastExecuted = 0
	// initialize log
	node.log = make(map[string]*LogEntry)
	node.lastStableCheckpoint = 0
	// initialize view change tracking (per-view buckets)
	node.viewChangeMessages = make(map[int]map[int]Configurations.ViewChange)
	// initialize non-primary view change tracking
	node.receivedViewChanges = make(map[int][]Configurations.ViewChange)
	node.baseTimeout = 3 * time.Second
	node.timeoutMultiplier = 1
	node.waitingForNewView = false
	// Request timer duration (per-request). Increased to avoid mid-pipeline expiry under load
	node.timerDuration = 6 * time.Second
	// initialize pending requests map
	node.pendingRequests = make(map[string]*Configurations.Request)
	// initialize BLS signature collectors
	node.prepareCollectors = make(map[string]*Configurations.SignatureCollector)
	node.commitCollectors = make(map[string]*Configurations.SignatureCollector)
	node.viewChangeCollectors = make(map[string]*Configurations.SignatureCollector)
	node.checkpointCollectors = make(map[string]*Configurations.SignatureCollector)
	// initialize ViewChange deduplication
	node.processedViewChanges = make(map[string]bool)
	// initialize ViewChange initiation tracking
	node.viewChangeInitiated = make(map[int]bool)
	// initialize logged transactions tracking
	node.loggedTxns = make(map[string]bool)

	// Create Log directory if it doesn't exist
	if err := os.MkdirAll("Log", 0755); err != nil {
		fmt.Printf("Failed to create Log directory: %v\n", err)
	}

	// Create log file for this node
	logFileName := fmt.Sprintf("Log/log_%d.txt", cfg.NodeId)
	logFile, err := os.Create(logFileName)
	if err != nil {
		fmt.Printf("Failed to create log file %s: %v\n", logFileName, err)
	} else {
		node.logFile = logFile
	}

	// load keys from disk
	publicKeys, priv, pub, err := Configurations.LoadKeys("../../Configurations/keys", cfg.NodeId)
	if err != nil {
		node.logPrintf("[Node %d] warning: failed to load keys: %v\n", node.Config.NodeId, err)
	}
	node.publicKeys = publicKeys
	node.priv = priv
	node.pub = pub

	// load client keys from disk
	clientPublicKeys, err := Configurations.LoadClientKeys("../../Configurations/keys")
	if err != nil {
		node.logPrintf("[Node %d] warning: failed to load client keys: %v\n", node.Config.NodeId, err)
	}
	node.clientPublicKeys = clientPublicKeys

	// Initialize database
	if err := node.initDatabase(); err != nil {
		node.logPrintf("[Node %d] failed to initialize database: %v\n", node.Config.NodeId, err)
		return
	}

	node.logPrintf("Node %d: STARTED (view=%d, primary=n%d)\n", cfg.NodeId, node.Config.View, node.primaryForView(node.Config.View))
	// Start RPC listener in background and launch CLI menu
	go node.StartRPCListener()
	node.runCLIMenu()
}

// runCLIMenu provides an interactive menu on the node's terminal.
func (n *NodeService) runCLIMenu() {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println("\nNode Console - choose an option:")
		fmt.Println("0) Clear Screen")
		fmt.Println("1) PrintLog")
		fmt.Println("2) PrintDB")
		fmt.Println("3) PrintStatus (by sequence)")
		fmt.Println("4) PrintView (NEW-VIEW history)")
		fmt.Println("5) Exit")
		fmt.Print("> ")
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		switch line {
		case "0":
			n.clearScreen()
		case "1":
			n.printLogFile()
		case "2":
			n.PrintDB()
		case "3":
			fmt.Print("Enter sequence number: ")
			s, _ := reader.ReadString('\n')
			s = strings.TrimSpace(s)
			if seq, err := strconv.Atoi(s); err == nil {
				status := n.getSeqStatus(seq)
				fmt.Printf("Seq %d status: %s\n", seq, status)
			} else {
				fmt.Println("Invalid number")
			}
		case "4":
			n.printNewViews()
		case "5":
			fmt.Println("Exiting node console. Press Ctrl+C to stop node.")
			return
		default:
			fmt.Println("Invalid option")
		}
	}
}

func (n *NodeService) printLogFile() {
	path := fmt.Sprintf("Log/log_%d.txt", n.Config.NodeId)
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("Failed to read log file: %v\n", err)
		return
	}
	fmt.Print(string(b))
}

// getSeqStatus returns PP/P/C/E/X for a sequence number across any view
func (n *NodeService) getSeqStatus(seq int) string {
	n.logMu.Lock()
	defer n.logMu.Unlock()
	// Prefer highest status
	highest := "X"
	for key, entry := range n.log {
		var v, s int
		if _, err := fmt.Sscanf(key, "%d_%d", &v, &s); err == nil && s == seq {
			if entry.Executed || entry.Checkpointed {
				return "E" // Return E for both executed and checkpointed entries
			}
			if entry.Commit != nil {
				highest = maxStatus(highest, "C")
			}
			if entry.Prepare != nil {
				highest = maxStatus(highest, "P")
			}
			if entry.PrePrepare != nil {
				highest = maxStatus(highest, "PP")
			}
		}
	}
	return highest
}

func maxStatus(a, b string) string {
	order := map[string]int{"X": 0, "PP": 1, "P": 2, "C": 3, "E": 4}
	if order[b] > order[a] {
		return b
	}
	return a
}

func (n *NodeService) printNewViews() {
	n.newViewsMu.Lock()
	copies := make([]Configurations.NewView, len(n.newViewsLog))
	copy(copies, n.newViewsLog)
	n.newViewsMu.Unlock()
	if len(copies) == 0 {
		fmt.Println("No NEW-VIEW messages recorded.")
		return
	}
	for i, nv := range copies {
		fmt.Printf("NEW-VIEW #%d: v=%d, V_set=%d, O=%d\n", i+1, nv.V, len(nv.V_set), len(nv.O))
		fmt.Print("  V_set nodes: ")
		for idx, vc := range nv.V_set {
			if idx > 0 {
				fmt.Print(", ")
			}
			fmt.Printf("n%d(v=%d)", vc.I, vc.V)
		}
		fmt.Println()
		fmt.Print("  O seq: ")
		for idx, pp := range nv.O {
			if idx > 0 {
				fmt.Print(", ")
			}
			fmt.Printf("%d", pp.SeqNum)
		}
		fmt.Println()
	}
}

// clearScreen clears the terminal display in a cross-platform way
func (n *NodeService) clearScreen() {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd", "/c", "cls")
		cmd.Stdout = os.Stdout
		_ = cmd.Run()
		return
	}
	// ANSI escape sequence for POSIX terminals
	fmt.Print("\033[H\033[2J")
}
