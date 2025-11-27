package Configurations

import (
	"crypto/sha256"
	"strconv"
)

type NodeConfig struct {
	View          int
	NodeId        int
	Port          int
	LastReply     map[string]Reply
	TxnsProcessed map[*Request]Reply
	LastExecuted  int
}

type Transaction struct {
	Sender   string
	Receiver string
	Amount   int
}

type Request struct {
	Txn       Transaction
	Timestamp int
	ReplyAddr string
	Signature []byte
}

type Reply struct {
	View         int
	NodeId       int
	Txn          Transaction
	Result       bool
	Timestamp    int
	Balance      int
	Signature    []byte
	BLSSignature []byte
}

type PrePrepare struct {
	View      int
	SeqNum    int
	Digest    []byte
	Signature []byte
	Request   Request
}

type Prepare struct {
	View      int
	SeqNum    int
	Digest    []byte
	Id        int
	Signature []byte
}

type Commit struct {
	View      int
	SeqNum    int
	Digest    []byte
	Id        int
	Signature []byte
}

type Checkpoint struct {
	SeqNum    int
	Digest    []byte
	Id        int
	Signature []byte
}

type LogEntry struct {
	Request            Request
	PrePrepare         *PrePrepare
	Prepare            *Prepare
	Commit             *Commit
	ViewChange         *ViewChange
	Checkpoint         *Checkpoint
	Executed           bool
	PreparedBroadcast  bool
	CommittedBroadcast bool
}

type PreparedSet struct {
	PrePrepare *PrePrepare
	Prepares   []Prepare
}

type ViewChange struct {
	V   int
	N   int
	C   *Checkpoint
	P   map[string]*PreparedSet
	I   int
	Sig []byte
}

type NewView struct {
	V     int
	V_set []ViewChange
	O     []PrePrepare
	Sig   []byte
}

type AttackConfig struct {
	Sign                bool
	Crash               bool
	DarkTargets         []int
	TimeDelayMs         int
	EquivocationTargets []int
}

type SignatureCollector struct {
	Signatures [][]byte
	Signers    []int
	Threshold  int
}

func NewSignatureCollector(threshold int) *SignatureCollector {
	return &SignatureCollector{
		Threshold: threshold,
	}
}

func (sc *SignatureCollector) AddSignature(signature []byte, nodeId int) {
	for _, id := range sc.Signers {
		if id == nodeId {
			return
		}
	}
	sc.Signatures = append(sc.Signatures, signature)
	sc.Signers = append(sc.Signers, nodeId)
}

func (sc *SignatureCollector) CanCreateThreshold() bool {
	return len(sc.Signatures) >= sc.Threshold
}

const (
	ByzantineFaultTolerance = 2
	ThresholdSignatures     = 5
)

func ComputeDigest(txn Transaction) []byte {
	h := sha256.New()
	h.Write([]byte(txn.Sender))
	h.Write([]byte(txn.Receiver))
	h.Write([]byte(strconv.Itoa(txn.Amount)))
	return h.Sum(nil)
}

func ComputeMessageDigest(message interface{}) []byte {
	h := sha256.New()

	switch msg := message.(type) {
	case PrePrepare:
		h.Write([]byte(strconv.Itoa(msg.View)))
		h.Write([]byte(strconv.Itoa(msg.SeqNum)))
		h.Write(msg.Digest)
	case Prepare:
		h.Write([]byte(strconv.Itoa(msg.View)))
		h.Write([]byte(strconv.Itoa(msg.SeqNum)))
		h.Write(msg.Digest)
		h.Write([]byte(strconv.Itoa(msg.Id)))
	case Commit:
		h.Write([]byte(strconv.Itoa(msg.View)))
		h.Write([]byte(strconv.Itoa(msg.SeqNum)))
		h.Write(msg.Digest)
		h.Write([]byte(strconv.Itoa(msg.Id)))
	case ViewChange:
		h.Write([]byte(strconv.Itoa(msg.V)))
		h.Write([]byte(strconv.Itoa(msg.N)))
		h.Write([]byte(strconv.Itoa(msg.I)))
		if msg.C != nil {
			h.Write([]byte(strconv.Itoa(msg.C.SeqNum)))
			h.Write(msg.C.Digest)
		}
	case NewView:
		h.Write([]byte(strconv.Itoa(msg.V)))
		for _, vc := range msg.V_set {
			h.Write([]byte(strconv.Itoa(vc.V)))
			h.Write([]byte(strconv.Itoa(vc.I)))
		}
		for _, pp := range msg.O {
			h.Write([]byte(strconv.Itoa(pp.View)))
			h.Write([]byte(strconv.Itoa(pp.SeqNum)))
			h.Write(pp.Digest)
		}
	case Checkpoint:
		h.Write([]byte(strconv.Itoa(msg.SeqNum)))
		h.Write(msg.Digest)
		h.Write([]byte(strconv.Itoa(msg.Id)))
	default:
		h.Write([]byte("unknown_message_type"))
	}

	return h.Sum(nil)
}

func ComputeNullDigest(seq int) []byte {
	h := sha256.New()
	h.Write([]byte("null"))
	h.Write([]byte("null"))
	h.Write([]byte("0"))
	h.Write([]byte(strconv.Itoa(seq)))
	return h.Sum(nil)
}

func CreateReplyMessageBytes(reply Reply) []byte {
	h := sha256.New()
	h.Write([]byte(strconv.Itoa(reply.View)))
	h.Write([]byte(strconv.Itoa(reply.NodeId)))
	h.Write([]byte(reply.Txn.Sender))
	h.Write([]byte(reply.Txn.Receiver))
	h.Write([]byte(strconv.Itoa(reply.Txn.Amount)))
	if reply.Result {
		h.Write([]byte("true"))
	} else {
		h.Write([]byte("false"))
	}
	h.Write([]byte(strconv.Itoa(reply.Timestamp)))
	return h.Sum(nil)
}

func DefaultConfigs() []NodeConfig {
	configs := make([]NodeConfig, 0, 7)
	basePort := 8000
	for i := 1; i <= 7; i++ {
		configs = append(configs, NodeConfig{
			View:   1,
			NodeId: i,
			Port:   basePort + i,
		})
	}
	return configs
}
