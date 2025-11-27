# LPBFT Consensus Protocol

This project is a Go implementation of a Byzantine Fault Tolerant (BFT) consensus protocol, specifically a variant of Practical Byzantine Fault Tolerance (PBFT) called LPBFT. It provides a robust framework for achieving consensus in a distributed system, even in the presence of byzantine (malicious or faulty) nodes.

The implementation includes the core three-phase consensus protocol, a view change mechanism, and advanced features such as Threshold Signatures (TSS) and state machine checkpointing.

## Features

- **LPBFT Consensus Core**: Implements the three-phase protocol (Pre-Prepare, Prepare, Commit) for ordered, atomic transaction processing.
- **View Change Protocol**: Allows the system to replace a faulty primary node and continue making progress.
- **Threshold Signatures (TSS)**: Utilizes Boneh-Lynn-Shacham (BLS) signatures to aggregate multiple signatures into a single, constant-size threshold signature. This reduces message complexity from O(n^2) to O(n).
- **State Machine Checkpointing**: Periodically creates stable checkpoints of the application state, allowing for garbage collection of the message log and reducing resource consumption.
- **SQLite-based State Management**: Uses an embedded SQLite database to maintain the application state (e.g., account balances).
- **Simulated Byzantine Attacks**: Includes configurable byzantine behaviors to test the protocol's resilience, such as forging signatures, crashing, or equivocating during consensus.

## Project Structure

- `App/`: Contains the entry points for the `client` and `node` applications.
- `Configurations/`: Defines shared data structures, configuration helpers, and cryptographic utilities (ECDSA, BLS).
- `Consensus/`: Implements the core consensus logic, including RPC handlers for the LPBFT protocol and the view change mechanism.
- `Input/`: Contains sample input data for the client.
- `Scripts/`: Includes helper scripts for generating cryptographic keys and starting the network locally.
- `go.mod`: Defines the Go module and its dependencies.

## How to Use

### Prerequisites

- Go (version 1.20 or later)
- PowerShell (for the start-up script on Windows)

### 1. Generate Keys

First, generate the necessary cryptographic keys (ECDSA and BLS key pairs) for all nodes and clients.

```sh
go run ./Scripts/generate_all_keys.go
```

This will populate the `Configurations/keys/` directory with the required `.pem` files.

### 2. Start the Nodes

Use the provided PowerShell script to start a network of 7 nodes. The script will open multiple terminal panes (if Windows Terminal is available) or separate windows.

```powershell
.\Scripts\start_nodes.ps1
```

### 3. Run the Client

In a separate terminal, run the client application. The client will read transactions from `Input/input.csv` and send them to the current primary node.

```sh
go run ./App/client
```

You can observe the log output from the nodes and the client to see the consensus protocol in action.

## Consensus Protocol Details

### Normal Operation (Three-Phase Protocol)

1.  **Client Request**: A client sends a signed request to the primary node.
2.  **Pre-Prepare**: The primary assigns a sequence number to the request and broadcasts a `Pre-Prepare` message to all backup nodes.
3.  **Prepare**: Upon receiving a `Pre-Prepare` message, backup nodes validate it and, if it's acceptable, broadcast a `Prepare` message to all other nodes. A node enters the "prepared" state once it has received a valid `Pre-prepare` and 2f matching `Prepare` messages from other nodes. In this implementation, this is optimized using a single threshold-signed `Prepare` message from the primary.
4.  **Commit**: Once a node is "prepared", it broadcasts a `Commit` message. A node enters the "committed" state and executes the request once it has collected 2f+1 `Commit` messages with a matching digest. This is also optimized using a single threshold-signed `Commit` message.
5.  **Reply**: The node sends a reply to the client. The client waits for f+1 identical replies to accept the result.

### View Change

If a client's request is not processed within a certain time, nodes will suspect the primary is faulty. This triggers a view change:
1.  A node starts a timer when it receives a request. If the request is not executed before the timer expires, the node broadcasts a `ViewChange` message for the next view.
2.  The primary of the new view collects 2f+1 `ViewChange` messages.
3.  The new primary then forms a `NewView` message, which includes the set of valid `ViewChange` messages and determines the set of requests (`O` set) that need to be re-proposed in the new view.
4.  The new primary broadcasts the `NewView` message, and the system resumes normal operation in the new view.

## Bonus Features

### Threshold Signatures (TSS)

To improve performance and reduce message overhead, this implementation uses BLS-based threshold signatures. Instead of each node broadcasting `Prepare` and `Commit` messages to all other nodes (O(n^2) complexity), each node sends its individual BLS signature to the primary.

The primary waits to collect 2f+1 signatures, aggregates them into a single, constant-size threshold signature, and then broadcasts a single message (`Prepare_2` or `Commit_2`) containing the aggregated signature. This reduces the broadcast phase from O(n^2) to O(n) messages.

### Checkpointing

To prevent the message log from growing indefinitely, the system uses checkpointing:
1.  Periodically (e.g., every 10 sequence numbers), nodes create a checkpoint that includes a digest of the current application state.
2.  Nodes broadcast `Checkpoint` messages containing this state digest, signed with their BLS key.
3.  When a node collects 2f+1 matching `Checkpoint` messages, it proves that a quorum of nodes has agreed on the state at that sequence number. This checkpoint is now considered stable.
4.  The node can then garbage-collect its log, deleting all message entries up to the sequence number of the stable checkpoint. This is done by advancing a "low watermark".

### Acknowledgement

AI code helper was used while development of the project in debugging, error resolving, building helper modules, and getting insights on some of the system design part. This readme.md file is generated by AI Generator to summarize the project. I would like to thank my classmate Akash Mani for some useful discussions over WhatsApp on queries regarding project.
