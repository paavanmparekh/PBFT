# Linear BFT Consensus (LPBFT)

<!-- Tech Stack Badges -->
![Go](https://img.shields.io/badge/Go-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![BFT](https://img.shields.io/badge/Consensus-PBFT-FF4081?style=for-the-badge)
![Cryptography](https://img.shields.io/badge/Crypto-Threshold_Sig-success?style=for-the-badge&logo=gnu-privacy-guard&logoColor=white)
![Security](https://img.shields.io/badge/Security-Byzantine_Fault_Tolerance-red?style=for-the-badge)

## 📌 Introduction

This project implements **LPBFT**, a robust variant of the **Practical Byzantine Fault Tolerance (PBFT)** protocol in Go. It allows a distributed network to reach consensus even when up to `f` nodes (where `n=3f+1`) are malicious or failing.

The implementation is optimized for scalability using **Threshold Signatures (TSS)** and includes advanced features like state checkpointing and view changes.

## 🚀 Key Features

*   **Byzantine Fault Tolerance**: Resilient to malicious attacks (equivocation, forgery, silence).
*   **Threshold Signatures (BLS)**: Reduces message complexity from **O(n²)** to **O(n)** by aggregating signatures.
*   **View Change Protocol**: Ensures liveness by replacing faulty leaders automatically.
*   **State Checkpointing**: Efficient log garbage collection to maintain stable storage.
*   **Simulated Attacks**: Built-in scenarios to test resilience against various Byzantine behaviors.

## 📂 Project Structure

```bash
PBFT/
├── App/                # Client and Node Entrypoints
├── Consensus/          # Core PBFT Logic (PrePrepare, Prepare, Commit)
├── Configurations/     # Cryptographic utilities (BLS, ECDSA) & Configs
├── Scripts/            # Key generation & Startup scripts
└── Input/              # Transaction data
```

## ⚡ How to Setup and Run

### Prerequisites
*   Go 1.20+
*   PowerShell (for easy startup script)

### Steps

1.  **Generate Keys**
    Generate cryptographic keys (ECDSA & BLS) for all nodes.
    ```bash
    go run ./Scripts/generate_all_keys.go
    ```
    *This populates `Configurations/keys/`.*

2.  **Start the Network**
    Launch a local cluster of 7 nodes using the helper script.
    ```powershell
    .\Scripts\start_nodes.ps1
    ```

3.  **Run the Client**
    In a separate terminal, start the client to send commands.
    ```bash
    go run ./App/client
    ```

## 🧠 Consensus Protocol Flow

1.  **Request**: Client sends operation to Primary.
2.  **Pre-Prepare**: Primary assigns sequence number & broadcasts.
3.  **Prepare**: Backups validate & sign (TSS aggregation).
4.  **Commit**: Nodes verify quorum & commit (TSS aggregation).
5.  **Reply**: Nodes respond to Client.

## 🤝 Acknowledgements

*   Developed using AI assistance for debugging and cryptographic implementation details.
*   Thanks to Akash Mani for valuable discussions.
