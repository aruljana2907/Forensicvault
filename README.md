# ForensicVault

A digital forensics and evidence integrity platform. ForensicVault manages cases and evidence, keeps a chain of custody, and anchors evidence hashes on a local Ethereum blockchain. It also includes file carving, image tamper analysis and secure erasure tools.

> **Warning:** The erasure features permanently destroy data. Try them only on test files. The API has no authentication, so run it on your own machine and never expose it to a network.

## Features

- **Case and evidence management:** create and search cases, add evidence, and generate an HTML case report.
- **Integrity verification:** SHA-256 hashing, with re-verification to detect modified evidence.
- **Chain of custody:** record and view custody events for each piece of evidence.
- **Blockchain anchoring:** store evidence hashes and Merkle roots in the `EvidenceAnchor` smart contract.
- **File carving:** recover JPEG, PNG, PDF and ZIP files from raw disk images.
- **Tamper analysis:** Error Level Analysis (ELA), EXIF metadata checks and pixel anomaly detection.
- **Secure erasure:** file, folder and drive wiping (zero fill, random fill, DoD 5220.22-M, NIST 800-88 patterns), with audit logs and signed drive erasure certificates.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI, SQLAlchemy, SQLite |
| Frontend | React 18, Vite |
| Blockchain | Solidity, Hardhat 3, web3.py |
| Image analysis | Pillow |

## Project structure

```
backend/           FastAPI app (API routes, models, services)
frontend/          React user interface
blockchain/        Smart contract and deploy script
forensic_engine/   Hashing, file carving, tamper analysis
crypto_engine/     Merkle tree
erasure_engine/    Secure erasure and safety guards
storage/           Evidence, disk images, analysis output, logs
```

## Getting started

### Prerequisites

- Python 3.10 or later
- Node.js 22 or later
- Git

### 1. Clone the repository

```bash
git clone https://github.com/aruljana2907/Forensicvault.git
cd Forensicvault
```

### 2. Start the local blockchain

```bash
cd blockchain
npm install
npx hardhat compile
npx hardhat node
```

Keep this running. In a second terminal, deploy the contract:

```bash
cd blockchain
npx hardhat run scripts/deploy.js --network localhost
```

Copy the contract address that is printed.

### 3. Configure the backend

Create `backend/.env`:

```env
BLOCKCHAIN_RPC_URL=http://127.0.0.1:8545
EVIDENCE_ANCHOR_ADDRESS=<deployed contract address>
BLOCKCHAIN_PRIVATE_KEY=<a test account key printed by hardhat node>
```

Use only Hardhat test keys, never a real wallet key.

### 4. Run the backend

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux / macOS
pip install -r requirements.txt
uvicorn app.main:app --reload
```

On Linux or macOS, remove the `pywin32` line from `requirements.txt` first.

The API runs at `http://127.0.0.1:8000`, with interactive docs at `http://127.0.0.1:8000/docs`.

### 5. Run the frontend

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`.

## Usage

1. Create a case.
2. Add evidence by upload or from carved files.
3. Hash and verify the evidence.
4. Record custody events.
5. Anchor the hash on the blockchain.
6. Generate the case report.

The **Engine Operations** tab holds the carving, erasure and tamper analysis tools.

## Limitations

- Built for learning and demonstration, not for production or legal use.
- No user login or access control.
- The local Hardhat chain resets on restart, so redeploy the contract each time.
- Overwriting cannot guarantee erasure on SSDs, because of wear levelling.
- Tamper analysis results are indicators, not proof of manipulation.

## Author

**Janani Arul**, B.E. Cyber Security · [GitHub](https://github.com/aruljana2907)
