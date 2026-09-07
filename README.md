ForensicVault

Digital Forensics & Cryptographic Evidence Platform

ForensicVault is a full-stack digital forensics console that brings file recovery, secure sanitization, tamper detection, and cryptographically anchored chain-of-custody into a single audit-logged workspace. Built as an academic/prototype forensic toolkit with a sandboxed, terminal-styled interface.

⚠️ Academic prototype. Results should be independently validated before any real investigative or legal use.

Features
🗂️ Cases & Evidence

Case management with an evidence manifest, byte-offset tracking, and integrity hashes for every artifact attached to a case.

🔍 File Recovery & Carving

Recovers unallocated or orphaned files from raw disk streams using magic-byte header/footer signatures and structural validation. Supports automatic fragment reconstruction for split/fragmented files (JPEG, PNG, PDF, ZIP).

🧹 Secure File Erasure

Forensically sound in-place sanitization following DoD 5220.22-M (3-pass) and NIST SP 800-88 standards, with kernel fsync flush and persistent audit logging. Runs inside a strict filesystem sandbox by default, with an explicit opt-in for real local file targeting.

💽 Whole-Drive Sanitization

Runs the full multi-pass erasure workflow against a virtual drive and issues a signed certificate of sanitization upon completion.

🕵️ Tamper Analysis

Inspects EXIF metadata integrity (camera tags, software signatures, timestamp discrepancies) and performs Error Level Analysis (ELA) to expose digital splices, copy-move regions, and compression anomalies.

⛓️ Chain of Custody / Blockchain Anchoring

Custody timeline with cryptographic (Merkle tree) anchoring of evidence hashes, backed by a smart contract for tamper-evident, independently verifiable custody records.

Tech Stack
Layer	Technology
Frontend	React (Vite)
Backend API	Python (FastAPI / Uvicorn)
Forensic Engine	Python (custom carving, ELA, metadata analysis)
Erasure Engine	Python (multi-pass wipe patterns, drive/file/folder erasers)
Cryptographic Layer	Merkle tree anchoring (crypto_engine/merkle)
Blockchain	Solidity + Hardhat (TypeScript)
Local Database	SQLite
Project Structure
FORENSICVAULT/
├── backend/            # FastAPI backend, API routes, DB models
├── blockchain/          # Hardhat project — smart contracts for custody anchoring
├── crypto_engine/
│   └── merkle/          # Merkle tree hashing & anchoring logic
├── erasure_engine/       # Secure wipe patterns, file/folder/drive erasers, verification
├── forensic_engine/
│   ├── carving/          # File carving & signature detection
│   └── tamper_analysis/  # EXIF metadata + Error Level Analysis
├── frontend/             # React + Vite UI
├── scratch/              # Test/verification scripts
└── storage/              # Runtime output (sandboxed, gitignored)
Getting Started
Prerequisites
Node.js (for frontend + blockchain)
Python 3.10+ (for backend/engines)
npm / pip
1. Clone the repo
bash
git clone https://github.com/aruljana2907/Forensicvault.git
cd Forensicvault
2. Backend setup
bash
cd backend
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # macOS/Linux
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
3. Frontend setup
bash
cd frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
4. (Optional) Blockchain / smart contracts
bash
cd blockchain
npm install
npx hardhat compile

Once both servers are running, open the frontend at http://127.0.0.1:5173 — it connects to the backend API at http://127.0.0.1:8000.

Safety Notes
Sandbox by default: Secure File Erasure operations are restricted to storage/erasure_sandbox/ via strict path boundary validation. Real project files and system partitions are shielded from modification unless the "Real Local System File" mode is explicitly selected.
Destructive mode warning: Real-filesystem erasure is irreversible. Always confirm the target path against the case record before executing.
Findings from Tamper Analysis (ELA, metadata checks) are possible manipulation indicators, not definitive proof — independent validation is required.
License

This project was built for academic/demonstration purposes. Add a license of your choice here (MIT, Apache 2.0, etc.) if you intend to distribute it further.
