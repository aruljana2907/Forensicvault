/**
 * ForensicVault Frontend API Client.
 * Connects to the FastAPI backend via Vite proxy (/api -> http://127.0.0.1:8000).
 */

const API_BASE = '/api';

/**
 * Check backend health status.
 */
export async function checkHealth() {
  try {
    const res = await fetch(`${API_BASE}/health`);
    if (!res.ok) throw new Error(`HTTP error ${res.status}`);
    return await res.json();
  } catch (err) {
    console.error('Health check failed:', err);
    return null;
  }
}

/**
 * Fetch all forensic cases.
 */
export async function fetchCases() {
  const res = await fetch(`${API_BASE}/cases/`);
  if (!res.ok) {
    throw new Error(`Failed to fetch cases: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Fetch a single case by ID.
 */
export async function fetchCase(caseId) {
  const res = await fetch(`${API_BASE}/cases/${caseId}`);
  if (!res.ok) {
    throw new Error(`Failed to fetch case #${caseId}: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Fetch all evidence items belonging to a specific case.
 */
export async function fetchCaseEvidence(caseId) {
  const res = await fetch(`${API_BASE}/cases/${caseId}/evidence`);
  if (!res.ok) {
    throw new Error(`Failed to fetch evidence for case #${caseId}: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Fetch the custody timeline for a specific evidence item.
 */
export async function fetchEvidenceCustody(evidenceId) {
  const res = await fetch(`${API_BASE}/evidence/${evidenceId}/custody`);
  if (!res.ok) {
    throw new Error(`Failed to fetch custody events for evidence #${evidenceId}: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Fetch the blockchain Merkle anchor for a case number.
 */
export async function fetchCaseAnchor(caseNumber) {
  const res = await fetch(`${API_BASE}/blockchain/anchor/${encodeURIComponent(caseNumber)}`);
  if (!res.ok) {
    throw new Error(`Failed to fetch blockchain anchor for case ${caseNumber}: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Recompute the cryptographic SHA-256 event hash matching the exact formula from backend custody.py:
 * f"{evidence_id}|{custody.event_type}|{custody.actor}|{custody.description}|{previous_hash}|{event_time.isoformat()}"
 */
export async function computeEventHash(event) {
  const desc = event.description !== null && event.description !== undefined ? event.description : '';
  const prev = event.previous_hash !== null && event.previous_hash !== undefined ? event.previous_hash : 'None';
  
  // Clean ISO timestamp string
  const timestampStr = typeof event.created_at === 'string' ? event.created_at : new Date(event.created_at).toISOString();
  
  const inputStr = `${event.evidence_id}|${event.event_type}|${event.actor}|${desc}|${prev}|${timestampStr}`;
  
  const msgBuffer = new TextEncoder().encode(inputStr);
  const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Trigger file carving on the server-side synthetic disk image.
 */
export async function runCarving() {
  const res = await fetch(`${API_BASE}/operations/carve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Carving failed with status ${res.status}`);
  }
  return await res.json();
}

/**
 * Fetch the latest file carving manifest log.
 */
export async function fetchCarvingLog() {
  const res = await fetch(`${API_BASE}/operations/carving-log`);
  if (!res.ok) {
    throw new Error(`Failed to fetch carving log: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Create a synthetic demo file inside the dedicated erasure sandbox.
 */
export async function createErasureDemoFile() {
  const res = await fetch(`${API_BASE}/operations/create-demo-file`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Failed to create demo file: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Securely erase a target file inside the sandbox.
 */
export async function eraseFile(filePath, pattern = 'dod_5220_22_m') {
  const res = await fetch(`${API_BASE}/operations/erase-file`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ file_path: filePath, pattern }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Erasure failed with status ${res.status}`);
  }
  return await res.json();
}

/**
 * Fetch all records from the persistent erasure audit log.
 */
export async function fetchErasureLog() {
  const res = await fetch(`${API_BASE}/operations/erasure-log`);
  if (!res.ok) {
    throw new Error(`Failed to fetch erasure log: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Add a recovered file from carving directly as an evidence item in a case.
 */
export async function addEvidenceFromCarving(caseId, fileData) {
  const res = await fetch(`${API_BASE}/cases/${caseId}/evidence-from-carving`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(fileData),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Failed to add evidence to case: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Generate a 10MB synthetic virtual drive image (.img) inside storage/drive_sandbox/.
 */
export async function createDemoDrive() {
  const res = await fetch(`${API_BASE}/operations/create-demo-drive`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Failed to create demo drive: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Securely sanitise an entire virtual drive in storage/drive_sandbox/.
 */
export async function eraseDrive(drivePath, pattern = 'dod_5220_22_m') {
  const res = await fetch(`${API_BASE}/operations/erase-drive`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ drive_path: drivePath, pattern }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Drive erasure failed: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Retrieve all drive erasure certificates from the persistent audit log.
 */
export async function fetchDriveErasureLog() {
  const res = await fetch(`${API_BASE}/operations/drive-erasure-log`);
  if (!res.ok) {
    throw new Error(`Failed to fetch drive erasure log: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Upload a user disk image (.raw, .img, .dd) and execute file carving against it.
 */
export async function uploadDiskImageAndCarve(file) {
  const formData = new FormData();
  formData.append('file', file);

  const res = await fetch(`${API_BASE}/operations/upload-disk-image`, {
    method: 'POST',
    body: formData,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Disk image upload failed: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Upload a file to storage/erasure_sandbox/ to be erased.
 */
export async function uploadFileToErase(file) {
  const formData = new FormData();
  formData.append('file', file);

  const res = await fetch(`${API_BASE}/operations/upload-file-to-erase`, {
    method: 'POST',
    body: formData,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `File upload failed: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Upload a test file to embed inside a 10MB virtual disk image (.img) for whole-drive sanitization.
 */
export async function createDemoDriveWithPayload(file) {
  const formData = new FormData();
  formData.append('file', file);

  const res = await fetch(`${API_BASE}/operations/create-demo-drive-with-payload`, {
    method: 'POST',
    body: formData,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Virtual drive creation failed: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Create a new forensic case.
 */
export async function createCase(caseData) {
  const res = await fetch(`${API_BASE}/cases/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(caseData),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Failed to create case: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Search cases by case number or title.
 */
export async function searchCases(query) {
  const res = await fetch(`${API_BASE}/cases/search?q=${encodeURIComponent(query)}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Failed to search cases: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Direct evidence file upload into case vault.
 */
export async function uploadCaseEvidence(caseId, formData) {
  const res = await fetch(`${API_BASE}/cases/${caseId}/evidence-from-upload`, {
    method: 'POST',
    body: formData, // browser automatically sets multipart/form-data with boundary
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Failed to upload evidence: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Inspect a real local file on the investigator's filesystem.
 */
export async function inspectLocalFile(filePath) {
  const res = await fetch(`${API_BASE}/operations/inspect-local-file`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ file_path: filePath }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `File inspection failed: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Permanently sanitize and erase a real local file anywhere on the system.
 */
export async function eraseLocalFile(filePath, pattern = 'dod_5220_22_m', confirmFilename = '') {
  const res = await fetch(`${API_BASE}/operations/erase-local-file`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      file_path: filePath,
      pattern,
      confirm_filename: confirmFilename,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Real file erasure failed: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Fetch dedicated audit trail records for real system file erasures.
 */
export async function fetchRealErasureLog() {
  const res = await fetch(`${API_BASE}/operations/real-erasure-log`);
  if (!res.ok) {
    throw new Error(`Failed to fetch real erasure log: HTTP ${res.status}`);
  }
  return await res.json();
}

/**
 * Upload an image file for EXIF metadata inspection and Error Level Analysis (ELA).
 */
export async function analyzeImageTamper(file) {
  const formData = new FormData();
  formData.append('file', file);

  const res = await fetch(`${API_BASE}/operations/analyze-tamper`, {
    method: 'POST',
    body: formData,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Tamper analysis failed: HTTP ${res.status}`);
  }
  return await res.json();
}



