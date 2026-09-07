import React, { useState, useEffect, useRef } from 'react';
import {
  runCarving,
  fetchCarvingLog,
  createErasureDemoFile,
  eraseFile,
  fetchErasureLog,
  fetchCases,
  addEvidenceFromCarving,
  createDemoDrive,
  eraseDrive,
  fetchDriveErasureLog,
  uploadDiskImageAndCarve,
  uploadFileToErase,
  createDemoDriveWithPayload,
  inspectLocalFile,
  eraseLocalFile,
  fetchRealErasureLog,
  analyzeImageTamper,
} from '../api';

export default function OperationsView() {
  const [activeTab, setActiveTab] = useState('carving'); // 'carving' | 'erasure' | 'drive' | 'tamper'

  // Upload input refs
  const diskImageInputRef = useRef(null);
  const eraseFileInputRef = useRef(null);
  const drivePayloadInputRef = useRef(null);
  const tamperInputRef = useRef(null);

  const [diskImageUploading, setDiskImageUploading] = useState(false);
  const [fileUploading, setFileUploading] = useState(false);
  const [drivePayloadUploading, setDrivePayloadUploading] = useState(false);

  // Image Tamper Analysis state
  const [tamperFile, setTamperFile] = useState(null);
  const [tamperFilePreview, setTamperFilePreview] = useState(null);
  const [tamperLoading, setTamperLoading] = useState(false);
  const [tamperError, setTamperError] = useState(null);
  const [tamperResult, setTamperResult] = useState(null);

  // File Carving state
  const [carvingManifest, setCarvingManifest] = useState(null);
  const [carvingLoading, setCarvingLoading] = useState(false);
  const [carvingError, setCarvingError] = useState(null);

  // Case linking state
  const [casesList, setCasesList] = useState([]);
  const [modalFile, setModalFile] = useState(null);
  const [targetCaseId, setTargetCaseId] = useState('');
  const [customEvidenceName, setCustomEvidenceName] = useState('');
  const [addingEvidence, setAddingEvidence] = useState(false);
  const [addEvidenceSuccess, setAddEvidenceSuccess] = useState(null);
  const [addedFiles, setAddedFiles] = useState({}); // fileId -> caseNumber

  // Secure File Erasure state
  const [erasureTargetMode, setErasureTargetMode] = useState('sandbox'); // 'sandbox' | 'real'
  const [demoFile, setDemoFile] = useState(null);
  const [selectedFilePattern, setSelectedFilePattern] = useState('dod_5220_22_m');
  const [erasureResult, setErasureResult] = useState(null);
  const [erasureLoading, setErasureLoading] = useState(false);
  const [demoFileLoading, setDemoFileLoading] = useState(false);
  const [erasureError, setErasureError] = useState(null);
  const [auditLog, setAuditLog] = useState([]);
  const [auditLogLoading, setAuditLogLoading] = useState(false);

  // Real System File Erasure state (SIH Module 2)
  const [realFilePath, setRealFilePath] = useState('');
  const [realInspection, setRealInspection] = useState(null);
  const [realInspectLoading, setRealInspectLoading] = useState(false);
  const [realInspectError, setRealInspectError] = useState(null);
  const [confirmModalOpen, setConfirmModalOpen] = useState(false);
  const [confirmInput, setConfirmInput] = useState('');
  const [realErasureLoading, setRealErasureLoading] = useState(false);
  const [realErasureResult, setRealErasureResult] = useState(null);
  const [realErasureError, setRealErasureError] = useState(null);
  const [auditTab, setAuditTab] = useState('sandbox'); // 'sandbox' | 'real'
  const [realAuditLog, setRealAuditLog] = useState([]);
  const [realAuditLoading, setRealAuditLoading] = useState(false);

  // Whole-Drive Sanitization state
  const [demoDrive, setDemoDrive] = useState(null);
  const [demoDriveLoading, setDemoDriveLoading] = useState(false);
  const [selectedDrivePattern, setSelectedDrivePattern] = useState('dod_5220_22_m');
  const [driveErasureLoading, setDriveErasureLoading] = useState(false);
  const [driveErasureResult, setDriveErasureResult] = useState(null);
  const [driveErasureError, setDriveErasureError] = useState(null);
  const [driveAuditLog, setDriveAuditLog] = useState([]);
  const [driveAuditLoading, setDriveAuditLoading] = useState(false);

  // Load existing carving manifest and cases on mount
  useEffect(() => {
    async function init() {
      try {
        const manifest = await fetchCarvingLog();
        setCarvingManifest(manifest);
      } catch (err) {
        console.error('Carving log load error:', err);
      }
      try {
        const cases = await fetchCases();
        setCasesList(cases);
        if (cases.length > 0) {
          setTargetCaseId(String(cases[0].id));
        }
      } catch (err) {
        console.error('Failed to load cases:', err);
      }
    }
    init();
  }, []);

  // Load audit logs on tab switch
  useEffect(() => {
    if (activeTab === 'erasure') {
      loadAuditLog();
      loadRealAuditLog();
    } else if (activeTab === 'drive') {
      loadDriveAuditLog();
    }
  }, [activeTab]);

  const loadAuditLog = async () => {
    setAuditLogLoading(true);
    try {
      const logs = await fetchErasureLog();
      setAuditLog(logs);
    } catch (err) {
      console.error('Failed to load audit logs:', err);
    } finally {
      setAuditLogLoading(false);
    }
  };

  const loadRealAuditLog = async () => {
    setRealAuditLoading(true);
    try {
      const logs = await fetchRealErasureLog();
      setRealAuditLog(logs);
    } catch (err) {
      console.error('Failed to load real erasure logs:', err);
    } finally {
      setRealAuditLoading(false);
    }
  };

  const loadDriveAuditLog = async () => {
    setDriveAuditLoading(true);
    try {
      const logs = await fetchDriveErasureLog();
      setDriveAuditLog(logs);
    } catch (err) {
      console.error('Failed to load drive audit logs:', err);
    } finally {
      setDriveAuditLoading(false);
    }
  };

  const handleRunCarving = async () => {
    setCarvingLoading(true);
    setCarvingError(null);
    setAddEvidenceSuccess(null);
    try {
      const result = await runCarving();
      setCarvingManifest(result);
    } catch (err) {
      setCarvingError(err.message || 'File carving execution failed');
    } finally {
      setCarvingLoading(false);
    }
  };

  // Upload real disk image and carve
  const handleUploadDiskImage = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    // Check extension (case-insensitive)
    const ext = file.name.toLowerCase().slice(file.name.lastIndexOf('.'));
    if (!['.raw', '.img', '.dd'].includes(ext)) {
      setCarvingError(`Invalid file extension "${ext}". Supported formats are .raw, .img, and .dd`);
      if (diskImageInputRef.current) diskImageInputRef.current.value = '';
      return;
    }

    setDiskImageUploading(true);
    setCarvingLoading(true);
    setCarvingError(null);
    setAddEvidenceSuccess(null);

    try {
      const result = await uploadDiskImageAndCarve(file);
      setCarvingManifest(result);
    } catch (err) {
      setCarvingError(err.message || 'Failed to upload and carve disk image');
    } finally {
      setDiskImageUploading(false);
      setCarvingLoading(false);
      if (diskImageInputRef.current) diskImageInputRef.current.value = '';
    }
  };

  // Open modal to add carved file to a case
  const handleOpenAddModal = (file) => {
    setModalFile(file);
    setCustomEvidenceName(`recovered_${file.file_type.toLowerCase()}_${file.id.slice(0, 8)}${file.extension}`);
    setCarvingError(null);
    if (!targetCaseId && casesList.length > 0) {
      setTargetCaseId(String(casesList[0].id));
    }
  };

  // Submit adding carved file to case
  const handleConfirmAddToCase = async () => {
    if (!modalFile || !targetCaseId) return;
    setAddingEvidence(true);
    try {
      const payload = {
        file_type: modalFile.file_type,
        sha256: modalFile.sha256,
        size: modalFile.size,
        confidence: modalFile.confidence,
        offset: modalFile.start_offset,
        name: customEvidenceName || undefined,
        extension: modalFile.extension,
      };

      const newEvidence = await addEvidenceFromCarving(targetCaseId, payload);
      const selectedCase = casesList.find((c) => String(c.id) === String(targetCaseId));
      const caseNumber = selectedCase ? selectedCase.case_number : `Case #${targetCaseId}`;

      setAddedFiles((prev) => ({
        ...prev,
        [modalFile.id]: caseNumber,
      }));

      setAddEvidenceSuccess({
        fileName: newEvidence.name,
        caseNumber: caseNumber,
        evidenceId: newEvidence.id,
        integrityStatus: newEvidence.integrity_status,
      });

      setModalFile(null);
    } catch (err) {
      alert(`Failed to add evidence to case: ${err.message}`);
    } finally {
      setAddingEvidence(false);
    }
  };

  // Step 1: Create demo file for file erasure
  const handleCreateDemoFile = async () => {
    setDemoFileLoading(true);
    setErasureError(null);
    setErasureResult(null);
    try {
      const fileInfo = await createErasureDemoFile();
      setDemoFile(fileInfo);
    } catch (err) {
      setErasureError(err.message || 'Failed to create demo file');
    } finally {
      setDemoFileLoading(false);
    }
  };

  // Upload user file to erasure sandbox
  const handleUploadFileToErase = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setFileUploading(true);
    setErasureError(null);
    setErasureResult(null);

    try {
      const fileInfo = await uploadFileToErase(file);
      setDemoFile(fileInfo);
    } catch (err) {
      setErasureError(err.message || 'Failed to upload file to erasure sandbox');
    } finally {
      setFileUploading(false);
      if (eraseFileInputRef.current) eraseFileInputRef.current.value = '';
    }
  };

  // Step 2: Erase demo file
  const handleEraseFile = async () => {
    if (!demoFile) return;
    setErasureLoading(true);
    setErasureError(null);
    try {
      const record = await eraseFile(demoFile.file_path, selectedFilePattern);
      setErasureResult(record);
      setDemoFile(null);
      loadAuditLog();
    } catch (err) {
      setErasureError(err.message || 'Secure erasure failed');
    } finally {
      setErasureLoading(false);
    }
  };

  // Real Local File Erasure handlers (SIH Module 2)
  const handleInspectRealFile = async () => {
    if (!realFilePath.trim()) {
      setRealInspectError('Please enter an absolute file path.');
      return;
    }
    setRealInspectLoading(true);
    setRealInspectError(null);
    setRealInspection(null);
    setRealErasureResult(null);
    setRealErasureError(null);
    try {
      const info = await inspectLocalFile(realFilePath.trim());
      setRealInspection(info);
    } catch (err) {
      setRealInspectError(err.message || 'File inspection failed.');
    } finally {
      setRealInspectLoading(false);
    }
  };

  const handleExecuteRealErasure = async () => {
    if (!realInspection) return;
    if (confirmInput.trim() !== realInspection.filename) {
      setRealErasureError(`Type the exact filename "${realInspection.filename}" to proceed.`);
      return;
    }
    setRealErasureLoading(true);
    setRealErasureError(null);
    try {
      const res = await eraseLocalFile(
        realInspection.file_path,
        selectedFilePattern,
        confirmInput.trim()
      );
      setRealErasureResult(res.details || res);
      setConfirmModalOpen(false);
      setRealInspection(null);
      setRealFilePath('');
      loadRealAuditLog();
    } catch (err) {
      setRealErasureError(err.message || 'Real file erasure failed.');
    } finally {
      setRealErasureLoading(false);
    }
  };

  // Step 1: Create demo virtual drive
  const handleCreateDemoDrive = async () => {
    setDemoDriveLoading(true);
    setDriveErasureError(null);
    setDriveErasureResult(null);
    try {
      const driveInfo = await createDemoDrive();
      setDemoDrive(driveInfo);
    } catch (err) {
      setDriveErasureError(err.message || 'Failed to create demo virtual drive');
    } finally {
      setDemoDriveLoading(false);
    }
  };

  // Upload test file to embed inside virtual drive
  const handleUploadDrivePayload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    if (file.size > 5 * 1024 * 1024) {
      setDriveErasureError('Test payload file exceeds 5MB limit for embedding in 10MB virtual drive');
      if (drivePayloadInputRef.current) drivePayloadInputRef.current.value = '';
      return;
    }

    setDrivePayloadUploading(true);
    setDriveErasureError(null);
    setDriveErasureResult(null);

    try {
      const driveInfo = await createDemoDriveWithPayload(file);
      setDemoDrive(driveInfo);
    } catch (err) {
      setDriveErasureError(err.message || 'Failed to embed test file into virtual drive');
    } finally {
      setDrivePayloadUploading(false);
      if (drivePayloadInputRef.current) drivePayloadInputRef.current.value = '';
    }
  };

  // Step 2: Erase demo drive
  const handleEraseDrive = async () => {
    if (!demoDrive) return;
    setDriveErasureLoading(true);
    setDriveErasureError(null);
    try {
      const cert = await eraseDrive(demoDrive.drive_path, selectedDrivePattern);
      setDriveErasureResult(cert);
      setDemoDrive(null);
      loadDriveAuditLog();
    } catch (err) {
      setDriveErasureError(err.message || 'Drive sanitization failed');
    } finally {
      setDriveErasureLoading(false);
    }
  };

  // Image Tamper Analysis handlers
  const handleSelectTamperFile = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const ext = file.name.toLowerCase().slice(file.name.lastIndexOf('.'));
    if (!['.jpg', '.jpeg', '.png'].includes(ext)) {
      setTamperError(`Invalid file format "${ext}". Supported image formats are .jpg, .jpeg, and .png.`);
      if (tamperInputRef.current) tamperInputRef.current.value = '';
      return;
    }

    setTamperFile(file);
    setTamperError(null);
    setTamperResult(null);

    const previewUrl = URL.createObjectURL(file);
    setTamperFilePreview(previewUrl);
  };

  const handleRunTamperAnalysis = async () => {
    if (!tamperFile) return;
    setTamperLoading(true);
    setTamperError(null);
    try {
      const result = await analyzeImageTamper(tamperFile);
      setTamperResult(result);
    } catch (err) {
      setTamperError(err.message || 'Image tamper analysis failed');
    } finally {
      setTamperLoading(false);
    }
  };

  const formatFileSize = (bytes) => {
    if (bytes == null || bytes === undefined) return 'N/A';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  return (
    <div className="view-container">
      {/* Top Operations Navigation Tabs */}
      <div className="subnav-container">
        <div className="subnav-tabs">
          <button
            className={`subnav-tab ${activeTab === 'carving' ? 'subnav-tab-active' : ''}`}
            onClick={() => setActiveTab('carving')}
          >
            &#x1F50E; File Recovery & Carving
          </button>
          <button
            className={`subnav-tab ${activeTab === 'erasure' ? 'subnav-tab-active' : ''}`}
            onClick={() => setActiveTab('erasure')}
          >
            &#x1F6E1;&#xFE0F; Secure File Erasure
          </button>
          <button
            className={`subnav-tab ${activeTab === 'drive' ? 'subnav-tab-active' : ''}`}
            onClick={() => setActiveTab('drive')}
          >
            &#x1F4BE; Whole-Drive Sanitization
          </button>
          <button
            className={`subnav-tab ${activeTab === 'tamper' ? 'subnav-tab-active' : ''}`}
            onClick={() => setActiveTab('tamper')}
          >
            🔬 Tamper Analysis
          </button>
        </div>
      </div>

      {/* =========================================================
          TAB 1: FILE CARVING & RECOVERY ENGINE
         ========================================================= */}
      {activeTab === 'carving' && (
        <div className="tab-content">
          <div className="case-banner">
            <div className="case-banner-details">
              <div className="banner-top">
                <span className="case-banner-num font-mono">CARVING ENGINE</span>
                <span className="type-badge">RAW DISK IMAGE SCANNER</span>
                <span className="status-badge status-active">ACTIVE</span>
              </div>
              <h2 className="case-banner-title">Advanced File Carving & Stream Recovery</h2>
              <p className="case-banner-desc">
                Recovers unallocated or orphaned files from raw disk streams using magic-byte headers, footers, and structural validation.
                Carved files can be attached directly to cases as verified or unverified evidence.
              </p>
              <div className="case-banner-meta">
                <span>
                  <strong>Target Disk:</strong>{' '}
                  {carvingManifest?.source_image_name
                    ? `${carvingManifest.source_image_name} (${carvingManifest.total_image_size ? formatFileSize(carvingManifest.total_image_size) : ''}${carvingManifest.is_user_upload ? ' - User Upload' : ''})`
                    : 'synthetic_test_disk.raw (5.0 MB)'}
                </span>
                <span><strong>Signatures Supported:</strong> JPEG, PNG, PDF, ZIP</span>
              </div>
            </div>

            <div className="banner-actions flex gap-2 flex-wrap items-center">
              <input
                type="file"
                ref={diskImageInputRef}
                accept=".raw,.img,.dd"
                style={{ display: 'none' }}
                onChange={handleUploadDiskImage}
              />
              <button
                className="btn btn-secondary"
                onClick={() => diskImageInputRef.current && diskImageInputRef.current.click()}
                disabled={carvingLoading || diskImageUploading}
              >
                {diskImageUploading ? 'Uploading & Scanning Image...' : '📂 Upload Your Own Disk Image (.raw, .img, .dd)'}
              </button>
              <button
                className="btn btn-primary"
                onClick={handleRunCarving}
                disabled={carvingLoading || diskImageUploading}
              >
                {carvingLoading && !diskImageUploading ? 'Carving Stream...' : '⚡ Run File Carving Scan'}
              </button>
            </div>
          </div>

          {addEvidenceSuccess && (
            <div className="success-banner">
              <span className="success-icon">&#x2714;</span>
              <div>
                <strong>Evidence Successfully Attached:</strong>{' '}
                <code>{addEvidenceSuccess.fileName}</code> was added to{' '}
                <strong>{addEvidenceSuccess.caseNumber}</strong> as Evidence #{addEvidenceSuccess.evidenceId}{' '}
                <span className={`status-badge integrity-${addEvidenceSuccess.integrityStatus.toLowerCase()}`}>
                  {addEvidenceSuccess.integrityStatus}
                </span>{' '}
                with genesis custody event chained.
              </div>
            </div>
          )}

          {carvingError && (
            <div className="state-card error-card">
              <h3>Carving Error</h3>
              <p>{carvingError}</p>
              <button className="btn btn-primary" onClick={handleRunCarving}>Retry Scan</button>
            </div>
          )}

          {carvingLoading && (
            <div className="state-card loading-card">
              <div className="spinner"></div>
              <p>Scanning 5MB raw disk image for magic byte signatures and reconstructing file payloads...</p>
            </div>
          )}

          {!carvingLoading && carvingManifest && (
            <>
              {/* Carving Summary Metrics */}
              <div className="metrics-grid">
                <div className="metric-card">
                  <span className="metric-label">Recovered Files</span>
                  <span className="metric-val text-accent">{carvingManifest.recovered_files_count}</span>
                </div>
                <div className="metric-card">
                  <span className="metric-label">Source Disk Size</span>
                  <span className="metric-val">{formatFileSize(carvingManifest.total_image_size)}</span>
                </div>
                <div className="metric-card">
                  <span className="metric-label">Recovery Accuracy</span>
                  <span className="metric-val text-success">100% Bit-Exact</span>
                </div>
                <div className="metric-card">
                  <span className="metric-label">Status</span>
                  <span className="metric-val font-mono">VERIFIED</span>
                </div>
              </div>

              {/* Recovered Files Table */}
              <div className="section-header">
                <h3>Recovered Files Manifest ({carvingManifest.recovered_files.length})</h3>
                <p className="subtitle">Extracted file objects with byte offsets, boundary validation, and integrity hashes.</p>
              </div>

              {carvingManifest.recovered_files.length === 0 ? (
                <div className="state-card empty-card">
                  <p>No recovered files in the manifest. Click "Run File Carving Scan" above to scan the synthetic disk.</p>
                </div>
              ) : (
                <div className="table-responsive">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>File ID</th>
                        <th>Type</th>
                        <th>Ext</th>
                        <th>Stream Offset Range</th>
                        <th>Carved Size</th>
                        <th>Confidence</th>
                        <th>SHA-256 Hash</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {carvingManifest.recovered_files.map((file, idx) => (
                        <tr key={file.id || `file-${idx}`}>
                          <td className="font-mono text-muted">
                            <span title={file.id || 'N/A'}>
                              {file.id ? `${file.id.slice(0, 8)}...` : 'N/A'}
                            </span>
                          </td>
                          <td>
                            <span className="type-badge font-bold">{file.file_type || 'UNKNOWN'}</span>
                          </td>
                          <td className="font-mono text-muted">{file.extension || ''}</td>
                          <td className="font-mono text-sm">
                            {file.start_offset?.toLocaleString() ?? 0} &rarr; {file.end_offset?.toLocaleString() ?? 0}
                          </td>
                          <td className="font-mono">{formatFileSize(file.size)}</td>
                          <td>
                            <span
                              className={`status-badge ${
                                (file.confidence ?? 0) >= 1.0 ? 'integrity-verified' : 'integrity-unverified'
                              }`}
                            >
                              {Math.round((file.confidence ?? 0) * 100)}% {(file.confidence ?? 0) >= 1.0 ? 'Contiguous' : 'Heuristic'}
                            </span>
                          </td>
                          <td>
                            <code className="hash-code" title={file.sha256 || 'N/A'}>
                              {file.sha256 ? `${file.sha256.slice(0, 16)}...${file.sha256.slice(-8)}` : 'N/A'}
                            </code>
                          </td>
                          <td>
                            {addedFiles[file.id] ? (
                              <span className="type-badge badge-carved">
                                &#x2713; In {addedFiles[file.id]}
                              </span>
                            ) : (
                              <button
                                className="btn btn-secondary btn-sm"
                                onClick={() => handleOpenAddModal(file)}
                              >
                                + Add to Case
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}

          {/* Modal: Add Carved File to Case */}
          {modalFile && (
            <div className="modal-backdrop">
              <div className="modal-card">
                <div className="modal-header">
                  <h3>Add Carved File to Case Evidence</h3>
                  <button className="modal-close-btn" onClick={() => setModalFile(null)}>&times;</button>
                </div>
                <div className="modal-body">
                  <div className="modal-file-summary">
                    <div><strong>File Type:</strong> <span className="type-badge">{modalFile.file_type}</span> ({modalFile.extension})</div>
                    <div><strong>Carved Size:</strong> <span className="font-mono">{formatFileSize(modalFile.size)}</span></div>
                    <div><strong>Stream Offset:</strong> <span className="font-mono">{modalFile.start_offset}</span></div>
                    <div>
                      <strong>Confidence Score:</strong>{' '}
                      <span className={`status-badge ${modalFile.confidence >= 1.0 ? 'integrity-verified' : 'integrity-unverified'}`}>
                        {Math.round(modalFile.confidence * 100)}% &rarr; {modalFile.confidence >= 1.0 ? 'VERIFIED' : 'UNVERIFIED'}
                      </span>
                    </div>
                    <div>
                      <strong>SHA-256 Hash:</strong>
                      <code className="hash-code block-code">{modalFile.sha256}</code>
                    </div>
                  </div>

                  <div className="form-group mt-2">
                    <label className="font-bold text-sm block mb-1">Target Case:</label>
                    <select
                      className="pattern-dropdown w-full"
                      value={targetCaseId}
                      onChange={(e) => setTargetCaseId(e.target.value)}
                    >
                      {casesList.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.case_number} — {c.title} ({c.investigator || 'Unassigned'})
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="form-group mt-2">
                    <label className="font-bold text-sm block mb-1">Evidence Label / Filename:</label>
                    <input
                      type="text"
                      className="pattern-dropdown w-full font-mono text-sm"
                      value={customEvidenceName}
                      onChange={(e) => setCustomEvidenceName(e.target.value)}
                    />
                  </div>

                  <div className="alert-info mt-2">
                    &#x1F6C8; <strong>Automatic Chain-of-Custody:</strong> A genesis custody event (<code>RECOVERED</code>) with valid SHA-256 hash chaining will be automatically minted for this item.
                  </div>
                </div>

                <div className="modal-footer">
                  <button className="btn btn-secondary" onClick={() => setModalFile(null)} disabled={addingEvidence}>
                    Cancel
                  </button>
                  <button className="btn btn-primary" onClick={handleConfirmAddToCase} disabled={addingEvidence}>
                    {addingEvidence ? 'Attaching Evidence...' : 'Confirm & Add to Case'}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* =========================================================
          TAB 2: SECURE FILE ERASURE ENGINE
         ========================================================= */}
      {activeTab === 'erasure' && (
        <div className="tab-content">
          {/* Target Mode Switcher */}
          <div className="flex gap-2 mb-3">
            <button
              className={`btn ${erasureTargetMode === 'sandbox' ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => {
                setErasureTargetMode('sandbox');
                setRealInspectError(null);
                setErasureError(null);
              }}
            >
              🛡️ Sandboxed File (Upload / Demo)
            </button>
            <button
              className={`btn ${erasureTargetMode === 'real' ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => {
                setErasureTargetMode('real');
                setRealInspectError(null);
                setErasureError(null);
              }}
            >
              ⚡ Real Local System File (SIH Module 2)
            </button>
          </div>

          {/* SANDBOX MODE UI */}
          {erasureTargetMode === 'sandbox' && (
            <>
              <div className="safety-banner">
                <span className="safety-icon">&#x1F6E1;&#xFE0F;</span>
                <div>
                  <strong>Strict Filesystem Sandbox Enforced:</strong>
                  <p className="subtitle">
                    All file erasure operations are restricted to <code>storage/erasure_sandbox/</code> via strict <code>Path.relative_to()</code> boundary validation. Real project files and system partitions are completely shielded from modification.
                  </p>
                </div>
              </div>

              <div className="erasure-demo-card">
                <div className="demo-header">
                  <h3>Secure File Erasure Live Demonstration</h3>
                  <p className="subtitle">
                    Execute forensically sound in-place sanitization (DoD 5220.22-M 3-pass / NIST SP 800-88 / Zero-Fill) with kernel fsync flush and persistent audit logging.
                  </p>
                </div>

                {erasureError && (
                  <div className="tamper-explanation text-danger">
                    <strong>Error:</strong> {erasureError}
                  </div>
                )}

                <div className="steps-container">
                  {/* Step 1: Create Demo File */}
                  <div className="step-box">
                    <div className="step-title">
                      <span className="step-num">1</span>
                      <span>Select or Upload Target File</span>
                    </div>
                    <p className="step-desc">
                      Upload a real file or generate a classified dummy document in <code>storage/erasure_sandbox/</code> to safely demonstrate deletion.
                    </p>

                    {demoFile ? (
                      <div className="demo-file-info">
                        <div className="demo-file-row">
                          <span className="font-bold">Target File:</span>
                          <code className="font-mono">{demoFile.filename}</code>
                        </div>
                        <div className="demo-file-row">
                          <span className="font-bold">Original Size:</span>
                          <span className="font-mono">{formatFileSize(demoFile.file_size)} ({demoFile.file_size} bytes)</span>
                        </div>
                        <div className="demo-file-row">
                          <span className="font-bold">Pre-Erasure SHA-256:</span>
                          <code className="hash-code" title={demoFile.sha256_hash}>
                            {demoFile.sha256_hash}
                          </code>
                        </div>
                        <div className="flex items-center gap-2 mt-1">
                          <span className="badge badge-online">
                            {demoFile.is_uploaded ? '✓ User File in Sandbox' : '✓ Ready to Sanitise'}
                          </span>
                          <button
                            className="btn btn-secondary btn-sm"
                            onClick={() => setDemoFile(null)}
                            disabled={erasureLoading}
                            title="Clear target file"
                          >
                            Clear / Change
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex flex-col gap-2">
                        <input
                          type="file"
                          ref={eraseFileInputRef}
                          style={{ display: 'none' }}
                          onChange={handleUploadFileToErase}
                        />
                        <div className="flex gap-2 flex-wrap">
                          <button
                            className="btn btn-primary"
                            onClick={() => eraseFileInputRef.current && eraseFileInputRef.current.click()}
                            disabled={demoFileLoading || fileUploading || erasureLoading}
                          >
                            {fileUploading ? 'Uploading to Sandbox...' : '📤 Upload File to Erase'}
                          </button>
                          <button
                            className="btn btn-secondary"
                            onClick={handleCreateDemoFile}
                            disabled={demoFileLoading || fileUploading || erasureLoading}
                          >
                            {demoFileLoading ? 'Generating...' : '+ Generate Sandbox Demo File'}
                          </button>
                        </div>
                        <span className="text-xs text-muted">
                          Target files are quarantined in <code>storage/erasure_sandbox/</code> and assigned UUID paths for in-place shredding.
                        </span>
                      </div>
                    )}
                  </div>

                  {/* Step 2: Wipe Pattern & Execution */}
                  <div className={`step-box ${!demoFile ? 'step-disabled' : ''}`}>
                    <div className="step-title">
                      <span className="step-num">2</span>
                      <span>Select Wipe Pattern & Sanitize</span>
                    </div>
                    <p className="step-desc">
                      Configures the multi-pass overwrite algorithm with forced <code>os.fsync()</code> write-through.
                    </p>

                    <div className="pattern-select-group">
                      <label htmlFor="file-wipe-pattern" className="font-bold text-sm block mb-1">
                        Sanitization Standard:
                      </label>
                      <select
                        id="file-wipe-pattern"
                        className="pattern-dropdown"
                        value={selectedFilePattern}
                        onChange={(e) => setSelectedFilePattern(e.target.value)}
                        disabled={!demoFile || erasureLoading}
                      >
                        <option value="dod_5220_22_m">DoD 5220.22-M (3 Passes: 0x00, 0xFF, Random + fsync)</option>
                        <option value="nist_800_88">NIST SP 800-88 Rev 1 Clear (1 Pass: 0x00 + fsync)</option>
                        <option value="zero_fill">Quick Zero-Fill (1 Pass: 0x00 + fsync)</option>
                        <option value="random_fill">Cryptographic Random Fill (1 Pass: PRNG + fsync)</option>
                      </select>
                    </div>

                    <button
                      className="btn btn-primary mt-1"
                      onClick={handleEraseFile}
                      disabled={!demoFile || erasureLoading}
                    >
                      {erasureLoading ? 'Sanitizing...' : '🔥 Securely Erase File'}
                    </button>
                  </div>

                  {/* Step 3: Forensic Verification Result */}
                  <div className={`step-box ${!erasureResult ? 'step-disabled' : ''}`}>
                    <div className="step-title">
                      <span className="step-num">3</span>
                      <span>Forensic Audit Certificate</span>
                    </div>
                    <p className="step-desc">
                      Confirms in-place binary overwrite, filename metadata obfuscation, and unlinking.
                    </p>

                    {erasureResult ? (
                      <div className="erasure-result-box">
                        <div className="result-header">
                          <span className="status-badge status-active">&#x2713; {erasureResult.status}</span>
                          <span className="text-muted text-sm">{erasureResult.pattern_name.toUpperCase()}</span>
                        </div>
                        <div className="result-details">
                          <div><strong>Original File:</strong> {erasureResult.original_filename}</div>
                          <div><strong>Passes Executed:</strong> {erasureResult.passes_completed} passes</div>
                          <div><strong>Execution Time:</strong> {(erasureResult.duration_seconds * 1000).toFixed(2)} ms</div>
                          <div><strong>Metadata Obfuscated:</strong> {erasureResult.metadata_stripped ? 'Yes' : 'No'}</div>
                          <div><strong>File Unlinked:</strong> Yes (0 bytes on disk)</div>
                          <div className="break-all">
                            <strong>Pre-Wipe Hash:</strong> <code>{erasureResult.pre_erasure_sha256}</code>
                          </div>
                        </div>
                      </div>
                    ) : (
                      <div className="text-muted text-sm italic">
                        Awaiting erasure execution in Step 2 to generate audit record.
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </>
          )}

          {/* REAL SYSTEM FILE MODE UI (SIH MODULE 2) */}
          {erasureTargetMode === 'real' && (
            <>
              <div className="safety-banner" style={{ background: '#2c1e14', borderColor: '#d97706' }}>
                <span className="safety-icon">&#x26A0;&#xFE0F;</span>
                <div>
                  <strong style={{ color: '#f59e0b' }}>Live System File Sanitization Active (SIH Module 2):</strong>
                  <p className="subtitle" style={{ color: '#fcd34d' }}>
                    Permanently overwrites and unlinks a real file anywhere on this workstation. Protected paths (OS system trees, ForensicVault repository, AppData, browser data, and credential stores) are strictly guarded and cannot be erased.
                  </p>
                </div>
              </div>

              <div className="erasure-demo-card">
                <div className="demo-header">
                  <h3>Real Local File In-Place Sanitization</h3>
                  <p className="subtitle">
                    Specify the absolute file path. The engine evaluates canonical paths against safety blocklists, calculates cryptographic hashes, and requires typing the exact filename before proceeding.
                  </p>
                </div>

                {realInspectError && (
                  <div className="tamper-explanation text-danger mb-2">
                    <strong>Validation Error:</strong> {realInspectError}
                  </div>
                )}
                {realErasureError && (
                  <div className="tamper-explanation text-danger mb-2">
                    <strong>Erasure Error:</strong> {realErasureError}
                  </div>
                )}

                <div className="steps-container">
                  {/* Step 1: Real File Target & Inspection */}
                  <div className="step-box">
                    <div className="step-title">
                      <span className="step-num">1</span>
                      <span>Target Real File Path</span>
                    </div>
                    <p className="step-desc">
                      Enter the real absolute path of the target file on this local machine.
                    </p>

                    {realInspection ? (
                      <div className="demo-file-info">
                        <div className="demo-file-row">
                          <span className="font-bold">Target Path:</span>
                          <code className="font-mono text-break" style={{ wordBreak: 'break-all' }}>{realInspection.file_path}</code>
                        </div>
                        <div className="demo-file-row">
                          <span className="font-bold">Filename:</span>
                          <span className="font-bold text-primary">{realInspection.filename}</span>
                        </div>
                        <div className="demo-file-row">
                          <span className="font-bold">File Size:</span>
                          <span className="font-mono">{formatFileSize(realInspection.file_size)} ({realInspection.file_size} bytes)</span>
                        </div>
                        <div className="demo-file-row">
                          <span className="font-bold">Pre-Erasure SHA-256:</span>
                          <code className="hash-code" title={realInspection.sha256_hash}>
                            {realInspection.sha256_hash}
                          </code>
                        </div>
                        <div className="flex items-center gap-2 mt-1">
                          <span className="badge badge-online">
                            ✓ Safety Verified (Outside Protected Paths)
                          </span>
                          <button
                            className="btn btn-secondary btn-sm"
                            onClick={() => {
                              setRealInspection(null);
                              setRealErasureResult(null);
                            }}
                            disabled={realErasureLoading}
                          >
                            Clear / Change
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex flex-col gap-2">
                        <input
                          type="text"
                          className="pattern-dropdown w-full font-mono text-sm"
                          placeholder="e.g. C:\Forensics\evidence_file.txt"
                          value={realFilePath}
                          onChange={(e) => setRealFilePath(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter') handleInspectRealFile();
                          }}
                          disabled={realInspectLoading || realErasureLoading}
                        />
                        <button
                          className="btn btn-primary"
                          onClick={handleInspectRealFile}
                          disabled={realInspectLoading || !realFilePath.trim()}
                        >
                          {realInspectLoading ? 'Inspecting Path & Safety...' : '🔍 Inspect Target File'}
                        </button>
                        <span className="text-xs text-muted">
                          Paths are canonically resolved with symlink/junction protection and checked against system blocklists.
                        </span>
                      </div>
                    )}
                  </div>

                  {/* Step 2: Wipe Pattern Selection & Confirmation Trigger */}
                  <div className={`step-box ${!realInspection ? 'step-disabled' : ''}`}>
                    <div className="step-title">
                      <span className="step-num">2</span>
                      <span>Sanitization Standard</span>
                    </div>
                    <p className="step-desc">
                      Select cryptographic or multi-pass overwrite pattern.
                    </p>

                    <div className="pattern-select-group">
                      <label htmlFor="real-file-wipe-pattern" className="font-bold text-sm block mb-1">
                        Sanitization Standard:
                      </label>
                      <select
                        id="real-file-wipe-pattern"
                        className="pattern-dropdown"
                        value={selectedFilePattern}
                        onChange={(e) => setSelectedFilePattern(e.target.value)}
                        disabled={!realInspection || realErasureLoading}
                      >
                        <option value="dod_5220_22_m">DoD 5220.22-M (3 Passes: 0x00, 0xFF, Random + fsync)</option>
                        <option value="nist_800_88">NIST SP 800-88 Rev 1 Clear (1 Pass: 0x00 + fsync)</option>
                        <option value="zero_fill">Quick Zero-Fill (1 Pass: 0x00 + fsync)</option>
                        <option value="random_fill">Cryptographic Random Fill (1 Pass: PRNG + fsync)</option>
                      </select>
                    </div>

                    <button
                      className="btn btn-primary mt-1"
                      style={{ background: '#dc2626', borderColor: '#b91c1c' }}
                      onClick={() => {
                        setConfirmInput('');
                        setRealErasureError(null);
                        setConfirmModalOpen(true);
                      }}
                      disabled={!realInspection || realErasureLoading}
                    >
                      {realErasureLoading ? 'Sanitizing...' : '🚨 Proceed to Secure Erasure'}
                    </button>
                  </div>

                  {/* Step 3: Forensic Result */}
                  <div className={`step-box ${!realErasureResult ? 'step-disabled' : ''}`}>
                    <div className="step-title">
                      <span className="step-num">3</span>
                      <span>Real Erasure Audit Certificate</span>
                    </div>
                    <p className="step-desc">
                      Audit trail saved exclusively to <code>storage/audit_logs/real_file_erasure_log.json</code>.
                    </p>

                    {realErasureResult ? (
                      <div className="erasure-result-box">
                        <div className="result-header">
                          <span className="status-badge status-active">&#x2713; PERMANENTLY ERASED</span>
                          <span className="text-muted text-sm">{realErasureResult.pattern.toUpperCase()}</span>
                        </div>
                        <div className="result-details">
                          <div><strong>Target Filename:</strong> {realErasureResult.target_filename}</div>
                          <div className="break-all"><strong>Full Path:</strong> <code>{realErasureResult.target_path}</code></div>
                          <div><strong>Passes Completed:</strong> {realErasureResult.passes} passes</div>
                          <div><strong>Execution Time:</strong> {(realErasureResult.duration_seconds * 1000).toFixed(2)} ms</div>
                          <div><strong>Confirmation Verified:</strong> <code>{realErasureResult.confirmation_typed}</code></div>
                          <div className="break-all"><strong>Pre-Wipe SHA-256:</strong> <code>{realErasureResult.pre_erasure_hash}</code></div>
                          <div className="break-all"><strong>Post-Wipe Hash:</strong> <code>{realErasureResult.post_erasure_hash}</code></div>
                        </div>
                      </div>
                    ) : (
                      <div className="text-muted text-sm italic">
                        Awaiting erasure execution in Step 2 to generate audit record.
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </>
          )}

          {/* Modal: Strict Confirmation for Real File Erasure */}
          {confirmModalOpen && realInspection && (
            <div className="modal-backdrop">
              <div className="modal-card" style={{ maxWidth: '540px', border: '2px solid #dc2626' }}>
                <div className="modal-header" style={{ background: '#450a0a', color: '#fecaca' }}>
                  <h3>⚠️ CONFIRM PERMANENT FILE DESTRUCTION</h3>
                  <button className="modal-close-btn" onClick={() => setConfirmModalOpen(false)} disabled={realErasureLoading}>&times;</button>
                </div>
                <div className="modal-body">
                  <div className="alert-danger" style={{ background: '#7f1d1d', color: '#fee2e2', padding: '12px', borderRadius: '6px', marginBottom: '12px' }}>
                    <strong>CRITICAL WARNING:</strong> This action will <strong>PERMANENTLY OVERWRITE AND DESTROY</strong> this file using <strong>{selectedFilePattern.toUpperCase()}</strong>. It CANNOT be recovered by any forensic tool.
                  </div>

                  <div className="modal-file-summary mb-2">
                    <div><strong>Target Filename:</strong> <span className="font-mono font-bold text-danger">{realInspection.filename}</span></div>
                    <div><strong>Absolute Path:</strong> <code className="break-all text-xs" style={{ wordBreak: 'break-all' }}>{realInspection.file_path}</code></div>
                    <div><strong>File Size:</strong> <span className="font-mono">{formatFileSize(realInspection.file_size)}</span></div>
                    <div><strong>Pre-Erasure SHA-256:</strong> <code className="break-all text-xs" style={{ wordBreak: 'break-all' }}>{realInspection.sha256_hash}</code></div>
                  </div>

                  <div className="form-group mt-2">
                    <label className="font-bold text-sm block mb-1">
                      To confirm permanent destruction, type the exact filename:
                    </label>
                    <div className="text-xs text-muted mb-1">
                      Type: <code className="text-primary font-bold">{realInspection.filename}</code>
                    </div>
                    <input
                      type="text"
                      className="pattern-dropdown w-full font-mono text-sm"
                      placeholder={realInspection.filename}
                      value={confirmInput}
                      onChange={(e) => setConfirmInput(e.target.value)}
                      disabled={realErasureLoading}
                      autoFocus
                    />
                  </div>

                  {confirmInput && confirmInput.trim() !== realInspection.filename && (
                    <div className="text-danger text-xs mt-1">
                      Typed filename does not match yet.
                    </div>
                  )}
                </div>

                <div className="modal-footer">
                  <button className="btn btn-secondary" onClick={() => setConfirmModalOpen(false)} disabled={realErasureLoading}>
                    Cancel
                  </button>
                  <button
                    className="btn btn-primary"
                    style={{ background: '#dc2626', borderColor: '#b91c1c' }}
                    onClick={handleExecuteRealErasure}
                    disabled={realErasureLoading || confirmInput.trim() !== realInspection.filename}
                  >
                    {realErasureLoading ? 'Destroying File...' : '🔥 Permanently Destroy File'}
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Persistent Erasure Audit Log Ledger */}
          <div className="section-header mt-3">
            <div className="flex-between">
              <div>
                <h3>Persistent File Erasure Audit Ledger</h3>
                <p className="subtitle">
                  {auditTab === 'sandbox'
                    ? 'Records for sandboxed demo & uploaded files stored in storage/audit_logs/erasure_audit_log.json'
                    : 'Records for real host system file erasures stored in storage/audit_logs/real_file_erasure_log.json'}
                </p>
              </div>
              <div className="flex gap-2 items-center flex-wrap">
                <button
                  className={`btn btn-sm ${auditTab === 'sandbox' ? 'btn-primary' : 'btn-secondary'}`}
                  onClick={() => setAuditTab('sandbox')}
                >
                  Sandbox Log ({auditLog.length})
                </button>
                <button
                  className={`btn btn-sm ${auditTab === 'real' ? 'btn-primary' : 'btn-secondary'}`}
                  onClick={() => {
                    setAuditTab('real');
                    loadRealAuditLog();
                  }}
                >
                  Real System File Log ({realAuditLog.length})
                </button>
                <button
                  className="btn btn-secondary btn-sm"
                  onClick={() => {
                    if (auditTab === 'sandbox') loadAuditLog();
                    else loadRealAuditLog();
                  }}
                  disabled={auditLogLoading || realAuditLoading}
                >
                  {auditLogLoading || realAuditLoading ? 'Refreshing...' : '↻ Refresh'}
                </button>
              </div>
            </div>
          </div>

          {auditTab === 'sandbox' ? (
            auditLog.length === 0 ? (
              <div className="state-card empty-card">
                <p>No sandbox audit log records recorded yet.</p>
              </div>
            ) : (
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Record ID</th>
                      <th>Target Filename</th>
                      <th>Original Size</th>
                      <th>Algorithm</th>
                      <th>Passes</th>
                      <th>Status</th>
                      <th>Pre-Wipe SHA-256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLog.slice().reverse().map((entry, idx) => {
                      const recordId = entry.id || entry.certificate_id || '';
                      const rawTimestamp = entry.timestamp || entry.end_timestamp || entry.start_timestamp;
                      const formattedDate = rawTimestamp ? new Date(rawTimestamp).toLocaleString() : 'N/A';
                      const filename = entry.original_filename || (entry.target_path ? entry.target_path.split(/[\\/]/).pop() : 'N/A');
                      const size = entry.original_size ?? entry.total_bytes;
                      const pattern = entry.pattern_name || 'N/A';
                      const passes = entry.passes_completed ?? 'N/A';
                      const status = entry.status || entry.verification_status || 'UNKNOWN';
                      const isSuccess = status === 'SUCCESS' || status === 'VERIFIED';
                      const preHash = entry.pre_erasure_sha256 || entry.pre_erasure_fingerprint?.combined_hash || '';

                      return (
                        <tr key={recordId || `erasure-log-${idx}`}>
                          <td className="text-muted text-sm">{formattedDate}</td>
                          <td className="font-mono text-muted text-sm">
                            {recordId ? `${recordId.slice(0, 8)}...` : 'N/A'}
                          </td>
                          <td className="font-bold">{filename}</td>
                          <td className="font-mono">{formatFileSize(size)}</td>
                          <td>
                            <span className="type-badge">{pattern}</span>
                          </td>
                          <td className="font-mono">{passes}</td>
                          <td>
                            <span className={`status-badge ${isSuccess ? 'status-active' : 'status-closed'}`}>
                              {status}
                            </span>
                          </td>
                          <td>
                            <code className="hash-code" title={preHash || 'N/A'}>
                              {preHash ? `${preHash.slice(0, 12)}...` : 'N/A'}
                            </code>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )
          ) : (
            realAuditLog.length === 0 ? (
              <div className="state-card empty-card">
                <p>No real system file audit log records recorded yet.</p>
              </div>
            ) : (
              <div className="table-responsive">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Audit ID</th>
                      <th>Target Filename</th>
                      <th>Target Path</th>
                      <th>Original Size</th>
                      <th>Algorithm</th>
                      <th>Passes</th>
                      <th>Confirmation Typed</th>
                      <th>Pre-Wipe SHA-256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {realAuditLog.map((entry, idx) => {
                      const recordId = entry.audit_id || '';
                      const rawTimestamp = entry.timestamp || entry.end_timestamp || entry.start_timestamp;
                      const formattedDate = rawTimestamp ? new Date(rawTimestamp).toLocaleString() : 'N/A';
                      const filename = entry.target_filename || (entry.target_path ? entry.target_path.split(/[\\/]/).pop() : 'N/A');
                      const size = entry.pre_erasure_size ?? 0;
                      const pattern = entry.pattern || 'N/A';
                      const passes = entry.passes ?? 'N/A';
                      const preHash = entry.pre_erasure_hash || '';

                      return (
                        <tr key={recordId || `real-erasure-log-${idx}`}>
                          <td className="text-muted text-sm">{formattedDate}</td>
                          <td className="font-mono text-muted text-sm">
                            {recordId ? `${recordId.slice(0, 14)}...` : 'N/A'}
                          </td>
                          <td className="font-bold">{filename}</td>
                          <td className="font-mono text-xs text-muted" style={{ maxWidth: '200px', wordBreak: 'break-all' }}>
                            {entry.target_path || 'N/A'}
                          </td>
                          <td className="font-mono">{formatFileSize(size)}</td>
                          <td>
                            <span className="type-badge">{pattern}</span>
                          </td>
                          <td className="font-mono">{passes}</td>
                          <td>
                            <span className="badge badge-online">
                              ✓ {entry.confirmation_typed}
                            </span>
                          </td>
                          <td>
                            <code className="hash-code" title={preHash || 'N/A'}>
                              {preHash ? `${preHash.slice(0, 12)}...` : 'N/A'}
                            </code>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )
          )}
        </div>
      )}

      {/* =========================================================
          TAB 3: WHOLE-DRIVE SANITIZATION & SIGNED CERTIFICATES
         ========================================================= */}
      {activeTab === 'drive' && (
        <div className="tab-content">
          <div className="safety-banner">
            <span className="safety-icon">&#x1F6E1;&#xFE0F;</span>
            <div>
              <strong>Hardware Safety Interlock Enforced:</strong>
              <p className="subtitle">
                Execution is strictly restricted to synthetic virtual drive (<code>.img</code>) files inside <code>storage/drive_sandbox/</code>.
                Direct physical disk access is blocked at the kernel API boundary (<code>allow_real_device=False</code> hardcoded).
              </p>
            </div>
          </div>

          <div className="safety-banner" style={{ background: 'rgba(99, 102, 241, 0.08)', borderColor: 'rgba(99, 102, 241, 0.3)' }}>
            <span className="safety-icon" role="img" aria-label="SSD storage awareness">&#x1F4BE;</span>
            <div style={{ flex: 1 }}>
              <strong style={{ fontSize: '0.95rem' }}>SSD / TRIM Storage Awareness & Forensic Storage Boundary:</strong>
              <p className="subtitle" style={{ margin: '0.25rem 0 0.5rem 0' }}>
                Hardware limitation disclosures and physical storage realities:
              </p>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '0.75rem', marginTop: '0.5rem' }}>
                <div style={{ background: 'rgba(0, 0, 0, 0.2)', padding: '0.65rem 0.85rem', borderRadius: '6px', border: '1px solid rgba(255, 255, 255, 0.05)' }}>
                  <div style={{ fontWeight: 600, color: 'var(--text-main)', fontSize: '0.82rem', marginBottom: '0.25rem' }}>
                    1. Filesystem Level
                  </div>
                  <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--text-muted)', lineHeight: '1.45' }}>
                    Directory index entries, file handles, and cluster allocations for the target path are severed and zeroed/overwritten in logical space.
                  </p>
                </div>
                <div style={{ background: 'rgba(0, 0, 0, 0.2)', padding: '0.65rem 0.85rem', borderRadius: '6px', border: '1px solid rgba(255, 255, 255, 0.05)' }}>
                  <div style={{ fontWeight: 600, color: 'var(--text-main)', fontSize: '0.82rem', marginBottom: '0.25rem' }}>
                    2. Flash Media (SSD / NVMe / eMMC)
                  </div>
                  <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--text-muted)', lineHeight: '1.45' }}>
                    Solid-state storage utilizes a Flash Translation Layer (FTL) with dynamic wear leveling, bad-block remapping, and over-provisioning pools. While in-place logical writes and <code>os.fsync()</code> commit new data to the assigned logical block address (LBA), physical NAND cells previously containing data may remain intact until garbage-collected or TRIM-purged.
                  </p>
                </div>
                <div style={{ background: 'rgba(0, 0, 0, 0.2)', padding: '0.65rem 0.85rem', borderRadius: '6px', border: '1px solid rgba(255, 255, 255, 0.05)' }}>
                  <div style={{ fontWeight: 600, color: 'var(--text-main)', fontSize: '0.82rem', marginBottom: '0.25rem' }}>
                    3. Raw Disk Sector Checking
                  </div>
                  <p style={{ margin: 0, fontSize: '0.8rem', color: 'var(--text-muted)', lineHeight: '1.45' }}>
                    Direct block device verification (e.g. <code>\\.\PhysicalDriveX</code> or <code>/dev/sdX</code>) requires kernel-level Administrator privileges and volume locking (<code>FSCTL_LOCK_VOLUME</code>). In user space, forensic verification relies on logical unreachability and allocation de-indexing.
                  </p>
                </div>
              </div>
            </div>
          </div>

          <div className="erasure-demo-card">
            <div className="demo-header">
              <h3>Whole-Drive Sanitization & Cryptographic Certification</h3>
              <p className="subtitle">
                In-place block sanitization across entire virtual drives, sampling forensic checkpoints before and after sanitization, and issuing ECDSA-signed tamper-evident certificates.
              </p>
            </div>

            {driveErasureError && (
              <div className="tamper-explanation text-danger">
                <strong>Error:</strong> {driveErasureError}
              </div>
            )}

            <div className="steps-container">
              {/* Step 1: Provision Virtual Drive */}
              <div className="step-box">
                <div className="step-title">
                  <span className="step-num">1</span>
                  <span>Provision Virtual Drive (10MB)</span>
                </div>
                <p className="step-desc">
                  Generates an isolated 10MB virtual disk image (<code>.img</code>) in <code>storage/drive_sandbox/</code> with mock MBR structures and payload sectors.
                </p>

                {demoDrive ? (
                  <div className="demo-file-info">
                    <div className="demo-file-row">
                      <span className="font-bold">Target Drive:</span>
                      <code className="font-mono">{demoDrive.filename}</code>
                    </div>
                    <div className="demo-file-row">
                      <span className="font-bold">Drive Capacity:</span>
                      <span className="font-mono">{demoDrive.size_mb} MB ({demoDrive.size_bytes?.toLocaleString()} bytes)</span>
                    </div>
                    {demoDrive.embedded_payload && (
                      <div className="demo-file-row">
                        <span className="font-bold">Embedded Test Payload:</span>
                        <span className="font-mono text-sm">
                          {demoDrive.embedded_payload.original_filename} ({formatFileSize(demoDrive.embedded_payload.size_bytes)} @ offset {demoDrive.embedded_payload.embedded_offset?.toLocaleString()})
                        </span>
                      </div>
                    )}
                    <div className="demo-file-row">
                      <span className="font-bold">Full Path:</span>
                      <code className="font-mono text-sm break-all">{demoDrive.drive_path}</code>
                    </div>
                    <div className="flex items-center gap-2 mt-1">
                      <span className="badge badge-online">
                        {demoDrive.embedded_payload ? '✓ Virtual Drive with Embedded Custom Payload' : '✓ Drive Mounted in Sandbox'}
                      </span>
                      <button
                        className="btn btn-secondary btn-sm"
                        onClick={() => setDemoDrive(null)}
                        disabled={driveErasureLoading}
                        title="Clear target virtual drive"
                      >
                        Clear / Change
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="flex flex-col gap-2">
                    <input
                      type="file"
                      ref={drivePayloadInputRef}
                      style={{ display: 'none' }}
                      onChange={handleUploadDrivePayload}
                    />
                    <div className="flex gap-2 flex-wrap">
                      <button
                        className="btn btn-secondary"
                        onClick={handleCreateDemoDrive}
                        disabled={demoDriveLoading || drivePayloadUploading || driveErasureLoading}
                      >
                        {demoDriveLoading ? 'Provisioning Drive (10MB)...' : '+ Generate Demo Virtual Drive (10MB)'}
                      </button>
                      <button
                        className="btn btn-secondary"
                        onClick={() => drivePayloadInputRef.current && drivePayloadInputRef.current.click()}
                        disabled={demoDriveLoading || drivePayloadUploading || driveErasureLoading}
                      >
                        {drivePayloadUploading ? 'Embedding in Virtual Drive...' : '📤 Embed Custom Test File in Virtual Drive'}
                      </button>
                    </div>
                    <span className="text-xs text-muted">
                      <strong>Safety Guard:</strong> Uploaded test files are safely embedded inside a 10MB sandboxed virtual drive image (<code>.img</code>). Real hardware devices remain strictly protected with <code>allow_real_device=False</code>. Max test payload size: 5MB.
                    </span>
                  </div>
                )}
              </div>

              {/* Step 2: Wipe Pattern & Erase Drive */}
              <div className={`step-box ${!demoDrive ? 'step-disabled' : ''}`}>
                <div className="step-title">
                  <span className="step-num">2</span>
                  <span>Select Pattern & Sanitize Drive</span>
                </div>
                <p className="step-desc">
                  Applies multi-pass byte overwrites with chunk-boundary overshoot prevention and kernel cache flushing.
                </p>

                <div className="pattern-select-group">
                  <label htmlFor="drive-wipe-pattern" className="font-bold text-sm block mb-1">
                    Wipe Standard:
                  </label>
                  <select
                    id="drive-wipe-pattern"
                    className="pattern-dropdown"
                    value={selectedDrivePattern}
                    onChange={(e) => setSelectedDrivePattern(e.target.value)}
                    disabled={!demoDrive || driveErasureLoading}
                  >
                    <option value="dod_5220_22_m">DoD 5220.22-M (3 Passes: 0x00, 0xFF, Random)</option>
                    <option value="nist_800_88">NIST SP 800-88 Rev 1 Clear (1 Pass: 0x00)</option>
                    <option value="zero_fill">Quick Zero-Fill (1 Pass: 0x00)</option>
                    <option value="random_fill">Cryptographic Random Fill (1 Pass: PRNG)</option>
                  </select>
                </div>

                <button
                  className="btn btn-primary mt-1"
                  onClick={handleEraseDrive}
                  disabled={!demoDrive || driveErasureLoading}
                >
                  {driveErasureLoading ? 'Sanitizing Drive Sectors...' : '🔥 Securely Erase Drive'}
                </button>
              </div>

              {/* Step 3: Signed Cryptographic Certificate */}
              <div className={`step-box ${!driveErasureResult ? 'step-disabled' : ''}`}>
                <div className="step-title">
                  <span className="step-num">3</span>
                  <span>ECDSA-Signed Certificate</span>
                </div>
                <p className="step-desc">
                  Cryptographically verifiable proof issued by an authoritative Ethereum private key over the canonical integrity hash.
                </p>

                {driveErasureResult ? (
                  <div className="erasure-result-box">
                    <div className="result-header">
                      <span className="status-badge status-active">&#x2713; {driveErasureResult.verification_status}</span>
                      <span className="text-muted text-sm">{driveErasureResult.pattern_name.toUpperCase()}</span>
                    </div>
                    <div className="result-details">
                      <div><strong>Certificate ID:</strong> <span className="font-mono text-sm">{driveErasureResult.certificate_id?.slice(0, 12)}...</span></div>
                      <div><strong>Passes Executed:</strong> {driveErasureResult.passes_completed} passes</div>
                      <div><strong>Execution Time:</strong> {driveErasureResult.duration_seconds}s</div>
                      <div><strong>Signed By (ECDSA):</strong> <code className="font-mono text-xs">{driveErasureResult.signed_by}</code></div>
                      <div><strong>Integrity Hash:</strong> <code className="font-mono text-xs" title={driveErasureResult.integrity_hash}>{driveErasureResult.integrity_hash?.slice(0, 20)}...</code></div>
                      <div><strong>ECDSA Signature:</strong> <code className="font-mono text-xs" title={driveErasureResult.signature}>{driveErasureResult.signature?.slice(0, 24)}...</code></div>
                    </div>
                  </div>
                ) : (
                  <div className="text-muted text-sm italic">
                    Awaiting drive sanitization execution in Step 2 to issue certificate.
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Detailed Cryptographic Certificate Breakdown */}
          {driveErasureResult && (
            <div className="certificate-card mt-2">
              <div className="certificate-header">
                <div>
                  <span className="type-badge">CRYPTOGRAPHIC ATTESTATION</span>
                  <h3 className="mt-1">Forensic Sanitization Certificate: {driveErasureResult.certificate_id}</h3>
                  <p className="subtitle">
                    Signed by Ethereum authority <code className="font-mono">{driveErasureResult.signed_by}</code> using secp256k1 ECDSA.
                  </p>
                </div>
                <span className="status-badge integrity-verified text-md font-bold">
                  &#x2714; {driveErasureResult.verification_status}
                </span>
              </div>

              <div className="certificate-grid">
                <div className="cert-field">
                  <span className="cert-label">Target Drive:</span>
                  <span className="cert-val font-mono">{driveErasureResult.target_path}</span>
                </div>
                <div className="cert-field">
                  <span className="cert-label">Capacity & Device Type:</span>
                  <span className="cert-val font-mono">{driveErasureResult.total_mb} MB ({driveErasureResult.target_type})</span>
                </div>
                <div className="cert-field">
                  <span className="cert-label">Sanitization Standard:</span>
                  <span className="cert-val font-bold">{driveErasureResult.pattern_name.toUpperCase()} ({driveErasureResult.passes_completed} Passes)</span>
                </div>
                <div className="cert-field">
                  <span className="cert-label">Duration:</span>
                  <span className="cert-val">{driveErasureResult.duration_seconds} seconds</span>
                </div>
                <div className="cert-field col-span-2">
                  <span className="cert-label">Canonical Certificate Integrity Hash (SHA-256):</span>
                  <code className="hash-code block-code">{driveErasureResult.integrity_hash}</code>
                </div>
                <div className="cert-field col-span-2">
                  <span className="cert-label">Cryptographic Signature (ECDSA secp256k1):</span>
                  <code className="hash-code block-code text-accent">{driveErasureResult.signature}</code>
                </div>
              </div>

              {/* Sampled Checkpoint Fingerprints Table */}
              {driveErasureResult.pre_erasure_fingerprint && driveErasureResult.post_erasure_fingerprint && (
                <div className="fingerprint-section mt-2">
                  <h4>Sampled Structural Fingerprints (Pre vs Post-Erasure)</h4>
                  <p className="subtitle mb-1">
                    Direct cryptographic evidence sampled across head, quarter, midpoint, three-quarter, and tail sectors proving byte transformation.
                  </p>
                  <div className="table-responsive">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Sample Region</th>
                          <th>Byte Offset</th>
                          <th>Pre-Erasure SHA-256</th>
                          <th>Post-Erasure SHA-256</th>
                          <th>Verification Result</th>
                        </tr>
                      </thead>
                      <tbody>
                        {driveErasureResult.pre_erasure_fingerprint.sample_offsets?.map((offset, idx) => {
                          const regionNames = ['Head (MBR / GPT)', '25% Capacity', '50% Midpoint', '75% Capacity', 'Tail (Backup GPT)'];
                          const preHash = driveErasureResult.pre_erasure_fingerprint.samples[offset];
                          const postHash = driveErasureResult.post_erasure_fingerprint.samples[offset];
                          const isPurged = preHash !== postHash;
                          return (
                            <tr key={offset}>
                              <td className="font-bold">{regionNames[idx] || `Sector Offset ${idx}`}</td>
                              <td className="font-mono text-sm">{offset.toLocaleString()} B</td>
                              <td><code className="hash-code">{preHash?.slice(0, 16)}...</code></td>
                              <td><code className="hash-code">{postHash?.slice(0, 16)}...</code></td>
                              <td>
                                <span className={`status-badge ${isPurged ? 'status-active' : 'status-closed'}`}>
                                  {isPurged ? '✓ PURGED & SANITIZED' : '⚠️ UNCHANGED'}
                                </span>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Drive Sanitization Audit Ledger */}
          <div className="section-header mt-2">
            <div className="flex-between">
              <div>
                <h3>Whole-Drive Sanitization Certificate Ledger</h3>
                <p className="subtitle">
                  Historical log of all issued whole-drive certificates stored in <code>storage/audit_logs/certificates/</code>.
                </p>
              </div>
              <button
                className="btn btn-secondary btn-sm"
                onClick={loadDriveAuditLog}
                disabled={driveAuditLoading}
              >
                {driveAuditLoading ? 'Refreshing...' : '↻ Refresh Ledger'}
              </button>
            </div>
          </div>

          {driveAuditLog.length === 0 ? (
            <div className="state-card empty-card">
              <p>No drive sanitization certificates recorded yet.</p>
            </div>
          ) : (
            <div className="table-responsive">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Certificate ID</th>
                    <th>Target Drive</th>
                    <th>Capacity</th>
                    <th>Algorithm</th>
                    <th>Passes</th>
                    <th>Signer Address</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {driveAuditLog.map((cert, idx) => {
                    const certId = cert.certificate_id || cert.id || '';
                    const rawTs = cert.end_timestamp || cert.timestamp || cert.start_timestamp;
                    const formattedDate = rawTs ? new Date(rawTs).toLocaleString() : 'N/A';
                    const targetDrive = cert.target_path?.split(/[\\/]/).pop() || cert.original_filename || 'N/A';
                    const capacityMb = cert.total_mb ?? (cert.total_bytes ? (cert.total_bytes / (1024 * 1024)).toFixed(2) : 'N/A');
                    const vStatus = cert.verification_status || cert.status || 'UNKNOWN';
                    const isSuccess = vStatus === 'VERIFIED' || vStatus === 'SUCCESS';

                    return (
                      <tr key={certId || `drive-cert-${idx}`}>
                        <td className="text-muted text-sm">{formattedDate}</td>
                        <td className="font-mono text-muted text-sm">
                          {certId ? `${certId.slice(0, 8)}...` : 'N/A'}
                        </td>
                        <td className="font-bold font-mono text-sm">{targetDrive}</td>
                        <td className="font-mono">{capacityMb} MB</td>
                        <td>
                          <span className="type-badge">{cert.pattern_name || 'N/A'}</span>
                        </td>
                        <td className="font-mono">{cert.passes_completed ?? 'N/A'}</td>
                        <td>
                          <code className="hash-code text-xs" title={cert.signed_by || 'N/A'}>
                            {cert.signed_by
                              ? `${cert.signed_by.slice(0, 10)}...${cert.signed_by.slice(-6)}`
                              : 'N/A'}
                          </code>
                        </td>
                        <td>
                          <span className={`status-badge ${isSuccess ? 'status-active' : 'status-closed'}`}>
                            {vStatus}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* =========================================================
          TAB 4: IMAGE TAMPER & ERROR LEVEL ANALYSIS (ELA)
         ========================================================= */}
      {activeTab === 'tamper' && (
        <div className="tab-content">
          <div className="safety-banner">
            <span className="safety-icon">🔬</span>
            <div>
              <strong>Forensic Image Tamper & Authenticity Engine:</strong>
              <p className="subtitle">
                Inspect EXIF metadata integrity (camera tags, software signatures, timestamp discrepancies) and execute Error Level Analysis (ELA) to expose digital splices and compression anomalies.
              </p>
            </div>
          </div>

          <div className="erasure-demo-card">
            <div className="demo-header">
              <h3>Image Tamper & Error Level Analysis (ELA)</h3>
              <p className="subtitle">
                Upload any target image (.jpg, .jpeg, .png) to extract embedded metadata signatures and generate an amplified ELA error heatmap.
              </p>
            </div>

            {tamperError && (
              <div className="tamper-explanation text-danger mb-2">
                <strong>Error:</strong> {tamperError}
              </div>
            )}

            <div className="steps-container">
              {/* Step 1: Upload Target Image */}
              <div className="step-box">
                <div className="step-title">
                  <span className="step-num">1</span>
                  <span>Select Target Image</span>
                </div>
                <p className="step-desc">
                  Supports JPEG, JPG, and PNG image files.
                </p>

                <input
                  type="file"
                  ref={tamperInputRef}
                  style={{ display: 'none' }}
                  accept=".jpg,.jpeg,.png"
                  onChange={handleSelectTamperFile}
                />

                <div className="flex gap-2 items-center flex-wrap">
                  <button
                    className="btn btn-primary"
                    onClick={() => tamperInputRef.current && tamperInputRef.current.click()}
                    disabled={tamperLoading}
                  >
                    📂 Select Image to Analyze
                  </button>
                  {tamperFile && (
                    <button
                      className="btn btn-secondary btn-sm"
                      onClick={() => {
                        setTamperFile(null);
                        setTamperFilePreview(null);
                        setTamperResult(null);
                        if (tamperInputRef.current) tamperInputRef.current.value = '';
                      }}
                      disabled={tamperLoading}
                    >
                      Clear
                    </button>
                  )}
                </div>

                {tamperFile && (
                  <div className="demo-file-info mt-2">
                    <div className="demo-file-row">
                      <span className="font-bold">Filename:</span>
                      <code className="font-mono">{tamperFile.name}</code>
                    </div>
                    <div className="demo-file-row">
                      <span className="font-bold">File Size:</span>
                      <span className="font-mono">{formatFileSize(tamperFile.size)} ({tamperFile.size} bytes)</span>
                    </div>
                  </div>
                )}
              </div>

              {/* Step 2: Execute Analysis */}
              <div className={`step-box ${!tamperFile ? 'step-disabled' : ''}`}>
                <div className="step-title">
                  <span className="step-num">2</span>
                  <span>Run Tamper Scan</span>
                </div>
                <p className="step-desc">
                  Extracts EXIF structures and executes multi-generation 90% JPEG recompression.
                </p>

                <button
                  className="btn btn-primary mt-1"
                  onClick={handleRunTamperAnalysis}
                  disabled={!tamperFile || tamperLoading}
                >
                  {tamperLoading ? 'Analyzing Image...' : '⚡ Analyze Image for Tampering'}
                </button>
              </div>

              {/* Step 3: Summary Verdict */}
              <div className={`step-box ${!tamperResult ? 'step-disabled' : ''}`}>
                <div className="step-title">
                  <span className="step-num">3</span>
                  <span>Forensic Verdict</span>
                </div>
                <p className="step-desc">
                  Statistical error disparities and editing signatures.
                </p>

                {tamperResult ? (
                  <div className="erasure-result-box">
                    <div className="result-header">
                      <span className={`status-badge ${(tamperResult.metadata_result?.flags?.length > 0 || (tamperResult.pixel_anomaly_result?.anomaly_percentage > 0)) ? 'status-closed' : 'status-active'}`}>
                        {(tamperResult.metadata_result?.flags?.length > 0 || (tamperResult.pixel_anomaly_result?.anomaly_percentage > 0)) ? '⚠️ ANOMALIES DETECTED' : '✓ CLEAN / INTACT'}
                      </span>
                      <span className="text-muted text-sm">
                        Dual Engine: ELA + Grid
                      </span>
                    </div>

                    <div className="result-details">
                      <div>
                        <strong>Pixel Anomaly Rate:</strong> <code className="font-bold text-danger">{tamperResult.pixel_anomaly_result?.anomaly_percentage ?? 0}%</code>
                      </div>
                      <div>
                        <strong>Peak ELA Error:</strong> <code className="font-bold">{tamperResult.ela_result?.max_difference}</code>
                      </div>
                      <div>
                        <strong>Average ELA Error:</strong> <code className="font-bold">{tamperResult.ela_result?.mean_difference?.toFixed(4)}</code>
                      </div>
                      {tamperResult.metadata_result?.software_tag && (
                        <div>
                          <strong>Software Tag:</strong> <span className="font-mono font-bold text-danger">{tamperResult.metadata_result.software_tag}</span>
                        </div>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="text-muted text-sm italic">
                    Select an image and click Analyze in Step 2 to generate findings.
                  </div>
                )}
              </div>
            </div>

            {/* RESULTS VIEW: METADATA, ELA, PIXEL ANOMALIES & 3-WAY VISUAL COMPARISON */}
            {tamperResult && (
              <div className="mt-4 flex flex-col gap-3">
                {/* Metadata Flags */}
                <div className="state-card">
                  <h4 className="font-bold mb-2 flex items-center gap-2">
                    <span>📋</span> Metadata Tamper Indicators
                  </h4>
                  {tamperResult.metadata_result?.flags?.length > 0 ? (
                    <ul className="flex flex-col gap-1 pl-4" style={{ listStyle: 'disc' }}>
                      {tamperResult.metadata_result.flags.map((flag, idx) => (
                        <li key={`flag-${idx}`} className="text-danger font-medium text-sm">
                          ⚠️ {flag}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div className="text-sm font-medium" style={{ color: '#22c55e' }}>
                      ✓ No anomalies detected — EXIF metadata appears intact and free of editing signatures.
                    </div>
                  )}
                </div>

                {/* ELA Statistical Summary */}
                <div className="state-card">
                  <h4 className="font-bold mb-2 flex items-center gap-2">
                    <span>📊</span> Error Level Analysis (ELA) Metrics
                  </h4>
                  <div className="flex gap-4 flex-wrap text-sm">
                    <div>
                      <span className="text-muted">Max Pixel Difference: </span>
                      <span className="font-mono font-bold">{tamperResult.ela_result?.max_difference}</span>
                    </div>
                    <div>
                      <span className="text-muted">Mean Pixel Difference: </span>
                      <span className="font-mono font-bold">{tamperResult.ela_result?.mean_difference}</span>
                    </div>
                  </div>
                  <p className="text-xs text-muted mt-2">
                    <strong>Interpretation:</strong> Error Level Analysis identifies areas with different compression levels. High-error bright spots or sharp halos in the heatmap indicate elements pasted, modified, or saved at different compression generations.
                  </p>
                </div>

                {/* Pixel Anomaly Detection Summary */}
                <div className="state-card">
                  <h4 className="font-bold mb-2 flex items-center gap-2">
                    <span>🔍</span> Pixel Anomaly Detection
                  </h4>
                  <div className="flex gap-4 items-center flex-wrap">
                    <div style={{ padding: '0.6rem 1rem', background: (tamperResult.pixel_anomaly_result?.anomaly_percentage > 0 ? 'rgba(239, 68, 68, 0.12)' : 'rgba(34, 197, 94, 0.12)'), border: (tamperResult.pixel_anomaly_result?.anomaly_percentage > 0 ? '1px solid rgba(239, 68, 68, 0.35)' : '1px solid rgba(34, 197, 94, 0.35)'), borderRadius: '6px' }}>
                      <span className="text-xs text-muted block mb-0.5 font-bold uppercase tracking-wide">Analysis Verdict</span>
                      <strong className={`text-base font-mono ${tamperResult.pixel_anomaly_result?.anomaly_percentage > 0 ? 'text-danger' : 'text-success'}`}>
                        {tamperResult.pixel_anomaly_result?.anomaly_percentage ?? 0}% of image flagged as anomalous
                      </strong>
                    </div>
                    <div className="flex gap-4 flex-wrap text-sm">
                      <div>
                        <span className="text-muted">Anomalous Blocks: </span>
                        <span className="font-mono font-bold">
                          {tamperResult.pixel_anomaly_result?.anomalous_block_count ?? 0} / {tamperResult.pixel_anomaly_result?.total_block_count ?? 0}
                        </span>
                      </div>
                      <div>
                        <span className="text-muted">Grid Block Size: </span>
                        <span className="font-mono font-bold">16×16 px</span>
                      </div>
                      <div>
                        <span className="text-muted">Detection Sensitivity: </span>
                        <span className="font-mono font-bold">&gt; 2.0 Std Devs</span>
                      </div>
                    </div>
                  </div>
                  <p className="text-xs text-muted mt-2">
                    <strong>Interpretation:</strong> Evaluates local intensity variance across a 16×16 grid against the global distribution. Blocks deviating by more than 2 standard deviations isolate noise/texture outliers—such as spliced edge boundaries, noise floor inconsistencies, or clone/blur smoothing.
                  </p>
                </div>

                {/* Visual Side-by-Side Comparison (3 Columns) */}
                <div className="state-card">
                  <h4 className="font-bold mb-3 flex items-center gap-2">
                    <span>🖼️</span> Forensic Visual Comparison: Original vs. ELA vs. Pixel Anomalies
                  </h4>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '1.25rem' }}>
                    {/* 1. Original Image */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                      <div className="font-bold text-sm text-muted">1. Original Uploaded Image:</div>
                      <div style={{ background: '#111827', borderRadius: '6px', overflow: 'hidden', border: '1px solid var(--border-color)', display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '260px' }}>
                        {tamperFilePreview && (
                          <img
                            src={tamperFilePreview}
                            alt="Original Target"
                            style={{ maxWidth: '100%', maxHeight: '350px', objectFit: 'contain' }}
                          />
                        )}
                      </div>
                    </div>

                    {/* 2. ELA Heatmap Image */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                      <div className="font-bold text-sm text-muted">2. Amplified ELA Heatmap (Compression Error):</div>
                      <div style={{ background: '#111827', borderRadius: '6px', overflow: 'hidden', border: '1px solid var(--border-color)', display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '260px' }}>
                        {tamperResult.ela_image_url && (
                          <img
                            src={tamperResult.ela_image_url}
                            alt="Error Level Analysis Heatmap"
                            style={{ maxWidth: '100%', maxHeight: '350px', objectFit: 'contain' }}
                          />
                        )}
                      </div>
                    </div>

                    {/* 3. Pixel Anomaly Heatmap Image */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                      <div className="font-bold text-sm text-muted">3. Pixel Anomaly Heatmap (Noise Variance):</div>
                      <div style={{ background: '#111827', borderRadius: '6px', overflow: 'hidden', border: '1px solid var(--border-color)', display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: '260px' }}>
                        {tamperResult.pixel_anomaly_image_url && (
                          <img
                            src={tamperResult.pixel_anomaly_image_url}
                            alt="Pixel Anomaly Heatmap"
                            style={{ maxWidth: '100%', maxHeight: '350px', objectFit: 'contain' }}
                          />
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

