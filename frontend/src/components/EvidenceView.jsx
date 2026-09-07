import React, { useState, useEffect, useRef } from 'react';
import { fetchCaseEvidence, uploadCaseEvidence } from '../api';

const MAX_UPLOAD_BYTES = 500 * 1024 * 1024; // 500 MB limit

export default function EvidenceView({ caseData, onBack, onSelectEvidence }) {
  const [evidenceList, setEvidenceList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Upload Evidence Modal State
  const [isUploadModalOpen, setIsUploadModalOpen] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [evidenceName, setEvidenceName] = useState('');
  const [evidenceType, setEvidenceType] = useState('AUTO');
  const [description, setDescription] = useState('');
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState(null);
  const [uploadSuccess, setUploadSuccess] = useState(null);
  const [isDragging, setIsDragging] = useState(false);

  const fileInputRef = useRef(null);

  const loadEvidence = async () => {
    if (!caseData?.id) return;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchCaseEvidence(caseData.id);
      setEvidenceList(data);
    } catch (err) {
      setError(err.message || 'Failed to fetch evidence items');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadEvidence();
  }, [caseData?.id]);

  const formatFileSize = (bytes) => {
    if (bytes == null || bytes === undefined) return 'N/A';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  };

  const handleOpenUploadModal = () => {
    setSelectedFile(null);
    setEvidenceName('');
    setEvidenceType('AUTO');
    setDescription('');
    setUploadError(null);
    setUploadSuccess(null);
    setIsUploadModalOpen(true);
  };

  const handleCloseUploadModal = () => {
    if (uploading) return;
    setIsUploadModalOpen(false);
    setSelectedFile(null);
    setUploadError(null);
  };

  const handleFileSelect = (file) => {
    if (!file) return;
    if (file.size > MAX_UPLOAD_BYTES) {
      setUploadError(`Selected file exceeds the 500MB maximum size limit (${formatFileSize(file.size)}).`);
      setSelectedFile(null);
      return;
    }
    setUploadError(null);
    setSelectedFile(file);
    if (!evidenceName || evidenceName.trim() === '') {
      setEvidenceName(file.name);
    }
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      handleFileSelect(e.dataTransfer.files[0]);
    }
  };

  const handleUploadSubmit = async (e) => {
    e.preventDefault();
    setUploadError(null);

    if (!selectedFile) {
      setUploadError('Please select a forensic file to upload.');
      return;
    }

    if (selectedFile.size > MAX_UPLOAD_BYTES) {
      setUploadError(`File exceeds the 500MB limit (${formatFileSize(selectedFile.size)}).`);
      return;
    }

    setUploading(true);
    try {
      const formData = new FormData();
      formData.append('file', selectedFile);
      if (evidenceName.trim()) {
        formData.append('evidence_name', evidenceName.trim());
      }
      if (evidenceType && evidenceType !== 'AUTO') {
        formData.append('evidence_type', evidenceType);
      }
      if (description.trim()) {
        formData.append('description', description.trim());
      }

      await uploadCaseEvidence(caseData.id, formData);
      setUploadSuccess(`Evidence item "${evidenceName.trim() || selectedFile.name}" successfully attached and anchored.`);
      setIsUploadModalOpen(false);
      await loadEvidence();
    } catch (err) {
      setUploadError(err.message || 'Upload failed');
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="view-container">
      <div className="navigation-bar">
        <button className="btn btn-secondary back-btn" onClick={onBack}>
          &larr; Back to Cases
        </button>
      </div>

      <div className="case-banner">
        <div className="case-banner-details">
          <div className="banner-top">
            <span className="case-banner-num font-mono">{caseData.case_number}</span>
            <span className={`status-badge status-${(caseData.status || 'active').toLowerCase()}`}>
              {caseData.status}
            </span>
          </div>
          <h2 className="case-banner-title">{caseData.title}</h2>
          {caseData.description && (
            <p className="case-banner-desc">{caseData.description}</p>
          )}
          <div className="case-banner-meta">
            <span><strong>Investigator:</strong> {caseData.investigator || 'Unassigned'}</span>
            <span><strong>Case ID:</strong> #{caseData.id}</span>
          </div>
        </div>

        <div className="banner-actions">
          <button className="btn btn-primary" onClick={handleOpenUploadModal}>
            + Attach Evidence
          </button>
          <button className="btn btn-secondary" onClick={loadEvidence} disabled={loading}>
            {loading ? 'Refreshing...' : 'Refresh Evidence'}
          </button>
          <button
            className="btn btn-secondary"
            onClick={() => window.open(`/api/cases/${caseData.id}/report`, '_blank')}
            title="Generate and view printable forensic case report"
          >
            📄 Generate Case Report
          </button>
        </div>
      </div>

      {uploadSuccess && (
        <div className="alert-box alert-success flex-between">
          <span>&#x2714; {uploadSuccess}</span>
          <button
            className="alert-close-btn"
            onClick={() => setUploadSuccess(null)}
          >
            &times;
          </button>
        </div>
      )}

      <div className="section-header">
        <h3>Chain of Evidence Items ({evidenceList.length})</h3>
        <p className="subtitle">Verified cryptographic hashes and acquisition records for this case.</p>
      </div>

      {loading && (
        <div className="state-card loading-card">
          <div className="spinner"></div>
          <p>Retrieving case evidence records...</p>
        </div>
      )}

      {error && (
        <div className="state-card error-card">
          <h3>Error Fetching Evidence</h3>
          <p>{error}</p>
          <button className="btn btn-primary" onClick={loadEvidence}>Retry</button>
        </div>
      )}

      {!loading && !error && evidenceList.length === 0 && (
        <div className="state-card empty-card">
          <p>No evidence items attached to this case yet.</p>
          <button className="btn btn-primary btn-sm mt-1" onClick={handleOpenUploadModal}>
            + Attach First Evidence Item
          </button>
        </div>
      )}

      {!loading && !error && evidenceList.length > 0 && (
        <div className="table-responsive">
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Evidence Name</th>
                <th>Type</th>
                <th>Size</th>
                <th>SHA-256 Hash</th>
                <th>Integrity</th>
                <th>Source</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {evidenceList.map((item) => (
                <tr
                  key={item.id}
                  className="clickable-row"
                  onClick={() => onSelectEvidence && onSelectEvidence(item)}
                >
                  <td className="font-mono text-muted">#{item.id}</td>
                  <td className="font-bold">
                    <div className="flex-col-gap-xs">
                      <span>{item.name}</span>
                      {item.source?.toLowerCase().includes('carving') ? (
                        <span className="type-badge badge-carved inline-block" title={item.source}>
                          &#x1F50E; Recovered via Carving
                        </span>
                      ) : item.source?.toLowerCase().includes('upload') || item.source?.toLowerCase().includes('acquisition') ? (
                        <span className="type-badge badge-uploaded inline-block" title={item.source}>
                          &#x1F4E5; Direct Acquisition
                        </span>
                      ) : null}
                    </div>
                  </td>
                  <td>
                    <span className="type-badge">{item.evidence_type}</span>
                  </td>
                  <td className="font-mono">{formatFileSize(item.file_size)}</td>
                  <td>
                    {item.sha256_hash ? (
                      <code className="hash-code" title={item.sha256_hash}>
                        {item.sha256_hash.slice(0, 16)}...{item.sha256_hash.slice(-8)}
                      </code>
                    ) : (
                      <span className="text-muted italic">Not hashed</span>
                    )}
                  </td>
                  <td>
                    <span className={`status-badge integrity-${(item.integrity_status || 'unverified').toLowerCase()}`}>
                      {item.integrity_status}
                    </span>
                  </td>
                  <td className="text-muted">{item.source || 'N/A'}</td>
                  <td>
                    <button
                      className="btn btn-primary btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectEvidence && onSelectEvidence(item);
                      }}
                    >
                      View Custody &rarr;
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Upload Evidence Modal */}
      {isUploadModalOpen && (
        <div className="modal-backdrop" onClick={handleCloseUploadModal}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Attach Real Evidence to Case</h3>
              <button className="modal-close-btn" onClick={handleCloseUploadModal} disabled={uploading}>
                &times;
              </button>
            </div>

            <form onSubmit={handleUploadSubmit}>
              <div className="modal-body">
                {uploadError && (
                  <div className="alert-box alert-error mb-1">
                    <span>&#x26A0;</span> {uploadError}
                  </div>
                )}

                {/* Dropzone */}
                <div
                  className={`dropzone-container ${isDragging ? 'dropzone-active' : ''}`}
                  onDragOver={handleDragOver}
                  onDragLeave={handleDragLeave}
                  onDrop={handleDrop}
                  onClick={() => fileInputRef.current && fileInputRef.current.click()}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    className="hidden-file-input"
                    onChange={(e) => {
                      if (e.target.files && e.target.files.length > 0) {
                        handleFileSelect(e.target.files[0]);
                      }
                    }}
                  />
                  {!selectedFile ? (
                    <div className="dropzone-prompt">
                      <span className="dropzone-icon">&#x1F4C1;</span>
                      <p className="dropzone-main-text">
                        <strong>Click to select a file</strong> or drag &amp; drop here
                      </p>
                      <p className="dropzone-sub-text">
                        Raw disk images (.dd, .raw), archives (.zip, .pst), documents (.pdf), PCAPs up to 500MB
                      </p>
                    </div>
                  ) : (
                    <div className="dropzone-file-selected">
                      <div className="file-preview-card">
                        <span className="file-preview-icon">&#x1F5C4;</span>
                        <div className="file-preview-info">
                          <strong className="file-name">{selectedFile.name}</strong>
                          <span className="file-size font-mono">{formatFileSize(selectedFile.size)}</span>
                        </div>
                        <button
                          type="button"
                          className="btn-remove-file"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedFile(null);
                          }}
                          disabled={uploading}
                          title="Remove file"
                        >
                          &times;
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                <div className="form-group mt-1">
                  <label className="form-label" htmlFor="evidence_name">
                    Evidence Display Name
                  </label>
                  <input
                    id="evidence_name"
                    type="text"
                    className="form-input"
                    placeholder="e.g. suspect_laptop_image.dd"
                    value={evidenceName}
                    onChange={(e) => setEvidenceName(e.target.value)}
                    disabled={uploading}
                  />
                  <span className="form-hint">Defaults to original filename if left blank.</span>
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="evidence_type">
                    Evidence Type
                  </label>
                  <select
                    id="evidence_type"
                    className="form-select"
                    value={evidenceType}
                    onChange={(e) => setEvidenceType(e.target.value)}
                    disabled={uploading}
                  >
                    <option value="AUTO">AUTO (Auto-Detect from File Extension)</option>
                    <option value="DISK_IMAGE">DISK_IMAGE (Forensic Image: .dd, .raw, .img, .e01)</option>
                    <option value="EMAIL_ARCHIVE">EMAIL_ARCHIVE (Mail Store: .pst, .ost, .eml, .mbox)</option>
                    <option value="NETWORK_CAPTURE">NETWORK_CAPTURE (Traffic Log: .pcap, .pcapng)</option>
                    <option value="DOCUMENT">DOCUMENT (File Artifact: .pdf, .docx, .txt)</option>
                    <option value="IMAGE">IMAGE (Graphic Evidence: .jpg, .png)</option>
                    <option value="ARCHIVE">ARCHIVE (Container: .zip, .tar, .7z)</option>
                    <option value="OTHER">OTHER (Binary / Unclassified Artifact)</option>
                  </select>
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="evidence_desc">
                    Acquisition Notes / Source
                  </label>
                  <textarea
                    id="evidence_desc"
                    className="form-textarea"
                    rows="2"
                    placeholder="e.g. Acquired from suspect workstation external drive via hardware write-blocker..."
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    disabled={uploading}
                  />
                </div>

                <div className="alert-info">
                  <strong>Forensic Integrity Assurance:</strong> The server will stream this file directly into the secure evidence vault (with a server-generated UUID path), compute the SHA-256 integrity hash, mark integrity as <code>VERIFIED</code>, and automatically mint an immutable <code>GENESIS</code> chain-of-custody event. Max size: 500MB.
                </div>
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={handleCloseUploadModal}
                  disabled={uploading}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={uploading || !selectedFile}
                >
                  {uploading ? (
                    <>
                      <span className="spinner-sm inline-block mr-1"></span>
                      Streaming to Vault...
                    </>
                  ) : (
                    'Upload & Secure Evidence'
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

