import React, { useState, useEffect } from 'react';
import { fetchCases, searchCases, createCase } from '../api';

export default function CasesView({ onSelectCase }) {
  const [cases, setCases] = useState([]);
  const [allCases, setAllCases] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [searching, setSearching] = useState(false);

  // New Case Modal State
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  const [createForm, setCreateForm] = useState({
    case_number: '',
    title: '',
    description: '',
    investigator: '',
    status: 'ACTIVE'
  });
  const [createError, setCreateError] = useState(null);
  const [creating, setCreating] = useState(false);

  const loadCases = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchCases();
      setCases(data);
      setAllCases(data);
    } catch (err) {
      setError(err.message || 'Failed to connect to ForensicVault API');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadCases();
  }, []);

  // Debounced search
  useEffect(() => {
    const delayDebounceFn = setTimeout(async () => {
      const trimmed = searchQuery.trim();
      if (!trimmed) {
        // If empty, restore all cases without extra backend roundtrip if available
        if (allCases.length > 0) {
          setCases(allCases);
        } else {
          loadCases();
        }
        return;
      }

      setSearching(true);
      try {
        const results = await searchCases(trimmed);
        setCases(results);
      } catch (err) {
        console.error('Search failed:', err);
      } finally {
        setSearching(false);
      }
    }, 250);

    return () => clearTimeout(delayDebounceFn);
  }, [searchQuery, allCases]);

  const handleOpenCreateModal = () => {
    setCreateForm({
      case_number: '',
      title: '',
      description: '',
      investigator: '',
      status: 'ACTIVE'
    });
    setCreateError(null);
    setIsCreateModalOpen(true);
  };

  const handleCloseCreateModal = () => {
    setIsCreateModalOpen(false);
    setCreateError(null);
  };

  const handleCreateSubmit = async (e) => {
    e.preventDefault();
    setCreateError(null);

    const caseNum = createForm.case_number.trim();
    const title = createForm.title.trim();

    if (!caseNum) {
      setCreateError('Case number is required (e.g. FV-2026-002).');
      return;
    }

    if (!title) {
      setCreateError('Case title is required.');
      return;
    }

    // Client-side duplicate check against loaded cases
    const isDuplicate = allCases.some(
      (c) => c.case_number.toLowerCase() === caseNum.toLowerCase()
    );
    if (isDuplicate) {
      setCreateError(`Case number '${caseNum}' already exists. Case numbers must be unique.`);
      return;
    }

    setCreating(true);
    try {
      const payload = {
        case_number: caseNum,
        title: title,
        description: createForm.description.trim() || null,
        investigator: createForm.investigator.trim() || null,
        status: createForm.status || 'ACTIVE'
      };

      await createCase(payload);
      setIsCreateModalOpen(false);
      await loadCases();
    } catch (err) {
      setCreateError(err.message || 'Failed to create case');
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="view-container">
      <div className="view-header">
        <div>
          <h2>Forensic Cases</h2>
          <p className="subtitle">Select an active investigation case or create a new case profile.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-primary" onClick={handleOpenCreateModal}>
            + New Case
          </button>
          <button className="btn btn-secondary" onClick={loadCases} disabled={loading || searching}>
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {/* Case Search Bar */}
      <div className="search-bar-container">
        <span className="search-icon">&#x1F50D;</span>
        <input
          type="text"
          className="search-input"
          placeholder="Search cases by case number (e.g. FV-2026-001) or title..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
        />
        {searchQuery && (
          <button
            className="search-clear-btn"
            onClick={() => setSearchQuery('')}
            title="Clear search"
          >
            &times;
          </button>
        )}
        {searching && <div className="spinner-sm search-spinner"></div>}
      </div>

      {loading && (
        <div className="state-card loading-card">
          <div className="spinner"></div>
          <p>Loading forensic cases from backend...</p>
        </div>
      )}

      {error && (
        <div className="state-card error-card">
          <h3>Error Loading Cases</h3>
          <p>{error}</p>
          <button className="btn btn-primary" onClick={loadCases}>Retry</button>
        </div>
      )}

      {!loading && !error && cases.length === 0 && (
        <div className="state-card empty-card">
          <p>
            {searchQuery
              ? `No forensic cases matching query "${searchQuery}".`
              : 'No forensic cases found in database.'}
          </p>
          {searchQuery && (
            <button className="btn btn-secondary btn-sm mt-1" onClick={() => setSearchQuery('')}>
              Clear Search Filter
            </button>
          )}
        </div>
      )}

      {!loading && !error && cases.length > 0 && (
        <div className="table-responsive">
          <table className="data-table">
            <thead>
              <tr>
                <th>Case Number</th>
                <th>Title</th>
                <th>Investigator</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {cases.map((c) => (
                <tr
                  key={c.id}
                  className="clickable-row"
                  onClick={() => onSelectCase(c)}
                >
                  <td className="font-mono font-bold text-accent">{c.case_number}</td>
                  <td>
                    <div className="case-title">{c.title}</div>
                    {c.description && (
                      <div className="case-desc">{c.description}</div>
                    )}
                  </td>
                  <td>{c.investigator || 'Unassigned'}</td>
                  <td>
                    <span className={`status-badge status-${(c.status || 'active').toLowerCase()}`}>
                      {c.status}
                    </span>
                  </td>
                  <td>
                    <button
                      className="btn btn-primary btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectCase(c);
                      }}
                    >
                      View Evidence &rarr;
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* New Case Modal */}
      {isCreateModalOpen && (
        <div className="modal-backdrop" onClick={handleCloseCreateModal}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Create New Investigation Case</h3>
              <button className="modal-close-btn" onClick={handleCloseCreateModal}>
                &times;
              </button>
            </div>

            <form onSubmit={handleCreateSubmit}>
              <div className="modal-body">
                {createError && (
                  <div className="alert-box alert-error mb-1">
                    <span>&#x26A0;</span> {createError}
                  </div>
                )}

                <div className="form-group">
                  <label className="form-label" htmlFor="case_number">
                    Case Number <span className="text-danger">*</span>
                  </label>
                  <input
                    id="case_number"
                    type="text"
                    className="form-input font-mono"
                    placeholder="e.g. FV-2026-002"
                    value={createForm.case_number}
                    onChange={(e) =>
                      setCreateForm({ ...createForm, case_number: e.target.value })
                    }
                    autoFocus
                    required
                  />
                  <span className="form-hint">Must be unique across all investigation cases.</span>
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="case_title">
                    Case Title <span className="text-danger">*</span>
                  </label>
                  <input
                    id="case_title"
                    type="text"
                    className="form-input"
                    placeholder="e.g. Enterprise Server Intrusion Analysis"
                    value={createForm.title}
                    onChange={(e) =>
                      setCreateForm({ ...createForm, title: e.target.value })
                    }
                    required
                  />
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="case_desc">
                    Description / Scope
                  </label>
                  <textarea
                    id="case_desc"
                    className="form-textarea"
                    rows="3"
                    placeholder="Incident summary, scope of digital evidence acquisition, or targeted artifacts..."
                    value={createForm.description}
                    onChange={(e) =>
                      setCreateForm({ ...createForm, description: e.target.value })
                    }
                  />
                </div>

                <div className="form-row-2">
                  <div className="form-group">
                    <label className="form-label" htmlFor="case_investigator">
                      Lead Investigator
                    </label>
                    <input
                      id="case_investigator"
                      type="text"
                      className="form-input"
                      placeholder="e.g. Special Agent J. Miller"
                      value={createForm.investigator}
                      onChange={(e) =>
                        setCreateForm({ ...createForm, investigator: e.target.value })
                      }
                    />
                  </div>

                  <div className="form-group">
                    <label className="form-label" htmlFor="case_status">
                      Initial Status
                    </label>
                    <select
                      id="case_status"
                      className="form-select"
                      value={createForm.status}
                      onChange={(e) =>
                        setCreateForm({ ...createForm, status: e.target.value })
                      }
                    >
                      <option value="ACTIVE">ACTIVE</option>
                      <option value="PENDING">PENDING</option>
                      <option value="CLOSED">CLOSED</option>
                    </select>
                  </div>
                </div>
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={handleCloseCreateModal}
                  disabled={creating}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={creating}
                >
                  {creating ? 'Creating Case...' : 'Create Case'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

