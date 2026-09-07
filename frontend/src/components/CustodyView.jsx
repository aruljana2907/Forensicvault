import React, { useState, useEffect } from 'react';
import { fetchEvidenceCustody, fetchCaseAnchor, computeEventHash } from '../api';

export default function CustodyView({ evidenceItem, caseData, onBack }) {
  const [custodyEvents, setCustodyEvents] = useState([]);
  const [verificationMap, setVerificationMap] = useState({});
  const [anchorInfo, setAnchorInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const loadData = async () => {
    if (!evidenceItem?.id) return;
    setLoading(true);
    setError(null);
    try {
      // 1. Fetch custody events & anchor in parallel
      const [events, anchor] = await Promise.all([
        fetchEvidenceCustody(evidenceItem.id),
        caseData?.case_number ? fetchCaseAnchor(caseData.case_number) : Promise.resolve(null),
      ]);

      setCustodyEvents(events);
      setAnchorInfo(anchor);

      // 2. Perform dual-verification on each event in the timeline:
      // Check 1: Recomputed hash matches stored event_hash
      // Check 2: previous_hash correctly links to preceding event's event_hash
      const vMap = {};
      for (let i = 0; i < events.length; i++) {
        const ev = events[i];
        let contentValid = false;
        let linkValid = false;
        let contentReason = '';
        let linkReason = '';

        // Check 1: Content verification
        try {
          // Attempt standard formula
          const calcHash = await computeEventHash(ev);
          if (calcHash.toLowerCase() === (ev.event_hash || '').toLowerCase()) {
            contentValid = true;
          } else {
            // Also test if previous_hash was empty string instead of 'None'
            const evWithEmpty = { ...ev, previous_hash: '' };
            const calcEmpty = await computeEventHash(evWithEmpty);
            if (calcEmpty.toLowerCase() === (ev.event_hash || '').toLowerCase()) {
              contentValid = true;
            } else {
              contentReason = `Content mismatch: recomputed ${calcHash.slice(0, 10)}... vs stored ${(ev.event_hash || '').slice(0, 10)}...`;
            }
          }
        } catch (hErr) {
          contentReason = `Hash computation error: ${hErr.message}`;
        }

        // Check 2: Linkage verification
        if (i === 0) {
          // Genesis event: valid if previous_hash is 'GENESIS' or null/None for initial legacy events
          if (!ev.previous_hash || ev.previous_hash === 'GENESIS' || ev.previous_hash === 'None') {
            linkValid = true;
          } else {
            linkReason = `Genesis event has unexpected previous_hash: ${ev.previous_hash.slice(0, 10)}...`;
          }
        } else {
          const priorEvent = events[i - 1];
          if (ev.previous_hash && priorEvent.event_hash && ev.previous_hash.toLowerCase() === priorEvent.event_hash.toLowerCase()) {
            linkValid = true;
          } else {
            linkReason = `Broken link: previous_hash does not match event #${priorEvent.id}'s hash`;
          }
        }

        vMap[ev.id] = {
          contentValid,
          linkValid,
          intact: contentValid && linkValid,
          contentReason,
          linkReason,
        };
      }

      setVerificationMap(vMap);
    } catch (err) {
      setError(err.message || 'Failed to load custody timeline');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [evidenceItem?.id, caseData?.case_number]);

  // Check overall chain health
  const allEventsIntact =
    custodyEvents.length > 0 &&
    custodyEvents.every((ev) => verificationMap[ev.id]?.intact);

  const firstBrokenEvent = custodyEvents.find(
    (ev) => verificationMap[ev.id] && !verificationMap[ev.id].intact
  );

  return (
    <div className="view-container">
      <div className="navigation-bar">
        <button className="btn btn-secondary back-btn" onClick={onBack}>
          &larr; Back to Evidence List
        </button>
      </div>

      {/* Evidence Summary Header */}
      <div className="case-banner">
        <div className="case-banner-details">
          <div className="banner-top">
            <span className="case-banner-num font-mono">Evidence #{evidenceItem.id}</span>
            <span className="type-badge">{evidenceItem.evidence_type}</span>
            <span className={`status-badge integrity-${(evidenceItem.integrity_status || 'unverified').toLowerCase()}`}>
              {evidenceItem.integrity_status}
            </span>
          </div>
          <h2 className="case-banner-title">{evidenceItem.name}</h2>
          <div className="case-banner-meta">
            <span><strong>Case:</strong> {caseData.case_number} ({caseData.title})</span>
            <span><strong>Source:</strong> {evidenceItem.source || 'N/A'}</span>
          </div>
          {evidenceItem.sha256_hash && (
            <div className="evidence-hash-row">
              <span className="text-muted font-bold">Evidence SHA-256:</span>
              <code className="hash-code">{evidenceItem.sha256_hash}</code>
            </div>
          )}
        </div>

        <div className="banner-actions">
          <button className="btn btn-secondary" onClick={loadData} disabled={loading}>
            {loading ? 'Verifying...' : 'Refresh Timeline'}
          </button>
        </div>
      </div>

      {/* Blockchain Anchor Panel */}
      {anchorInfo && anchorInfo.anchored ? (
        <div className="anchor-panel anchor-verified">
          <div className="anchor-header">
            <div className="anchor-icon">&#x26D3;&#xFE0F;</div>
            <div>
              <h3 className="anchor-title">Anchored on Blockchain</h3>
              <span className="anchor-subtitle">
                Immutable On-Chain Forensic Custody Record (Block #{anchorInfo.block_number})
              </span>
            </div>
            <span className="badge badge-online ml-auto">&#x25CF; On-Chain Verified</span>
          </div>
          <div className="anchor-body">
            <div className="anchor-detail-grid">
              <div>
                <span className="anchor-label">Transaction Hash:</span>
                <code className="font-mono text-accent block break-all">{anchorInfo.tx_hash}</code>
              </div>
              <div>
                <span className="anchor-label">Merkle Root:</span>
                <code className="font-mono text-accent block break-all">{anchorInfo.root_hash}</code>
              </div>
              <div>
                <span className="anchor-label">Block Number:</span>
                <span className="font-mono font-bold text-main">#{anchorInfo.block_number}</span>
              </div>
              <div>
                <span className="anchor-label">Anchored At:</span>
                <span className="text-muted">{anchorInfo.anchored_at || 'Confirmed'}</span>
              </div>
            </div>
            <p className="anchor-note">
              &#x1F6E1;&#xFE0F; <strong>Cryptographic Proof of Authenticity:</strong> This case's Merkle root
              is permanently sealed into smart contract block #{anchorInfo.block_number}. Any modification to evidence
              files or custody records will produce a mathematical mismatch against this immutable state.
            </p>
          </div>
        </div>
      ) : (
        <div className="anchor-panel anchor-pending">
          <div className="anchor-header">
            <div className="anchor-icon">&#x26A0;&#xFE0F;</div>
            <div>
              <h4 className="text-main">Blockchain Anchor Status</h4>
              <span className="subtitle">Case {caseData.case_number} has not yet been anchored to the blockchain.</span>
            </div>
          </div>
        </div>
      )}

      {/* Chain Status Summary Banner */}
      {!loading && !error && custodyEvents.length > 0 && (
        <div className={`chain-summary-banner ${allEventsIntact ? 'chain-valid' : 'chain-broken'}`}>
          {allEventsIntact ? (
            <div className="summary-content">
              <span className="summary-icon">&#x2705;</span>
              <div>
                <strong>Cryptographic Chain of Custody: INTACT (100% Verified)</strong>
                <p className="subtitle">
                  Every custody event in this timeline has passed dual verification: (1) internal SHA-256 payload integrity,
                  and (2) backward cryptographic hash linkage to its predecessor.
                </p>
              </div>
            </div>
          ) : (
            <div className="summary-content">
              <span className="summary-icon">&#x26A0;&#xFE0F;</span>
              <div>
                <strong>Chain of Custody Alert: CHAIN BROKEN / TAMPER DETECTED</strong>
                <p className="subtitle">
                  Tampering or broken cryptographic linkage detected at Event #{firstBrokenEvent?.id} ({firstBrokenEvent?.event_type}).
                  {verificationMap[firstBrokenEvent?.id]?.contentReason && (
                    <span className="block text-danger font-bold mt-1">
                      Reason: {verificationMap[firstBrokenEvent?.id].contentReason}
                    </span>
                  )}
                  {verificationMap[firstBrokenEvent?.id]?.linkReason && (
                    <span className="block text-danger font-bold mt-1">
                      Reason: {verificationMap[firstBrokenEvent?.id].linkReason}
                    </span>
                  )}
                </p>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Custody Timeline */}
      <div className="section-header">
        <h3>Custody Event Timeline ({custodyEvents.length})</h3>
        <p className="subtitle">Chronological ledger of legal acquisition, verification, and handler transfers.</p>
      </div>

      {loading && (
        <div className="state-card loading-card">
          <div className="spinner"></div>
          <p>Retrieving custody timeline and validating cryptographic hashes...</p>
        </div>
      )}

      {error && (
        <div className="state-card error-card">
          <h3>Error Loading Custody Data</h3>
          <p>{error}</p>
          <button className="btn btn-primary" onClick={loadData}>Retry</button>
        </div>
      )}

      {!loading && !error && custodyEvents.length === 0 && (
        <div className="state-card empty-card">
          <p>No custody events registered for this evidence item yet.</p>
        </div>
      )}

      {!loading && !error && custodyEvents.length > 0 && (
        <div className="timeline-container">
          {custodyEvents.map((ev, idx) => {
            const v = verificationMap[ev.id] || { intact: false, contentValid: false, linkValid: false };
            return (
              <div key={ev.id} className="timeline-item">
                <div className="timeline-marker-col">
                  <div className={`timeline-marker ${v.intact ? 'marker-valid' : 'marker-invalid'}`}>
                    {v.intact ? '✓' : '!'}
                  </div>
                  {idx < custodyEvents.length - 1 && <div className="timeline-line"></div>}
                </div>

                <div className={`timeline-card ${v.intact ? 'card-intact' : 'card-tampered'}`}>
                  <div className="timeline-card-header">
                    <div className="event-primary-info">
                      <span className="event-type-badge font-mono font-bold">{ev.event_type}</span>
                      <span className="event-actor font-bold">By: {ev.actor}</span>
                    </div>

                    <div className="event-verification-status">
                      {v.intact ? (
                        <span className="chain-badge badge-intact">&#x26D3;&#xFE0F; Chain Intact</span>
                      ) : (
                        <span className="chain-badge badge-broken">&#x26A0;&#xFE0F; Chain Broken</span>
                      )}
                    </div>
                  </div>

                  <p className="event-description">{ev.description || 'No description provided.'}</p>

                  <div className="event-meta-footer">
                    <span className="event-timestamp text-muted">
                      <strong>Timestamp:</strong> {new Date(ev.created_at).toLocaleString()}
                    </span>
                    <span className="event-id text-muted font-mono">Event #{ev.id}</span>
                  </div>

                  {/* Cryptographic Hash Inspection Box */}
                  <div className="crypto-details-box">
                    <div className="crypto-row">
                      <span className="crypto-label">Event Hash:</span>
                      <code className="crypto-val" title={ev.event_hash}>{ev.event_hash}</code>
                      {v.contentValid ? (
                        <span className="check-tag text-success">✓ Payload Verified</span>
                      ) : (
                        <span className="check-tag text-danger">✗ Payload Hash Mismatch</span>
                      )}
                    </div>

                    <div className="crypto-row">
                      <span className="crypto-label">Previous Hash:</span>
                      <code className="crypto-val" title={ev.previous_hash || 'GENESIS'}>
                        {ev.previous_hash || 'GENESIS'}
                      </code>
                      {v.linkValid ? (
                        <span className="check-tag text-success">✓ Link Valid</span>
                      ) : (
                        <span className="check-tag text-danger">✗ Link Disconnected</span>
                      )}
                    </div>

                    {!v.intact && (
                      <div className="tamper-explanation text-danger">
                        {v.contentReason && <div>&bull; {v.contentReason}</div>}
                        {v.linkReason && <div>&bull; {v.linkReason}</div>}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
