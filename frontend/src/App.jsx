import React, { useState, useEffect } from 'react';
import CasesView from './components/CasesView';
import EvidenceView from './components/EvidenceView';
import CustodyView from './components/CustodyView';
import OperationsView from './components/OperationsView';
import { checkHealth } from './api';
import './App.css';

export default function App() {
  const [currentNav, setCurrentNav] = useState('cases'); // 'cases' | 'operations'
  const [selectedCase, setSelectedCase] = useState(null);
  const [selectedEvidence, setSelectedEvidence] = useState(null);
  const [backendStatus, setBackendStatus] = useState({ connected: false, checking: true });

  useEffect(() => {
    async function verifyBackend() {
      const res = await checkHealth();
      if (res && res.status === 'healthy') {
        setBackendStatus({ connected: true, checking: false });
      } else {
        setBackendStatus({ connected: false, checking: false });
      }
    }
    verifyBackend();
    const interval = setInterval(verifyBackend, 15000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="app-layout">
      <header className="app-header">
        <div className="header-brand">
          <div className="brand-icon">&#x1F6E1;</div>
          <div>
            <h1 className="brand-title">ForensicVault</h1>
            <span className="brand-tagline">Digital Forensics & Cryptographic Evidence Platform</span>
          </div>
        </div>

        {/* Top-Level Navigation Switcher */}
        <nav className="header-nav">
          <button
            className={`nav-tab-btn ${currentNav === 'cases' ? 'nav-tab-btn-active' : ''}`}
            onClick={() => setCurrentNav('cases')}
          >
            &#x1F4C2; Cases & Evidence
          </button>
          <button
            className={`nav-tab-btn ${currentNav === 'operations' ? 'nav-tab-btn-active' : ''}`}
            onClick={() => setCurrentNav('operations')}
          >
            &#x2699;&#xFE0F; Engine Operations
          </button>
        </nav>

        <div className="header-status">
          {backendStatus.checking ? (
            <span className="badge badge-checking">&#x25CB; Checking Backend...</span>
          ) : backendStatus.connected ? (
            <span className="badge badge-online">&#x25CF; API Connected (8000)</span>
          ) : (
            <span className="badge badge-offline">&#x25CF; Backend Disconnected</span>
          )}
        </div>
      </header>

      <main className="app-main">
        {currentNav === 'operations' ? (
          <OperationsView />
        ) : selectedEvidence ? (
          <CustodyView
            evidenceItem={selectedEvidence}
            caseData={selectedCase}
            onBack={() => setSelectedEvidence(null)}
          />
        ) : selectedCase ? (
          <EvidenceView
            caseData={selectedCase}
            onBack={() => setSelectedCase(null)}
            onSelectEvidence={(item) => setSelectedEvidence(item)}
          />
        ) : (
          <CasesView
            onSelectCase={(c) => {
              setSelectedCase(c);
              setSelectedEvidence(null);
            }}
          />
        )}
      </main>

      <footer className="app-footer">
        <p>ForensicVault Core &bull; Secure Digital Custody &bull; Local API @ 127.0.0.1:8000</p>
      </footer>
    </div>
  );
}
