import React, { useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import Papa from 'papaparse';
import { demoRows } from './demo';
import './styles.css';

const demoColumns = ['ssid', 'security', 'signal', 'outcome'];
const labels = { ssid: 'Network', security: 'Security', signal: 'Signal', outcome: 'Demo result' };
const maxFileSize = 5 * 1024 * 1024;

function App() {
  const input = useRef(null);
  const [scan, setScan] = useState(null);
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const demo = scan === null;
  const columns = demo ? demoColumns : scan.columns;
  const rows = demo ? demoRows : scan.rows;

  async function importScan(event) {
    const file = event.target.files[0];
    event.target.value = '';
    if (!file) return;
    if (!/\.csv$/i.test(file.name) || file.size > maxFileSize) {
      setMessage('Choose a CSV file up to 5 MB.');
      return;
    }
    setMessage('');
    setLoading(true);
    try {
      const { data, errors } = Papa.parse(await file.text(), {
        delimiter: ',',
        skipEmptyLines: 'greedy',
      });
      const [headers = [], ...records] = data;
      const normalized = headers.map((header) => header.trim());
      if (errors.length || !records.length || normalized.some((header) => !header)
        || new Set(normalized).size !== normalized.length
        || records.some((record) => record.length !== normalized.length)) {
        setMessage('Use a CSV with unique column names and at least one row matching the header.');
        return;
      }
      setScan({ name: file.name, columns: normalized, rows: records });
    } catch {
      setMessage('The file could not be read. Try opening it again.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      <header><div className="bar"><strong>Hotspot Detection</strong><span className="status">{demo ? 'Demo mode' : 'Local preview'}</span></div></header>
      <main>
        <section className="intro">
          <h1>Wi-Fi scan review</h1>
          <p>Inspect an approved Wi-Fi scan export or explore sample prediction results.</p>
        </section>
        <section className="import panel" aria-labelledby="import-title">
          <div>
            <h2 id="import-title">Import a scan</h2>
            <p>CSV up to 5 MB. Imported data stays in this browser.</p>
          </div>
          <input ref={input} type="file" accept=".csv,text/csv" onChange={importScan} hidden />
          <button disabled={loading} onClick={() => input.current.click()}>{loading ? 'Reading file...' : 'Choose CSV'}</button>
          {message && <p className="error" role="alert">{message}</p>}
        </section>
        <div className="metrics">
          <div className="panel metric"><span>Network records</span><strong>{rows.length.toLocaleString()}</strong></div>
          <div className="panel metric"><span>{demo ? 'Flagged in demo' : 'CSV columns'}</span><strong>{demo ? rows.filter((row) => row.outcome === 'Review').length : columns.length}</strong></div>
          <div className="panel metric"><span>Prediction API</span><strong>Pending integration</strong></div>
        </div>
        <section className="panel results" aria-labelledby="results-title">
          <div className="section-head">
            <div><h2 id="results-title">{demo ? 'Sample results' : 'Imported records'}</h2>
              <p role="status">{demo ? 'Synthetic examples for exploring the interface.' : `${scan.name} · Showing ${Math.min(rows.length, 50)} of ${rows.length.toLocaleString()} records`}</p>
            </div>
            {!demo && <button className="secondary" disabled={loading} onClick={() => { setScan(null); setMessage(''); }}>Show demo</button>}
          </div>
          <div className="table-wrap" tabIndex={0} role="region" aria-label="Network records table">
            <table>
              <thead><tr>{columns.map((column) => <th scope="col" key={column}>{demo ? labels[column] : column}</th>)}</tr></thead>
              <tbody>{rows.slice(0, 50).map((row, index) => (
                <tr key={demo ? row.id : index}>{columns.map((column, columnIndex) => (
                  <td key={column}>{demo && column === 'outcome'
                    ? <span className={row.outcome === 'Review' ? 'pill review' : 'pill'}>{row.outcome}</span>
                    : (demo ? row[column] : row[columnIndex])}</td>
                ))}</tr>
              ))}</tbody>
            </table>
          </div>
        </section>
      </main>
    </>
  );
}

createRoot(document.getElementById('root')).render(<App />);
