import React, { useState } from 'react';
import axios from 'axios';
import './PANEL.css';

function OutputPanel({ code }) {
  const [output, setOutput] = useState('');
  const [view, setView] = useState('');

  const fetchData = async (type) => {
    try {
      const res = await axios.post('http://localhost:8000/analyze/', { code });
      const result = res.data.result;

      switch (type) {
        case 'ast':
          setOutput(JSON.stringify(result.ast, null, 2));
          break;
        case 'errors':
          setOutput(result.errors.length ? result.errors.join('\n') : 'No syntax/semantic errors');
          break;
        case 'output':
          setOutput(
            `Language: ${res.data.language}\n\nVulnerabilities:\n` +
            (result.vulnerabilities.length
              ? result.vulnerabilities.map(v => `Line ${v.line}: ${v.detail}`).join('\n')
              : 'None') +
            `\n\nRecommendation:\n` +
            (result.rules.length ? result.rules.join('\n') : 'None')
          );
          break;
        default:
          break;
      }
      setView(type);
    } catch (error) {
      setOutput('Error fetching data from server.');
    }
  };

  return (
    <div className="output-panel">
      <h2>Actions</h2>
      <div className="button-group">
        <button onClick={() => fetchData('output')}>Rule Engine</button>
        <button onClick={() => fetchData('ast')}>AST</button>
        <button onClick={() => fetchData('errors')}>Errors</button>
      </div>
      <div className="output-box">
        <pre>{output}</pre>
      </div>
    </div>
  );
}

export default OutputPanel;
