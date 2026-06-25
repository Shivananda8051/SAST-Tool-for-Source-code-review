import React, { useRef, useState } from 'react';
import './IDEBox.css';
import MonacoEditor from 'react-monaco-editor';

function IDEBox({ code, setCode }) {
  const fileInputRef = useRef(null);
  const [loading, setLoading] = useState(false);

  const handleUpload = (e) => {
    const reader = new FileReader();
    reader.onload = (event) => setCode(event.target.result);
    reader.readAsText(e.target.files[0]);
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(code).then(() => {
      alert('Code copied to clipboard!');
    });
  };

  const handleRun = () => {
    setLoading(true);
    setTimeout(() => {
      // Simulated delay only, no output
      setLoading(false);
    }, 2000);
  };

  return (
    <div className="ide-container">
      {loading && (
        <div className="loading-overlay">
          <div className="loading-box">
            <div className="spinner"></div>
            <p>Running Code...</p>
          </div>
        </div>
      )}

      <div className={`ide-box ${loading ? 'blur-background' : ''}`}>
        <div className="ide-header">
          <button className="upload-btn" onClick={() => fileInputRef.current.click()}>Upload File</button>
          <input
            type="file"
            accept=".js,.py,.java,.cpp,.c,.ts,.json,.txt"
            onChange={handleUpload}
            ref={fileInputRef}
            style={{ display: 'none' }}
          />
          <button className="copy-btn" onClick={handleCopy}>Copy Code</button>
          <button className="run-btn" onClick={handleRun}>Run Code</button>
        </div>

        <MonacoEditor
          width="100%"
          height="60vh"
          language="javascript"
          value={code}
          onChange={setCode}
          theme="vs-dark"
          options={{
            fontSize: 14,
            minimap: { enabled: false },
            automaticLayout: true,
          }}
        />
      </div>
    </div>
  );
}

export default IDEBox;
