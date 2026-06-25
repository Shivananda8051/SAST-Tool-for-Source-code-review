import React, { useState } from 'react';
import './App.css';
import IDEBox from "./components/IDEBox";
import OutputPanel from "./components/PANEL";




function App() {
  const [code, setCode] = useState('// Write your code here');

  return (
    <div className="container">
      <IDEBox code={code} setCode={setCode} />
      <OutputPanel code={code} />
    </div>
  );
}

export default App;
