const esprima = require('esprima');

let code = '';

process.stdin.on('data', chunk => {
  code += chunk;
});

process.stdin.on('end', () => {
  try {
    const ast = esprima.parseScript(code, { loc: true });
    console.log(JSON.stringify(ast));
  } catch (e) {
    console.error('Parse error:', e.message);
    process.exit(1);
  }
});
