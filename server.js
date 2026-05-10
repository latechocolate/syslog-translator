const express = require('express');
const path = require('path');
const SyslogTranslator = require('./public/translator');

const PORT = process.env.PORT || 8095;
const app = express();

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public'), {
  extensions: ['html'],
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache');
  },
}));

app.post('/api/translate', (req, res) => {
  const input = typeof req.body?.input === 'string' ? req.body.input : '';
  res.json(SyslogTranslator.translateMany(input));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Syslog-Translator listening on :${PORT}`);
});
