'use strict';
const express = require('express');
const helmet = require('helmet');

const app = express();
app.use(helmet());
app.use(express.json({ limit: '100kb' }));

app.get('/healthz', (req, res) => {
  res.json({ ok: true });
});

app.get('/items', (req, res) => {
  const items = store.list();
  res.json(items);
});

const port = Number(process.env.PORT) || 3000;
app.listen(port, () => {
  console.log('listening on port ' + port);
});
