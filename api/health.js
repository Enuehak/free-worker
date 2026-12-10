'use strict';
const { health } = require('../lib/worker');

module.exports = (req, res) => {
  if (req.method === 'OPTIONS') {
    res.setHeader('access-control-allow-origin', '*');
    res.setHeader('access-control-allow-headers', 'authorization,content-type');
    res.setHeader('access-control-allow-methods', 'GET,POST,OPTIONS');
    return res.status(204).end();
  }
  return health(res);
};
