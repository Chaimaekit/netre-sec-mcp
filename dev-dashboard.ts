import { createServer } from 'node:http';

process.env['VERCEL'] = '1'; // skips the stdio server
const { default: handler } = await import('./src/index.js');

createServer(handler).listen(3002, '127.0.0.1', () =>
  console.log('http://localhost:3002')
);