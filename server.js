const http = require('http');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 8080;
const ALLOWED_ORIGINS = process.env.ALLOWED_ORIGINS
  ? process.env.ALLOWED_ORIGINS.split(',')
  : null; // null = allow all (dev mode)

// Only allow connection to standard RustDesk ports
const ALLOWED_PORT_RANGE = [21116, 21200];

function isPortAllowed(port) {
  return port >= ALLOWED_PORT_RANGE[0] && port <= ALLOWED_PORT_RANGE[1];
}

function isPrivateIP(host) {
  // Block connections to private/internal IPs (SSRF prevention)
  const parts = host.split('.');
  if (parts.length === 4) {
    const a = parseInt(parts[0]);
    const b = parseInt(parts[1]);
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 127) return true;
    if (a === 0) return true;
  }
  if (host === 'localhost' || host === '::1') return true;
  return false;
}

const server = http.createServer((req, res) => {
  // Health check endpoint
  res.setHeader('Access-Control-Allow-Origin', '*');
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok' }));
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('Solvx WS Proxy');
});

const wss = new WebSocketServer({ server });

wss.on('connection', (clientWs, req) => {
  // Check origin
  if (ALLOWED_ORIGINS) {
    const origin = req.headers.origin || '';
    if (!ALLOWED_ORIGINS.some(o => origin.startsWith(o))) {
      console.log(`Rejected connection from origin: ${origin}`);
      clientWs.close(1008, 'Origin not allowed');
      return;
    }
  }

  // Parse target from URL query
  const url = new URL(req.url, `http://${req.headers.host}`);
  const target = url.searchParams.get('target');

  if (!target) {
    clientWs.close(1008, 'Missing target parameter');
    return;
  }

  // Validate target format: host:port
  const colonIdx = target.lastIndexOf(':');
  if (colonIdx <= 0) {
    clientWs.close(1008, 'Invalid target format (expected host:port)');
    return;
  }

  const targetHost = target.substring(0, colonIdx);
  const targetPort = parseInt(target.substring(colonIdx + 1));

  if (isNaN(targetPort) || targetPort < 1 || targetPort > 65535) {
    clientWs.close(1008, 'Invalid port');
    return;
  }

  if (!isPortAllowed(targetPort)) {
    clientWs.close(1008, 'Port not in allowed range');
    return;
  }

  if (isPrivateIP(targetHost)) {
    clientWs.close(1008, 'Private IPs not allowed');
    return;
  }

  console.log(`Proxying to ws://${targetHost}:${targetPort}`);

  // Connect to upstream RustDesk server
  const upstreamWs = new WebSocket(`ws://${targetHost}:${targetPort}`, {
    handshakeTimeout: 10000,
  });

  let clientClosed = false;
  let upstreamClosed = false;

  upstreamWs.on('open', () => {
    console.log(`Connected to upstream ${targetHost}:${targetPort}`);
  });

  // Relay: upstream -> client
  upstreamWs.on('message', (data, isBinary) => {
    if (clientWs.readyState === WebSocket.OPEN) {
      clientWs.send(data, { binary: isBinary });
    }
  });

  // Relay: client -> upstream
  clientWs.on('message', (data, isBinary) => {
    if (upstreamWs.readyState === WebSocket.OPEN) {
      upstreamWs.send(data, { binary: isBinary });
    }
  });

  // Handle close
  clientWs.on('close', (code, reason) => {
    clientClosed = true;
    if (!upstreamClosed) {
      upstreamWs.close();
    }
  });

  upstreamWs.on('close', (code, reason) => {
    upstreamClosed = true;
    if (!clientClosed) {
      clientWs.close();
    }
  });

  // Handle errors
  clientWs.on('error', (err) => {
    console.error('Client WS error:', err.message);
    if (!upstreamClosed) upstreamWs.close();
  });

  upstreamWs.on('error', (err) => {
    console.error('Upstream WS error:', err.message);
    if (!clientClosed) {
      clientWs.close(1011, 'Upstream connection failed');
    }
  });
});

server.listen(PORT, () => {
  console.log(`WS Proxy listening on port ${PORT}`);
});
