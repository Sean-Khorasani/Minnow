// Minimal HTTP backend for exercising the reverse-proxy route.
// Usage: node test/node_backend.js [port]
const http = require('http');
const port = parseInt(process.argv[2] || '3000', 10);

http.createServer((req, res) => {
    const addr = req.headers['x-forwarded-for'] || 'unknown';
    // The proxy forwards the original request target verbatim, so routes
    // carry the configured mount prefix (/node).
    const path = req.url.replace(/^\/node/, '') || '/';
    if (path.startsWith('/echo')) {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            res.writeHead(200, {'Content-Type': 'application/json'});
            res.end(JSON.stringify({
                method: req.method, url: req.url, addr,
                body: body.slice(0, 256),
                trailers: req.trailers || {},
                headers: {'content-length': req.headers['content-length'] || null},
                req_headers: req.headers
            }));
        });
    } else if (path.startsWith('/big')) {
        res.writeHead(200, {'Content-Type': 'application/octet-stream'});
        res.end(Buffer.alloc(512 * 1024, 0x5a)); // 512 KiB
    } else if (path.startsWith('/status/')) {
        const code = parseInt(path.split('/')[2], 10) || 500;
        res.writeHead(code, {'Content-Type': 'text/plain'});
        res.end('status ' + code + '\n');
    } else {
        res.writeHead(200, {'Content-Type': 'text/plain'});
        res.end('node-backend ok: ' + req.url + '\n');
    }
}).listen(port, '127.0.0.1', () => {
    console.log('node backend listening on 127.0.0.1:' + port);
});