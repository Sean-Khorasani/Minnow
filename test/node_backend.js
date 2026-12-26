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
    } else if (path.startsWith('/bighead')) {
        res.setHeader('X-Big', 'A'.repeat(70 * 1024));
        res.writeHead(200, {'Content-Type': 'text/plain'});
        res.end('bighead body');
    } else if (path === '/big' || path.startsWith('/big?')) {
        res.writeHead(200, {'Content-Type': 'application/octet-stream'});
        res.end(Buffer.alloc(512 * 1024, 0x5a)); // 512 KiB
    } else if (path.startsWith('/chunked')) {
        const big = Buffer.from('0123456789abcdef'.repeat(600 * 1024 / 16));
        res.writeHead(200, {'Content-Type': 'text/plain'});
        if (path.startsWith('/chunked-slow')) {
            res.write(big.subarray(0, 400 * 1024));
            setTimeout(() => {
                for (let i = 400 * 1024; i < big.length; i += 16384)
                    res.write(big.subarray(i, Math.min(i + 16384, big.length)));
                res.end();
            }, 500);
        } else {
            for (let i = 0; i < big.length; i += 16384)
                res.write(big.subarray(i, Math.min(i + 16384, big.length)));
            res.end();
        }
    } else if (path.startsWith('/close-delimited')) {
        const big = Buffer.from('0123456789abcdef'.repeat(600 * 1024 / 16));
        res.useChunkedEncodingByDefault = false;
        res.writeHead(200, {'Content-Type': 'text/plain', 'Connection': 'close'});
        for (let i = 0; i < big.length; i += 16384)
            res.write(big.subarray(i, Math.min(i + 16384, big.length)));
        res.end();
    } else if (path.startsWith('/trailers-big')) {
        const tr = {'X-H3-Start': 'begin', 'X-H3-End': 'done-big'};
        res.writeHead(200, {
            'Content-Type': 'text/plain',
            'Trailer': 'X-H3-Start, X-H3-End'
        });
        const chunk = Buffer.alloc(16384, 0x41);
        for (let i = 0; i < 20; i++) res.write(chunk); // 320 KiB streamed
        res.addTrailers(tr);
        res.end();
    } else if (path.startsWith('/trailers')) {
        res.writeHead(200, {
            'Content-Type': 'text/plain',
            'Trailer': 'X-H3-End'
        });
        res.write('hello-trailer');
        res.addTrailers({'X-H3-End': 'done'});
        res.end();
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