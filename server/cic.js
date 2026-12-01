// njs handlers for the ingress-connectivity-check server.
//
// Stream handlers (tcp, websocket) are used as js_filter in front of a silent
// dummy upstream: data from the client is never forwarded upstream, the
// answers are injected towards the client with s.sendDownstream().

import crypto from 'crypto';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_HANDSHAKE = 16384;

function streamInfo(s, proto) {
    const v = s.variables;
    return `pod=${v.hostname} pod_ip=${v.server_addr} port=${v.server_port} proto=${proto} ` +
        `peer=${v.remote_addr}:${v.remote_port} conn=${v.connection}`;
}

// Printable, single-line, bounded representation of client supplied data.
function sanitize(str) {
    return str.replace(/[^\x21-\x7e]/g, '_').slice(0, 64);
}

// ---------------------------------------------------------------------------
// gRPC: grpc.health.v1.Health/Check -> HealthCheckResponse{status: SERVING}
// Frame: compressed-flag(0) + length(2, big endian uint32) + protobuf(08 01)
// ---------------------------------------------------------------------------
function grpcHealthCheck(r) {
    r.headersOut['Content-Type'] = 'application/grpc';
    r.return(200, '\x00\x00\x00\x00\x02\x08\x01');
}

// ---------------------------------------------------------------------------
// TCP: answer every received line with an info line.
// ---------------------------------------------------------------------------
function tcp(s) {
    let pending = '';
    let count = 0;

    s.on('upstream', function (data) {
        pending += data.toString();
        let idx;
        while ((idx = pending.indexOf('\n')) !== -1) {
            const msg = pending.slice(0, idx).trim();
            pending = pending.slice(idx + 1);
            count++;
            s.sendDownstream(`${streamInfo(s, 'tcp')} conn_reqs=${count} msg=${sanitize(msg)}\n`);
        }
        if (pending.length > MAX_HANDSHAKE) {
            pending = '';
        }
    });
}

// ---------------------------------------------------------------------------
// WebSocket (RFC 6455): handshake, then answer every text/binary message with
// a text message containing an info line. Handles ping and close.
// A plain (non-upgrade) HTTP request gets the info line as HTTP response.
// ---------------------------------------------------------------------------
function wsFrame(opcode, payload) {
    const len = payload.length;
    let header;
    if (len < 126) {
        header = Buffer.from([0x80 | opcode, len]);
    } else if (len < 65536) {
        header = Buffer.from([0x80 | opcode, 126, len >> 8, len & 0xff]);
    } else {
        header = Buffer.alloc(10);
        header[0] = 0x80 | opcode;
        header[1] = 127;
        header.writeUInt32BE(len, 6);
    }
    return Buffer.concat([header, payload]);
}

function parseHeaders(head) {
    const headers = {};
    const lines = head.split('\r\n');
    for (let i = 1; i < lines.length; i++) {
        const c = lines[i].indexOf(':');
        if (c > 0) {
            headers[lines[i].slice(0, c).trim().toLowerCase()] = lines[i].slice(c + 1).trim();
        }
    }
    return { requestLine: lines[0], headers: headers };
}

function websocket(s) {
    let buf = Buffer.alloc(0);
    let upgraded = false;
    let closed = false;
    let count = 0;
    let extra = '';

    function info() {
        return `${streamInfo(s, 'websocket')}${extra}`;
    }

    function handshake() {
        const end = buf.indexOf('\r\n\r\n');
        if (end === -1) {
            if (buf.length > MAX_HANDSHAKE) {
                closed = true;
                s.sendDownstream('HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n');
            }
            return false;
        }
        const req = parseHeaders(buf.slice(0, end).toString());
        buf = buf.slice(end + 4);
        const h = req.headers;
        extra = ` xff="${h['x-forwarded-for'] || ''}" ingress_pod="${h['x-ingress-pod'] || ''}"`;

        const key = h['sec-websocket-key'];
        if (!key || (h['upgrade'] || '').toLowerCase() !== 'websocket') {
            const body = info() + '\n';
            closed = true;
            s.sendDownstream('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n' +
                `X-Server-Pod: ${s.variables.hostname}\r\n` +
                `Content-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
            return false;
        }

        const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
        s.sendDownstream('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
            `Sec-WebSocket-Accept: ${accept}\r\nX-Server-Pod: ${s.variables.hostname}\r\n\r\n`);
        upgraded = true;
        return true;
    }

    // Returns false when more data is needed.
    function nextFrame() {
        if (buf.length < 2) {
            return false;
        }
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) {
            if (buf.length < 4) return false;
            len = buf.readUInt16BE(2);
            off = 4;
        } else if (len === 127) {
            if (buf.length < 10) return false;
            len = buf.readUInt32BE(6);
            off = 10;
        }
        const maskOff = off;
        if (masked) off += 4;
        if (buf.length < off + len) {
            return false;
        }
        const payload = Buffer.from(buf.slice(off, off + len));
        if (masked) {
            for (let i = 0; i < payload.length; i++) {
                payload[i] ^= buf[maskOff + (i % 4)];
            }
        }
        buf = buf.slice(off + len);

        switch (opcode) {
        case 0x1: // text
        case 0x2: // binary
            count++;
            s.sendDownstream(wsFrame(0x1, Buffer.from(
                `${info()} conn_reqs=${count} msg=${sanitize(payload.toString())}`)));
            break;
        case 0x8: // close: echo the status code back
            closed = true;
            s.sendDownstream(wsFrame(0x8, payload.slice(0, 2)));
            break;
        case 0x9: // ping
            s.sendDownstream(wsFrame(0xa, payload));
            break;
        default: // pong / continuation: ignore
            break;
        }
        return true;
    }

    s.on('upstream', function (data) {
        if (closed) {
            return;
        }
        buf = Buffer.concat([buf, data]);
        if (!upgraded && !handshake()) {
            return;
        }
        while (!closed && nextFrame()) {
            // keep processing complete frames
        }
    });
}

export default { grpcHealthCheck, tcp, websocket };
