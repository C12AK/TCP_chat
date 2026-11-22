// 和 common/protocol.h 同一套帧：1 字节类型、4 字节大端长度、载荷。数字都用 bigint，避免超过 2^53 后被改掉。

export const MsgType = {
    Register: 1,
    Login: 2,
    LoginOk: 3,
    LoginFail: 4,
    Kick: 5,
    Heartbeat: 6,
    SyncReq: 7,
    SyncBatch: 8,
    ChatSend: 9,
    ChatAck: 10,
    Push: 11,
    Receipt: 12,
    FriendSearch: 13,
    FriendSearchResult: 14,
    FriendRequest: 15,
    FriendRespond: 16,
    FriendDelete: 17,
    ConvList: 18,
    GroupCreate: 19,
    GroupCreateOk: 20,
    GroupInvite: 21,
    GroupLeave: 22,
    GroupDissolve: 23,
    QueueBusy: 24,
    Error: 25,
    RegisterOk: 26,
};

const FRAME_MAX = 8 << 20;
const text = new TextEncoder();
const utf8 = new TextDecoder();

function concat(parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let off = 0;
    for (const p of parts) {
        out.set(p, off);
        off += p.length;
    }
    return out;
}

// 按字段顺序往载荷里写。str 接受字符串或原始字节。
export function writer() {
    const parts = [];
    return {
        u8(v) {
            parts.push(Uint8Array.of(v & 255));
        },
        u64(v) {
            let x = BigInt(v);
            const b = new Uint8Array(8);
            for (let i = 7; i >= 0; i--) {
                b[i] = Number(x & 0xffn);
                x >>= 8n;
            }
            parts.push(b);
        },
        str(v) {
            const u = typeof v === 'string' ? text.encode(v) : v;
            const n = u.length;
            if (n > FRAME_MAX) throw new Error('string too large');
            const len = new Uint8Array(4);
            len[0] = (n >>> 24) & 255;
            len[1] = (n >>> 16) & 255;
            len[2] = (n >>> 8) & 255;
            len[3] = n & 255;
            parts.push(len, u);
        },
        take() {
            return concat(parts);
        },
    };
}

// 从载荷里按顺序读。字节不够返回 false，不抛异常。
export function reader(buf) {
    let off = 0;
    return {
        u8() {
            if (off + 1 > buf.length) return null;
            return buf[off++];
        },
        u64() {
            if (off + 8 > buf.length) return null;
            let x = 0n;
            for (let i = 0; i < 8; i++) x = (x << 8n) | BigInt(buf[off++]);
            return x;
        },
            bytes() {
            if (off + 4 > buf.length) return null;
            const n = buf[off] * 16777216 + (buf[off + 1] << 16) + (buf[off + 2] << 8) + buf[off + 3];
            off += 4;
            if (n < 0 || off + n > buf.length) return null;
            const out = buf.slice(off, off + n);
            off += n;
            return out;
        },
        str() {
            const b = this.bytes();
            return b ? utf8.decode(b) : null;
        },
    };
}

// 组一帧。载荷超过 8MiB 抛异常。
export function buildFrame(type, payload) {
    if (payload.length > FRAME_MAX) throw new Error('frame too large');
    const out = new Uint8Array(5 + payload.length);
    out[0] = type;
    const n = payload.length;
    out[1] = (n >>> 24) & 255;
    out[2] = (n >>> 16) & 255;
    out[3] = (n >>> 8) & 255;
    out[4] = n & 255;
    out.set(payload, 5);
    return out;
}

// 把网页套接字上陆续到达的字节切成帧。半包留着，下一截再拼。
export function frameParser() {
    let buf = new Uint8Array(0);
    return {
        push(chunk) {
            const next = new Uint8Array(buf.length + chunk.length);
            next.set(buf, 0);
            next.set(chunk, buf.length);
            buf = next;
            const frames = [];
            let off = 0;
            while (buf.length - off >= 5) {
                const type = buf[off];
                const len = buf[off + 1] * 16777216 + (buf[off + 2] << 16) + (buf[off + 3] << 8) + buf[off + 4];
                if (len > FRAME_MAX) throw new Error('frame too large');
                if (buf.length - off < 5 + len) break;
                frames.push({ type, payload: buf.slice(off + 5, off + 5 + len) });
                off += 5 + len;
            }
            if (off > 0) buf = buf.slice(off);
            return frames;
        },
        reset() {
            buf = new Uint8Array(0);
        },
    };
}
