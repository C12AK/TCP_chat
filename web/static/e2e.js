// 和 common/e2e.cpp 同一套算法：临时 X25519、16 字节盐、HKDF-SHA256、AES-256-GCM。
// 私钥在浏览器里以 32 字节保存。发给服务器的公钥也是 32 字节。

const info = new TextEncoder().encode('tcpchat-e2e-v1');
const pkcs8Prefix = Uint8Array.from([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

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

// 浏览器把 32 字节私钥包成 PKCS8 才能导入。前缀是 X25519 固定头。
function pkcs8FromRaw(priv) {
    return concat([pkcs8Prefix, priv]);
}

// 导入 32 字节公钥。长度不对会失败。
async function importPub(pub) {
    return crypto.subtle.importKey('raw', pub, { name: 'X25519' }, true, []);
}

// 导入 32 字节私钥，用来做 X25519。
async function importPriv(priv) {
    return crypto.subtle.importKey('pkcs8', pkcs8FromRaw(priv), { name: 'X25519' }, false, ['deriveBits']);
}

// 用己方私钥和对方公钥算出 32 字节共享秘密，再按本协议导出 AES 密钥。
async function messageKey(priv, peerPub, salt) {
    const mine = await importPriv(priv);
    const peer = await importPub(peerPub);
    const secret = await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, mine, 256);
    const ikm = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
    const key = await crypto.subtle.deriveBits({
        name: 'HKDF',
        hash: 'SHA-256',
        salt,
        info,
    }, ikm, 256);
    return new Uint8Array(key);
}

// 生成长期密钥。priv 和 pub 都是 32 字节。必须在 https 页面里调用。
export async function generate() {
    if (!crypto.subtle) throw new Error('请用 https 打开这个页面');
    const kp = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    return { priv: pkcs8.slice(pkcs8Prefix.length), pub };
}

// 封一封信。布局与 C++ 相同：临时公钥、盐、12 字节 IV、密文、16 字节标签。
export async function seal(recipientPub, plain) {
    const eph = await generate();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const keyBytes = await messageKey(eph.priv, recipientPub, salt);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aes = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
    const boxed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, aes, plain));
    const out = new Uint8Array(32 + 16 + 12 + boxed.length);
    out.set(eph.pub, 0);
    out.set(salt, 32);
    out.set(iv, 48);
    out.set(boxed, 60);
    return out;
}

// 用长期私钥拆开。对不上或被改过时返回 null，不给出半截明文。
export async function open(priv, blob) {
    if (!priv || blob.length < 32 + 16 + 12 + 16) return null;
    const epub = blob.slice(0, 32);
    const salt = blob.slice(32, 48);
    const iv = blob.slice(48, 60);
    const boxed = blob.slice(60);
    try {
        const keyBytes = await messageKey(priv, epub, salt);
        const aes = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
        const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, aes, boxed);
        return new Uint8Array(plain);
    } catch {
        return null;
    }
}
