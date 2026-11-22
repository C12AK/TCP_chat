// 这台浏览器里解开后的正文。按用户 id 分开存。
// pending 是已发出、还没拿到服务器消息 id 的草稿；msgs 是已确认或已收到的正文。

function done(req) {
    return new Promise((resolve, reject) => {
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
    });
}

// 打开该用户的本地库，没有就建出四张表。
function openDb(userId) {
    return new Promise((resolve, reject) => {
        const req = indexedDB.open('tcpchat-' + userId.toString(), 1);
        req.onupgradeneeded = () => {
            const db = req.result;
            if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta');
            if (!db.objectStoreNames.contains('msgs')) db.createObjectStore('msgs');
            if (!db.objectStoreNames.contains('hidden')) db.createObjectStore('hidden');
            if (!db.objectStoreNames.contains('pending')) db.createObjectStore('pending');
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
    });
}

// 本机记录。id 用十进制字符串当键，读写时再变回 bigint。
export function createStore() {
    let db = null;
    const earlyStatus = new Map(); // 正文还没入库时先到的状态
    const readUpto = new Map();    // 会话 -> 已经看过的最大消息编号

    function store(name, mode) {
        return db.transaction(name, mode).objectStore(name);
    }

    return {
        // 切换到这个用户的库。
        async open(userId) {
            db = await openDb(userId);
        },

        // 注册成功后把 32 字节私钥留下。
        async savePriv(priv) {
            await done(store('meta', 'readwrite').put(priv, 'priv'));
        },

        // 没有密钥时返回 null。换浏览器或清掉站点数据后就是这种情况。
        async loadPriv() {
            const v = await done(store('meta', 'readonly').get('priv'));
            return v || null;
        },

        // 记下一条已发出、还没拿到服务器消息 id 的明文。
        async addPending(convId, nonce, body) {
            const key = nonce.toString();
            await done(store('pending', 'readwrite').put({ convId: convId.toString(), body, nonce: key }, key));
        },

        // 确认到达：按 nonce 找到草稿，写成正式消息，再删掉草稿。发送者记 0，界面上显示成「我」。
        async bindAck(nonce, msgId) {
            const key = nonce.toString();
            const row = await done(store('pending', 'readonly').get(key));
            if (!row) return;
            if (!(await this.hasMessage(msgId))) {
                await this.upsert(msgId, BigInt(row.convId), 0n, 0n, row.body);
            } else {
                await this.applyEarly(BigInt(row.convId), msgId);
            }
            await done(store('pending', 'readwrite').delete(key));
        },

        // 本机是否已经有这个服务器消息 id。推送和补拉可能各来一次。
        async hasMessage(msgId) {
            const v = await done(store('msgs', 'readonly').get(msgId.toString()));
            return !!v;
        },

        // 插入一条已解开的正文。已有同一 id 则不覆盖。回执若先到，这里补上。
        async upsert(msgId, convId, senderId, ts, body) {
            const key = msgId.toString();
            const old = await done(store('msgs', 'readonly').get(key));
            if (!old) {
                await done(store('msgs', 'readwrite').put({
                    msgId: key,
                    convId: convId.toString(),
                    senderId: senderId.toString(),
                    ts: ts.toString(),
                    body,
                    status: 1,
                }, key));
            }
            await this.applyEarly(convId, msgId);
        },

        // 已读回执只带一条编号。这一条以及同一会话里更早的消息都标成已读，状态仍只往上升。
        async setReadUpTo(convId, msgId) {
            const conv = convId.toString();
            const limit = msgId;
            const prev = readUpto.get(conv) || 0n;
            if (limit > prev) readUpto.set(conv, limit);
            const rows = await done(store('msgs', 'readonly').getAll());
            for (const row of rows) {
                if (row.convId !== conv || row.status >= 3) continue;
                if (BigInt(row.msgId) > limit) continue;
                row.status = 3;
                await done(store('msgs', 'readwrite').put(row, row.msgId));
            }
        },

        // 把状态往上升。后到的「送达」不会把已经写成「已读」的行盖回去。正文还没到就先记下。
        async setStatus(msgId, status) {
            const key = msgId.toString();
            const row = await done(store('msgs', 'readonly').get(key));
            if (!row) {
                const prev = earlyStatus.get(key) || 0;
                if (status > prev) earlyStatus.set(key, status);
                return;
            }
            if (row.status >= status) return;
            row.status = status;
            await done(store('msgs', 'readwrite').put(row, key));
        },

        // 回执先到、正文后到时，把先记下的送达或已读补到这一行上。
        async applyEarly(convId, msgId) {
            const key = msgId.toString();
            let want = 1;
            if (earlyStatus.has(key)) {
                want = Math.max(want, earlyStatus.get(key));
                earlyStatus.delete(key);
            }
            const lim = readUpto.get(convId.toString());
            if (lim !== undefined && msgId <= lim) want = Math.max(want, 3);
            if (want > 1) await this.setStatus(msgId, want);
        },

        // 本机不再显示这条。服务器上的密文还在，所以补拉不会把它画回来。
        async hide(msgId) {
            await done(store('hidden', 'readwrite').put(1, msgId.toString()));
        },

        // 读出一个会话的可见正文，再加上还在发送中的草稿。needle 非空时只留整段包含它的行。
        async load(convId, needle) {
            const conv = convId.toString();
            const msgs = await done(store('msgs', 'readonly').getAll());
            const hidden = new Set(await done(store('hidden', 'readonly').getAllKeys()));
            const out = [];
            for (const m of msgs) {
                if (m.convId !== conv || hidden.has(m.msgId)) continue;
                if (needle && !m.body.includes(needle)) continue;
                out.push({
                    msgId: BigInt(m.msgId),
                    convId,
                    senderId: BigInt(m.senderId),
                    ts: BigInt(m.ts),
                    body: m.body,
                    status: m.status,
                    pending: false,
                    nonce: 0n,
                });
            }
            out.sort((a, b) => (a.msgId < b.msgId ? -1 : a.msgId > b.msgId ? 1 : 0));
            const pending = await done(store('pending', 'readonly').getAll());
            for (const m of pending) {
                if (m.convId !== conv) continue;
                if (needle && !m.body.includes(needle)) continue;
                out.push({
                    msgId: 0n,
                    convId,
                    senderId: 0n,
                    ts: 0n,
                    body: m.body,
                    status: 0,
                    pending: true,
                    nonce: BigInt(m.nonce),
                });
            }
            return out;
        },

        // 所有还没有服务器消息 id 的草稿。重连时用原来的 nonce 再交一次。
        async allPending() {
            const rows = await done(store('pending', 'readonly').getAll());
            return rows.map((m) => ({ nonce: BigInt(m.nonce), convId: BigInt(m.convId), body: m.body }));
        },

        // 本机已有正文里最大的服务器消息 id。没有行时是 0，上线补拉从这里往后要。
        async maxId() {
            const keys = await done(store('msgs', 'readonly').getAllKeys());
            let m = 0n;
            for (const k of keys) {
                const id = BigInt(k);
                if (id > m) m = id;
            }
            return m;
        },
    };
}
