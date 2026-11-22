import { generate, open, seal } from './e2e.js';
import { MsgType, buildFrame, frameParser, reader, writer } from './proto.js';
import { createStore } from './store.js';

const utf8 = new TextEncoder();
const text = new TextDecoder();

const auth = document.querySelector('#auth');
const main = document.querySelector('#main');
const authHint = document.querySelector('#authHint');
const status = document.querySelector('#status');
const convsEl = document.querySelector('#convs');
const msgsEl = document.querySelector('#msgs');
const titleEl = document.querySelector('#title');
const leaveBtn = document.querySelector('#leave');
const searchEl = document.querySelector('#search');
const textEl = document.querySelector('#text');
const friendDlg = document.querySelector('#friend');
const askDlg = document.querySelector('#ask');

const store = createStore();
let ws = null;
let parser = frameParser();
let chain = Promise.resolve();
let userName = '';
let password = '';
let selfId = 0n;
let priv = null;
let convs = [];
let listRev = 0n;
let currentId = 0n;
let selectedMsg = '';
let kicked = false;
let inChat = false;
let retrying = false;
let resendAfterList = false;
let heartbeat = 0;
let onSearch = null;

// 把一项界面更新排进同一条队列，避免补拉的很多条同时改本地库。
function enqueue(fn) {
    chain = chain.then(fn).catch((err) => {
        console.error(err);
        setStatus('处理消息失败');
    });
}

// 登录页上的提示。
function setHint(s) {
    authHint.textContent = s || '';
}

// 聊天页底部的状态。
function setStatus(s) {
    status.textContent = s || '';
}

// 套接字跟页面在同一层路径下。直接打开是 /ws，挂在 /tcpchat/ 下面就是 /tcpchat/ws。
function wsUrl() {
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const path = location.pathname;
    const dir = path.endsWith('/') ? path : path.replace(/[^/]*$/, '');
    return proto + '//' + location.host + dir + 'ws';
}

// 随机 64 位编号。只用来认出同一次发送，不承担保密。
function randomNonce() {
    const b = crypto.getRandomValues(new Uint8Array(8));
    let n = 0n;
    for (const x of b) n = (n << 8n) | BigInt(x);
    return n;
}

// 发出一帧。没连上时什么都不做。
function sendFrame(type, payload) {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(buildFrame(type, payload));
}

// 登录请求发出后每 15 秒一帧空心跳，让服务端的空闲计时刷新。
function startHeartbeat() {
    stopHeartbeat();
    heartbeat = setInterval(() => sendFrame(MsgType.Heartbeat, new Uint8Array(0)), 15000);
}

// 断开时停掉心跳。
function stopHeartbeat() {
    if (heartbeat) clearInterval(heartbeat);
    heartbeat = 0;
}

// 按完整用户名查关系，不改服务器上的数据。
function sendSearch(name) {
    const w = writer();
    w.str(name);
    sendFrame(MsgType.FriendSearch, w.take());
}

// 当前选中的会话。没有时返回 null。
function currentConv() {
    return convs.find((c) => c.id === currentId) || null;
}

// 打开聊天页，并按本机已有的最大消息 id 补拉。
async function enterChat() {
    inChat = true;
    auth.classList.add('screen-off');
    main.classList.remove('screen-off');
    main.classList.add('mode-list');
    titleEl.textContent = '聊天 - ' + userName;
    resendAfterList = true;
    await refreshConvs();
    const w = writer();
    w.u64(await store.maxId());
    sendFrame(MsgType.SyncReq, w.take());
}

// 按最新会话列表重画左侧，尽量保持原来选中的会话。
async function refreshConvs() {
    convsEl.replaceChildren();
    if (!convs.some((c) => c.id === currentId) && convs.length) currentId = convs[0].id;
    for (const c of convs) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = (c.latest > c.lastRead ? '● ' : '') + c.title;
        if (c.id === currentId) btn.classList.add('on');
        btn.addEventListener('click', () => {
            currentId = c.id;
            selectedMsg = '';
            main.classList.remove('mode-list');
            main.classList.add('mode-talk');
            refreshConvs();
        });
        convsEl.appendChild(btn);
    }
    const c = currentConv();
    leaveBtn.textContent = c && c.kind === 1 && c.owner === selfId ? '解散群' : '退出群';
    titleEl.textContent = c ? c.title : '聊天 - ' + userName;
    await refreshMessages();
    await resendPending();
}

// 正在看这个会话时，已读推到本机已经显示出的最大编号。名单上的最新编号更靠后时也用那个。
// 这条连接里每个位置只交一次。已经记过的已读也要再交，服务器才会去通知更早消息的发送者。
function markRead(c, seen) {
    const upto = seen > c.latest ? seen : c.latest;
    if (upto === 0n) return;
    if (c.readSent !== undefined && c.readSent >= upto) return;
    const w = writer();
    w.u8(2);
    w.u64(c.id);
    w.u64(upto);
    sendFrame(MsgType.Receipt, w.take());
    c.lastRead = upto;
    c.readSent = upto;
}

// 成员 id 对应的显示名。自己和发送者 0 都显示成「我」。
function whoName(conv, senderId) {
    if (senderId === selfId || senderId === 0n) return '我';
    const mem = conv.members.find((m) => m.id === senderId);
    return mem ? mem.name : senderId.toString();
}

// 从本机库读出当前会话的正文。
async function refreshMessages() {
    const c = currentConv();
    msgsEl.replaceChildren();
    if (!c) return;
    const rows = await store.load(c.id, searchEl.value);
    let seen = 0n;
    for (const m of rows) {
        if (!m.pending && m.msgId > seen) seen = m.msgId;
    }
    markRead(c, seen);
    let readThrough = 0n; // 自己的消息里，已读编号最大的那条。更早的也算看过
    for (const m of rows) {
        const mine = m.senderId === selfId || m.senderId === 0n;
        if (mine && !m.pending && m.status >= 3 && m.msgId > readThrough) readThrough = m.msgId;
    }
    for (const m of rows) {
        const li = document.createElement('li');
        const mine = m.senderId === selfId || m.senderId === 0n;
        let tail = '';
        if (m.pending) tail = '（发送中）';
        else if (mine && (m.status >= 3 || (readThrough > 0n && m.msgId <= readThrough))) tail = '（已读）';
        else if (mine && m.status >= 2) tail = '（已送达）';
        li.textContent = whoName(c, m.senderId) + ': ' + m.body + tail;
        if (!m.pending) li.dataset.id = m.msgId.toString();
        if (li.dataset.id && li.dataset.id === selectedMsg) li.classList.add('sel');
        li.addEventListener('click', () => {
            selectedMsg = li.dataset.id || '';
            refreshMessages();
        });
        msgsEl.appendChild(li);
    }
    msgsEl.scrollTop = msgsEl.scrollHeight;
}

// 登录后把还停在「发送中」的草稿，按当前成员重新封好，用原来的编号再交一次。
// 名单还没到就先不交，下次列表更新再试。
async function resendPending() {
    if (!resendAfterList) return;
    if (!convs.length) return;
    resendAfterList = false;
    for (const p of await store.allPending()) {
        const conv = convs.find((c) => c.id === p.convId);
        if (!conv || conv.kind === 2 || !conv.members.length) continue;
        const copies = [];
        let sealed = true;
        const plain = utf8.encode(p.body);
        for (const m of conv.members) {
            try {
                copies.push({ id: m.id, blob: await seal(m.pub, plain) });
            } catch (err) {
                console.error(err);
                setStatus('加密失败');
                sealed = false;
                break;
            }
        }
        if (!sealed) continue;
        sendChat(p.convId, p.nonce, copies);
    }
}

// 发送聊天。copies 是每个成员一份已经封好的密文。
function sendChat(convId, nonce, copies) {
    const w = writer();
    w.u64(convId);
    w.u64(nonce);
    w.u64(BigInt(copies.length));
    for (const c of copies) {
        w.u64(c.id);
        w.str(c.blob);
    }
    sendFrame(MsgType.ChatSend, w.take());
}

// 向服务器要 id 大于 after 的密文。
function requestSync(after) {
    const w = writer();
    w.u64(after);
    sendFrame(MsgType.SyncReq, w.take());
}

// Push 或补拉来的一条密文。本机已有则丢掉；拆开后入库，别人发的再回一条送达。
async function onIncoming(msg) {
    if (await store.hasMessage(msg.msgId)) return;
    const plain = await open(priv, msg.cipher);
    if (!plain) {
        setStatus('解密失败');
        return;
    }
    await store.upsert(msg.msgId, msg.convId, msg.senderId, msg.ts, text.decode(plain));
    if (msg.senderId !== selfId) {
        const w = writer();
        w.u8(1);
        w.u64(msg.convId);
        w.u64(msg.msgId);
        sendFrame(MsgType.Receipt, w.take());
    }
    await refreshMessages();
    await refreshConvs();
}

// 读一条 Push 的字段。失败返回 null。
function readIncoming(r) {
    const msgId = r.u64();
    const convId = r.u64();
    const senderId = r.u64();
    const ts = r.u64();
    const cipher = r.bytes();
    if (msgId === null || convId === null || senderId === null || ts === null || !cipher) return null;
    return { msgId, convId, senderId, ts, cipher };
}

// 会话列表版本不比已有的新，就整份丢掉。
function readConvList(r) {
    const rev = r.u64();
    const n = r.u64();
    if (rev === null || n === null) return;
    if (rev <= listRev) return;
    const next = [];
    for (let i = 0n; i < n; i++) {
        const id = r.u64();
        const kind = r.u8();
        const title = r.str();
        const lastRead = r.u64();
        const latest = r.u64();
        const owner = r.u64();
        const nm = r.u64();
        if (id === null || kind === null || title === null || lastRead === null || latest === null || owner === null || nm === null) return;
        const members = [];
        for (let k = 0n; k < nm; k++) {
            const mid = r.u64();
            const name = r.str();
            const pub = r.bytes();
            if (mid === null || name === null || !pub) return;
            members.push({ id: mid, name, pub });
        }
        next.push({ id, kind, title, lastRead, latest, owner, members });
    }
    listRev = rev;
    convs = next;
    if (inChat) enqueue(() => refreshConvs());
}

// 按帧类型处理。聊天失败时原因后面还有编号，界面只显示原因。
function handle(frame) {
    const r = reader(frame.payload);
    if (frame.type === MsgType.RegisterOk) {
        const id = r.u64();
        if (id === null) return;
        const key = priv;
        enqueue(async () => {
            await store.open(id);
            await store.savePriv(key);
            setHint('注册成功，请登录。用户 id = ' + id.toString());
        });
        return;
    }
    if (frame.type === MsgType.LoginOk) {
        const id = r.u64();
        if (id === null) return;
        enqueue(() => onLoginOk(id));
        return;
    }
    if (frame.type === MsgType.LoginFail || frame.type === MsgType.Error || frame.type === MsgType.QueueBusy) {
        const reason = r.str() || '';
        if (inChat) setStatus(reason);
        else setHint(reason);
        return;
    }
    if (frame.type === MsgType.Kick) {
        kicked = true;
        const reason = r.str() || '';
        setStatus(reason);
        alert(reason || '下线');
        if (ws) ws.close();
        return;
    }
    if (frame.type === MsgType.ConvList) {
        readConvList(r);
        return;
    }
    if (frame.type === MsgType.Push) {
        const msg = readIncoming(r);
        if (msg) enqueue(() => onIncoming(msg));
        return;
    }
    if (frame.type === MsgType.SyncBatch) {
        const n = r.u64();
        if (n === null) return;
        let last = 0n;
        const batch = [];
        for (let i = 0n; i < n; i++) {
            const msg = readIncoming(r);
            if (!msg) return;
            last = msg.msgId;
            batch.push(msg);
        }
        enqueue(async () => {
            for (const msg of batch) await onIncoming(msg);
            if (n === 100n && last > 0n) requestSync(last);
        });
        return;
    }
    if (frame.type === MsgType.ChatAck) {
        const nonce = r.u64();
        const id = r.u64();
        if (nonce === null || id === null) return;
        enqueue(async () => {
            await store.bindAck(nonce, id);
            await refreshMessages();
        });
        return;
    }
    if (frame.type === MsgType.Receipt) {
        const kind = r.u8();
        const conv = r.u64();
        const id = r.u64();
        if (kind === null || conv === null || id === null) return;
        enqueue(async () => {
            if (kind === 2) await store.setReadUpTo(conv, id);
            else await store.setStatus(id, 2);
            await refreshMessages();
        });
        return;
    }
    if (frame.type === MsgType.FriendSearchResult) {
        const rel = r.u8();
        const id = r.u64();
        const name = r.str();
        if (rel === null || id === null || name === null) return;
        if (onSearch) onSearch(rel, id, name);
    }
}

// 登录成功后取出本机私钥。没有就停在登录页，并不再占着这条连接。
async function onLoginOk(id) {
    selfId = id;
    await store.open(id);
    priv = await store.loadPriv();
    if (!priv) {
        setHint('这台设备上没有该账号的密钥，解不开历史消息');
        kicked = true;
        if (ws) ws.close();
        return;
    }
    await enterChat();
}

// 被顶号则不重连。其它断开大约 2 秒后重新连接。
function onSocketClosed() {
    stopHeartbeat();
    ws = null;
    if (!inChat || kicked) {
        if (!inChat && !authHint.textContent) setHint('连接断开');
        return;
    }
    setStatus('连接断开，正在重连');
    setTimeout(() => {
        if (kicked) return;
        retrying = true;
        openSocket();
    }, 2000);
}

// 连上网页网关。重连成功后用记住的口令再登录。
function openSocket() {
    parser.reset();
    const sock = new WebSocket(wsUrl());
    sock.binaryType = 'arraybuffer';
    ws = sock;
    sock.onmessage = (ev) => {
        let frames = [];
        try {
            frames = parser.push(new Uint8Array(ev.data));
        } catch (err) {
            console.error(err);
            sock.close();
            return;
        }
        for (const frame of frames) handle(frame);
    };
    sock.onclose = () => {
        if (ws !== sock) return;
        onSocketClosed();
    };
    sock.onopen = () => {
        if (!retrying) return;
        retrying = false;
        sendLogin();
    };
}

// 发送登录帧，并开始心跳。心跳不等登录成功。
function sendLogin() {
    const w = writer();
    w.str(userName);
    w.str(password);
    sendFrame(MsgType.Login, w.take());
    startHeartbeat();
}

// 等到套接字连上。已经在重连流程里时不会从这里再发登录。
function connectFresh() {
    return new Promise((resolve, reject) => {
        if (ws) {
            const old = ws;
            ws = null;
            old.onclose = null;
            old.onmessage = null;
            old.close();
        }
        kicked = false;
        retrying = false;
        parser.reset();
        const sock = new WebSocket(wsUrl());
        sock.binaryType = 'arraybuffer';
        let settled = false;
        const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            sock.close();
            reject(new Error('连接超时'));
        }, 8000);
        const takeMessage = (ev) => {
            let frames = [];
            try {
                frames = parser.push(new Uint8Array(ev.data));
            } catch (err) {
                console.error(err);
                sock.close();
                return;
            }
            for (const frame of frames) handle(frame);
        };
        sock.onopen = () => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            ws = sock;
            sock.onmessage = takeMessage;
            sock.onclose = () => {
                if (ws !== sock) return;
                onSocketClosed();
            };
            resolve();
        };
        sock.onerror = () => {};
        sock.onclose = () => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            reject(new Error('连不上服务器'));
        };
    });
}

// 弹出一行输入。取消时返回 null。
function askText(title, placeholder) {
    document.querySelector('#askTitle').textContent = title;
    const input = document.querySelector('#askInput');
    input.value = '';
    input.placeholder = placeholder || '';
    if (friendDlg.open) {
        onSearch = null;
        friendDlg.close();
    }
    askDlg.showModal();
    input.focus();
    document.querySelector('#askCancel').onclick = () => askDlg.close('cancel');
    return new Promise((resolve) => {
        askDlg.addEventListener('close', function onClose() {
            askDlg.removeEventListener('close', onClose);
            resolve(askDlg.returnValue === 'ok' ? input.value : null);
        });
    });
}

// 登录页按回车等于点「登录」。焦点在「注册」上时仍走按钮自己的点击。
document.querySelector('#auth').addEventListener('keydown', (ev) => {
    if (ev.key !== 'Enter') return;
    if (auth.classList.contains('screen-off')) return;
    if (ev.target.id === 'reg' || ev.target.id === 'login') return;
    ev.preventDefault();
    document.querySelector('#login').click();
});

document.querySelector('#reg').addEventListener('click', async () => {
    userName = document.querySelector('#user').value;
    password = document.querySelector('#pass').value;
    setHint('');
    try {
        const keys = await generate();
        priv = keys.priv;
        await connectFresh();
        const w = writer();
        w.str(userName);
        w.str(password);
        w.str(keys.pub);
        sendFrame(MsgType.Register, w.take());
    } catch (err) {
        setHint(err.message || '注册失败');
    }
});

document.querySelector('#login').addEventListener('click', async () => {
    userName = document.querySelector('#user').value;
    password = document.querySelector('#pass').value;
    setHint('正在登录');
    inChat = false;
    try {
        await connectFresh();
        sendLogin();
    } catch (err) {
        setHint(err.message || '登录失败');
    }
});

document.querySelector('#back').addEventListener('click', () => {
    main.classList.remove('mode-talk');
    main.classList.add('mode-list');
});

searchEl.addEventListener('input', () => { refreshMessages(); });

document.querySelector('#composer').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const c = currentConv();
    if (!c || c.kind === 2) {
        setStatus('这个会话不能发消息');
        return;
    }
    const body = textEl.value;
    if (!body) return;
    const nonce = randomNonce();
    const plain = utf8.encode(body);
    const copies = [];
    for (const m of c.members) {
        try {
            copies.push({ id: m.id, blob: await seal(m.pub, plain) });
        } catch (err) {
            console.error(err);
            setStatus('加密失败');
            return;
        }
    }
    await store.addPending(c.id, nonce, body);
    sendChat(c.id, nonce, copies);
    textEl.value = '';
    await refreshMessages();
});

document.querySelector('#addFriend').addEventListener('click', () => {
    const info = document.querySelector('#finfo');
    const add = document.querySelector('#fadd');
    const accept = document.querySelector('#faccept');
    const reject = document.querySelector('#freject');
    document.querySelector('#fname').value = '';
    info.textContent = '输入对方的完整用户名';
    // 0 只显示关闭；1 添加好友和关闭；2 同意、拒绝和关闭
    const showRow = (mode) => {
        add.classList.toggle('screen-off', mode !== 1);
        accept.classList.toggle('screen-off', mode !== 2);
        reject.classList.toggle('screen-off', mode !== 2);
    };
    showRow(0);
    let target = 0n;
    let relation = 255;
    onSearch = (rel, id, name) => {
        target = id;
        relation = rel;
        if (rel === 255) info.textContent = '没有这个用户';
        else if (rel === 4) info.textContent = '不能添加自己';
        else if (rel === 3) info.textContent = name + ' 已是好友';
        else if (rel === 1) info.textContent = '已发送请求';
        else if (rel === 2) info.textContent = name + ' 请求添加你';
        else info.textContent = name;
        showRow(rel === 2 ? 2 : 1);
    };
    add.onclick = () => {
        if (relation !== 0 || target === 0n) return;
        const w = writer();
        w.u64(target);
        sendFrame(MsgType.FriendRequest, w.take());
        info.textContent = '已发送请求';
        relation = 1;
    };
    accept.onclick = () => {
        if (relation !== 2 || target === 0n) return;
        const w = writer();
        w.u64(target);
        w.u8(1);
        sendFrame(MsgType.FriendRespond, w.take());
        info.textContent = '已同意';
        relation = 3;
        showRow(1);
    };
    reject.onclick = () => {
        if (relation !== 2 || target === 0n) return;
        const w = writer();
        w.u64(target);
        w.u8(0);
        sendFrame(MsgType.FriendRespond, w.take());
        info.textContent = '已拒绝';
        relation = 0;
        showRow(1);
    };
    friendDlg.showModal();
});

document.querySelector('#fsearch').addEventListener('click', () => {
    sendSearch(document.querySelector('#fname').value.trim());
});

document.querySelector('#fclose').addEventListener('click', () => {
    onSearch = null;
    friendDlg.close();
});

document.querySelector('#delFriend').addEventListener('click', () => {
    const c = currentConv();
    if (!c || c.kind !== 0) {
        setStatus('请先选中一个私聊');
        return;
    }
    for (const m of c.members) {
        if (m.id !== selfId && m.id !== 1n) {
            const w = writer();
            w.u64(m.id);
            sendFrame(MsgType.FriendDelete, w.take());
        }
    }
});

document.querySelector('#makeGroup').addEventListener('click', async () => {
    const title = await askText('建群', '群名');
    if (!title || !title.trim()) return;
    const w = writer();
    w.str(title.trim());
    sendFrame(MsgType.GroupCreate, w.take());
});

document.querySelector('#invite').addEventListener('click', async () => {
    const c = currentConv();
    if (!c || c.kind !== 1) {
        setStatus('请先选中一个群');
        return;
    }
    const name = await askText('邀请', '好友的完整用户名');
    if (!name || !name.trim()) return;
    const convId = c.id;
    onSearch = (rel, id) => {
        onSearch = null;
        if (rel === 3) {
            const w = writer();
            w.u64(convId);
            w.u64(id);
            sendFrame(MsgType.GroupInvite, w.take());
        } else setStatus('只能邀请好友');
    };
    sendSearch(name.trim());
});

document.querySelector('#leave').addEventListener('click', () => {
    const c = currentConv();
    if (!c || c.kind !== 1) {
        setStatus('请先选中一个群');
        return;
    }
    const w = writer();
    w.u64(c.id);
    sendFrame(c.owner === selfId ? MsgType.GroupDissolve : MsgType.GroupLeave, w.take());
});

document.querySelector('#hide').addEventListener('click', async () => {
    if (!selectedMsg || selectedMsg === '0') return;
    await store.hide(BigInt(selectedMsg));
    selectedMsg = '';
    await refreshMessages();
});
