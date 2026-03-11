const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'vaultmsg-change-this-in-production';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'changeme';
const MSG_TTL_MS = 10 * 24 * 60 * 60 * 1000; // 10 days

app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));

const users = {};       // username -> user object
const messages = {};    // roomId -> [msgs]
const groups = {};      // groupId -> group object
const userSockets = {}; // username -> socketId
const codeToUser = {};

function getRoomId(a, b) { return [a, b].sort().join('::'); }

function genCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = 'VAULT-';
  for (let i = 0; i < 4; i++) code += chars[Math.floor(Math.random() * chars.length)];
  return code;
}

// Auto-delete messages older than 10 days
function purgeOldMessages() {
  const cutoff = Date.now() - MSG_TTL_MS;
  for (const roomId of Object.keys(messages)) {
    messages[roomId] = messages[roomId].filter(m => m.timestamp > cutoff);
    if (!messages[roomId].length) delete messages[roomId];
  }
}
setInterval(purgeOldMessages, 60 * 60 * 1000); // run every hour

function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Invalid token' }); }
}

function adminMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (!decoded.isAdmin) return res.status(403).json({ error: 'Not admin' });
    req.admin = decoded;
    next();
  } catch { res.status(401).json({ error: 'Invalid token' }); }
}

// ── Auth ──────────────────────────────────────────────────────────────────────
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Fill in all fields' });
  if (username.length < 3) return res.status(400).json({ error: 'Username must be 3+ characters' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be 6+ characters' });
  if (users[username.toLowerCase()]) return res.status(409).json({ error: 'Username already taken' });
  const passwordHash = await bcrypt.hash(password, 10);
  const id = uuidv4();
  let friendCode;
  do { friendCode = genCode(); } while (codeToUser[friendCode]);
  users[username.toLowerCase()] = {
    id, username, passwordHash, friendCode,
    approved: false, banned: false,
    joinedAt: Date.now(),
    friends: new Set(), pendingIn: new Set(), pendingOut: new Set(),
    loginHistory: []
  };
  codeToUser[friendCode] = username;
  res.json({ pending: true, message: 'Account created! Waiting for admin approval.' });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users[username?.toLowerCase()];
  const ip = req.headers['x-forwarded-for']?.split(',')[0] || req.socket.remoteAddress || 'unknown';
  if (!user) return res.status(401).json({ error: 'Wrong username or password' });
  if (user.banned) return res.status(403).json({ error: 'Your account has been banned.' });
  if (!user.approved) return res.status(403).json({ error: 'Your account is pending approval.' });
  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) {
    user.loginHistory.unshift({ time: Date.now(), ip, success: false });
    if (user.loginHistory.length > 20) user.loginHistory.pop();
    return res.status(401).json({ error: 'Wrong username or password' });
  }
  user.loginHistory.unshift({ time: Date.now(), ip, success: true });
  if (user.loginHistory.length > 20) user.loginHistory.pop();
  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, username: user.username, id: user.id, friendCode: user.friendCode });
});

// ── Admin login ───────────────────────────────────────────────────────────────
app.post('/api/admin/login', (req, res) => {
  const { password } = req.body;
  if (!password || password !== ADMIN_PASSWORD) return res.status(401).json({ error: 'Invalid admin password' });
  const token = jwt.sign({ isAdmin: true }, JWT_SECRET, { expiresIn: '4h' });
  res.json({ token });
});

// ── Admin routes ──────────────────────────────────────────────────────────────
app.get('/api/admin/users', adminMiddleware, (req, res) => {
  const list = Object.values(users).map(u => ({
    id: u.id, username: u.username, friendCode: u.friendCode,
    approved: u.approved, banned: u.banned,
    online: !!userSockets[u.username],
    joinedAt: u.joinedAt,
    friendCount: u.friends.size,
    messageCount: Object.keys(messages)
      .filter(k => k.includes(u.username))
      .reduce((acc, k) => acc + messages[k].filter(m => m.from === u.username).length, 0),
    loginHistory: u.loginHistory || []
  }));
  res.json(list);
});

app.get('/api/admin/pending', adminMiddleware, (req, res) => {
  const list = Object.values(users)
    .filter(u => !u.approved && !u.banned)
    .map(u => ({ id: u.id, username: u.username, joinedAt: u.joinedAt }));
  res.json(list);
});

app.post('/api/admin/approve', adminMiddleware, (req, res) => {
  const { username } = req.body;
  const user = users[username?.toLowerCase()];
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.approved = true;
  res.json({ ok: true });
});

app.post('/api/admin/reject', adminMiddleware, (req, res) => {
  const uname = req.body.username?.toLowerCase();
  const user = users[uname];
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (user.friendCode) delete codeToUser[user.friendCode];
  delete users[uname];
  res.json({ ok: true });
});

app.post('/api/admin/ban', adminMiddleware, (req, res) => {
  const { username } = req.body;
  const user = users[username?.toLowerCase()];
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.banned = true;
  const sock = userSockets[username];
  if (sock) io.to(sock).emit('banned');
  res.json({ ok: true });
});

app.post('/api/admin/unban', adminMiddleware, (req, res) => {
  const { username } = req.body;
  const user = users[username?.toLowerCase()];
  if (!user) return res.status(404).json({ error: 'User not found' });
  user.banned = false;
  res.json({ ok: true });
});

app.delete('/api/admin/user/:username', adminMiddleware, (req, res) => {
  const uname = req.params.username.toLowerCase();
  const user = users[uname];
  if (!user) return res.status(404).json({ error: 'User not found' });
  const sock = userSockets[user.username];
  if (sock) io.to(sock).emit('banned');
  user.friends.forEach(f => { const fu = users[f.toLowerCase()]; if (fu) fu.friends.delete(user.username); });
  if (user.friendCode) delete codeToUser[user.friendCode];
  delete users[uname];
  res.json({ ok: true });
});

app.get('/api/admin/stats', adminMiddleware, (req, res) => {
  const all = Object.values(users);
  res.json({
    totalUsers: all.filter(u => u.approved).length,
    pendingCount: all.filter(u => !u.approved && !u.banned).length,
    onlineUsers: Object.keys(userSockets).length,
    bannedCount: all.filter(u => u.banned).length,
    totalMessages: Object.values(messages).reduce((a, b) => a + b.length, 0),
    totalGroups: Object.keys(groups).length
  });
});

// Broadcast announcement to all online users
app.post('/api/admin/broadcast', adminMiddleware, (req, res) => {
  const { message } = req.body;
  if (!message || !message.trim()) return res.status(400).json({ error: 'No message provided' });
  const announcement = { text: message.trim(), timestamp: Date.now() };
  io.emit('announcement', announcement);
  res.json({ ok: true, sent: Object.keys(userSockets).length });
});

// List all groups with members
app.get('/api/admin/groups', adminMiddleware, (req, res) => {
  const list = Object.values(groups).map(g => ({
    id: g.id,
    name: g.name,
    createdBy: g.createdBy,
    createdAt: g.createdAt,
    members: Array.from(g.members),
    messageCount: (messages[g.id] || []).length
  }));
  res.json(list);
});

// Message logs between two users (DM)
app.get('/api/admin/logs/dm', adminMiddleware, (req, res) => {
  const { a, b } = req.query;
  if (!a || !b) return res.status(400).json({ error: 'Provide ?a=user1&b=user2' });
  const roomId = [a, b].sort().join('::');
  res.json(messages[roomId] || []);
});

// Message logs for a group
app.get('/api/admin/logs/group/:groupId', adminMiddleware, (req, res) => {
  const group = groups[req.params.groupId];
  if (!group) return res.status(404).json({ error: 'Group not found' });
  res.json(messages[req.params.groupId] || []);
});

// ── Friends ───────────────────────────────────────────────────────────────────
app.post('/api/friends/request', authMiddleware, (req, res) => {
  const { code } = req.body;
  if (!code) return res.status(400).json({ error: 'No code provided' });
  const normalized = code.trim().toUpperCase();
  const targetUsername = codeToUser[normalized];
  if (!targetUsername) return res.status(404).json({ error: 'Friend code not found' });
  if (targetUsername === req.user.username) return res.status(400).json({ error: "That's your own code!" });
  const me = users[req.user.username.toLowerCase()];
  const them = users[targetUsername.toLowerCase()];
  if (!me || !them || them.banned || !them.approved) return res.status(404).json({ error: 'User not found' });
  if (me.friends.has(targetUsername)) return res.status(409).json({ error: 'Already friends!' });
  if (me.pendingOut.has(targetUsername)) return res.status(409).json({ error: 'Request already sent!' });
  me.pendingOut.add(targetUsername);
  them.pendingIn.add(req.user.username);
  const recipSock = userSockets[targetUsername];
  if (recipSock) io.to(recipSock).emit('friend_request', { from: req.user.username });
  res.json({ ok: true, to: targetUsername });
});

app.post('/api/friends/accept', authMiddleware, (req, res) => {
  const { username: fromUsername } = req.body;
  const me = users[req.user.username.toLowerCase()];
  const them = users[fromUsername?.toLowerCase()];
  if (!me || !them) return res.status(404).json({ error: 'User not found' });
  if (!me.pendingIn.has(fromUsername)) return res.status(400).json({ error: 'No pending request' });
  me.pendingIn.delete(fromUsername);
  them.pendingOut.delete(req.user.username);
  me.friends.add(fromUsername);
  them.friends.add(req.user.username);
  const theirSock = userSockets[fromUsername];
  if (theirSock) io.to(theirSock).emit('friend_accepted', { by: req.user.username, online: !!userSockets[req.user.username] });
  res.json({ ok: true, username: them.username, online: !!userSockets[fromUsername] });
});

app.post('/api/friends/decline', authMiddleware, (req, res) => {
  const { username: fromUsername } = req.body;
  const me = users[req.user.username.toLowerCase()];
  const them = users[fromUsername?.toLowerCase()];
  if (!me) return res.status(404).json({ error: 'Not found' });
  me.pendingIn.delete(fromUsername);
  if (them) them.pendingOut.delete(req.user.username);
  res.json({ ok: true });
});

app.get('/api/friends/pending', authMiddleware, (req, res) => {
  const me = users[req.user.username.toLowerCase()];
  if (!me) return res.status(404).json({ error: 'Not found' });
  res.json(Array.from(me.pendingIn).map(u => ({ username: u })));
});

app.get('/api/friends', authMiddleware, (req, res) => {
  const user = users[req.user.username.toLowerCase()];
  if (!user) return res.status(404).json({ error: 'Not found' });
  const list = Array.from(user.friends).map(name => {
    const u = users[name.toLowerCase()];
    return u ? { id: u.id, username: u.username, online: !!userSockets[u.username] } : null;
  }).filter(Boolean);
  res.json(list);
});

// ── DM Messages ───────────────────────────────────────────────────────────────
app.get('/api/messages/:other', authMiddleware, (req, res) => {
  const roomId = getRoomId(req.user.username, req.params.other);
  res.json(messages[roomId] || []);
});

// ── Groups ────────────────────────────────────────────────────────────────────
app.post('/api/groups', authMiddleware, (req, res) => {
  const { name, members } = req.body;
  if (!name || name.trim().length < 2) return res.status(400).json({ error: 'Group name must be 2+ characters' });
  if (!members || !Array.isArray(members)) return res.status(400).json({ error: 'Provide members array' });
  const me = req.user.username;
  const allMembers = [...new Set([me, ...members])];
  // Validate all members are friends of creator
  const creator = users[me.toLowerCase()];
  for (const m of members) {
    if (!creator.friends.has(m)) return res.status(400).json({ error: `${m} is not your friend` });
  }
  const groupId = 'grp_' + uuidv4();
  groups[groupId] = {
    id: groupId,
    name: name.trim(),
    createdBy: me,
    createdAt: Date.now(),
    members: new Set(allMembers)
  };
  messages[groupId] = [];
  // Notify all members
  allMembers.forEach(u => {
    const s = userSockets[u];
    if (s && u !== me) io.to(s).emit('group_added', { groupId, name: name.trim(), createdBy: me, members: allMembers });
  });
  res.json({ groupId, name: name.trim(), members: allMembers });
});

app.get('/api/groups', authMiddleware, (req, res) => {
  const me = req.user.username;
  const myGroups = Object.values(groups)
    .filter(g => g.members.has(me))
    .map(g => ({ id: g.id, name: g.name, createdBy: g.createdBy, members: Array.from(g.members) }));
  res.json(myGroups);
});

app.get('/api/groups/:groupId/messages', authMiddleware, (req, res) => {
  const group = groups[req.params.groupId];
  if (!group) return res.status(404).json({ error: 'Group not found' });
  if (!group.members.has(req.user.username)) return res.status(403).json({ error: 'Not a member' });
  res.json(messages[req.params.groupId] || []);
});

// Rename group (creator only)
app.post('/api/groups/:groupId/rename', authMiddleware, (req, res) => {
  const group = groups[req.params.groupId];
  if (!group) return res.status(404).json({ error: 'Group not found' });
  if (group.createdBy !== req.user.username) return res.status(403).json({ error: 'Only the group creator can rename it' });
  const { name } = req.body;
  if (!name || name.trim().length < 2) return res.status(400).json({ error: 'Name must be 2+ characters' });
  const oldName = group.name;
  group.name = name.trim();
  group.members.forEach(m => {
    const s = userSockets[m];
    if (s) io.to(s).emit('group_updated', { groupId: group.id, name: group.name, updatedBy: req.user.username, action: 'renamed', detail: oldName });
  });
  res.json({ ok: true, name: group.name });
});

// Add members (creator only)
app.post('/api/groups/:groupId/add', authMiddleware, (req, res) => {
  const group = groups[req.params.groupId];
  if (!group) return res.status(404).json({ error: 'Group not found' });
  if (group.createdBy !== req.user.username) return res.status(403).json({ error: 'Only the group creator can add members' });
  const { members } = req.body;
  if (!members || !Array.isArray(members) || !members.length) return res.status(400).json({ error: 'Provide members array' });
  const creator = users[req.user.username.toLowerCase()];
  const added = [];
  for (const m of members) {
    if (group.members.has(m)) continue;
    if (!creator.friends.has(m)) return res.status(400).json({ error: m + ' is not your friend' });
    group.members.add(m);
    added.push(m);
  }
  const memberList = Array.from(group.members);
  group.members.forEach(m => {
    const s = userSockets[m];
    if (s) io.to(s).emit('group_updated', { groupId: group.id, name: group.name, updatedBy: req.user.username, action: 'members_added', added, members: memberList });
  });
  res.json({ ok: true, added, members: memberList });
});

// Kick member (creator only)
app.post('/api/groups/:groupId/kick', authMiddleware, (req, res) => {
  const group = groups[req.params.groupId];
  if (!group) return res.status(404).json({ error: 'Group not found' });
  if (group.createdBy !== req.user.username) return res.status(403).json({ error: 'Only the group creator can kick members' });
  const { username } = req.body;
  if (!username) return res.status(400).json({ error: 'Provide username' });
  if (username === req.user.username) return res.status(400).json({ error: "Can't kick yourself" });
  if (!group.members.has(username)) return res.status(400).json({ error: 'Not a member' });
  group.members.delete(username);
  const memberList = Array.from(group.members);
  const kickedSock = userSockets[username];
  if (kickedSock) io.to(kickedSock).emit('group_kicked', { groupId: group.id, name: group.name });
  group.members.forEach(m => {
    const s = userSockets[m];
    if (s) io.to(s).emit('group_updated', { groupId: group.id, name: group.name, updatedBy: req.user.username, action: 'member_kicked', kicked: username, members: memberList });
  });
  res.json({ ok: true, members: memberList });
});

// File upload/download
const files = {};
const MAX_FILE_SIZE = 10 * 1024 * 1024;

app.post('/api/files/upload', authMiddleware, (req, res) => {
  const { name, data, mimeType, roomId, groupId } = req.body;
  if (!name || !data) return res.status(400).json({ error: 'No file data' });
  const buf = Buffer.from(data, 'base64');
  if (buf.length > MAX_FILE_SIZE) return res.status(400).json({ error: 'File too large (max 10MB)' });
  const targetRoom = groupId || roomId;
  if (!targetRoom) return res.status(400).json({ error: 'Provide roomId or groupId' });
  const fileId = uuidv4();
  files[fileId] = { id: fileId, name, size: buf.length, mimeType: mimeType || 'application/octet-stream', from: req.user.username, timestamp: Date.now(), roomId: targetRoom, data };
  const msg = { id: uuidv4(), from: req.user.username, text: '', fileId, fileName: name, fileSize: buf.length, fileMime: mimeType || 'application/octet-stream', timestamp: Date.now() };
  if (groupId) {
    const group = groups[groupId];
    if (!group || !group.members.has(req.user.username)) return res.status(403).json({ error: 'Not a group member' });
    msg.groupId = groupId;
    if (!messages[groupId]) messages[groupId] = [];
    messages[groupId].push(msg);
    group.members.forEach(m => {
      if (m !== req.user.username) {
        const s = userSockets[m];
        if (s) io.to(s).emit('new_group_message', msg);
      }
    });
  } else {
    const parts = roomId.split('::');
    const to = parts.find(u => u !== req.user.username);
    msg.to = to;
    if (!messages[roomId]) messages[roomId] = [];
    messages[roomId].push(msg);
    const recipSock = userSockets[to];
    if (recipSock) io.to(recipSock).emit('new_message', msg);
  }
  res.json({ ok: true, fileId, msg });
});

app.get('/api/files/:fileId', authMiddleware, (req, res) => {
  const file = files[req.params.fileId];
  if (!file) return res.status(404).json({ error: 'File not found' });
  const buf = Buffer.from(file.data, 'base64');
  res.setHeader('Content-Type', file.mimeType);
  res.setHeader('Content-Disposition', 'attachment; filename="' + file.name + '"');
  res.send(buf);
});

// ── Socket ────────────────────────────────────────────────────────────────────
io.use((socket, next) => {
  try { socket.user = jwt.verify(socket.handshake.auth.token, JWT_SECRET); next(); }
  catch { next(new Error('Auth failed')); }
});

io.on('connection', (socket) => {
  const username = socket.user.username;
  const user = users[username?.toLowerCase()];
  if (!user || user.banned || !user.approved) { socket.emit('banned'); socket.disconnect(); return; }
  userSockets[username] = socket.id;

  // Notify friends online
  user.friends.forEach(f => {
    const s = userSockets[f];
    if (s) io.to(s).emit('user_status', { username, online: true });
  });

  // DM
  socket.on('send_message', (data) => {
    const { to, text } = data;
    if (!to || !text) return;
    const roomId = getRoomId(username, to);
    if (!messages[roomId]) messages[roomId] = [];
    const msg = { id: uuidv4(), from: username, to, text, timestamp: Date.now() };
    messages[roomId].push(msg);
    const recipSock = userSockets[to];
    if (recipSock) io.to(recipSock).emit('new_message', msg);
    socket.emit('message_sent', msg);
  });

  // Group message
  socket.on('send_group_message', (data) => {
    const { groupId, text } = data;
    if (!groupId || !text) return;
    const group = groups[groupId];
    if (!group || !group.members.has(username)) return;
    if (!messages[groupId]) messages[groupId] = [];
    const msg = { id: uuidv4(), from: username, groupId, text, timestamp: Date.now() };
    messages[groupId].push(msg);
    group.members.forEach(m => {
      if (m !== username) {
        const s = userSockets[m];
        if (s) io.to(s).emit('new_group_message', msg);
      }
    });
    socket.emit('group_message_sent', msg);
  });

  socket.on('typing', ({ to, typing, groupId }) => {
    if (groupId) {
      const group = groups[groupId];
      if (!group) return;
      group.members.forEach(m => {
        if (m !== username) {
          const s = userSockets[m];
          if (s) io.to(s).emit('typing', { from: username, typing, groupId });
        }
      });
    } else if (to) {
      const s = userSockets[to];
      if (s) io.to(s).emit('typing', { from: username, typing });
    }
  });

  socket.on('disconnect', () => {
    delete userSockets[username];
    user.friends.forEach(f => {
      const s = userSockets[f];
      if (s) io.to(s).emit('user_status', { username, online: false });
    });
  });
});

server.listen(PORT, () => console.log(`VaultMsg running on port ${PORT}`));
