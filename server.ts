import 'dotenv/config';
import path from 'node:path';
import http from 'node:http';
import express from 'express';
import { Server } from 'socket.io';
import { createServer as createViteServer } from 'vite';
import {
  isAllowedRequestOrigin,
  verifyOrderTrackToken,
  verifySocketOwnerVault,
  verifySocketToken,
} from './server/auth.ts';
import { mountApiRoutes } from './server/app.ts';
import { adminAuth } from './src/lib/firebase-admin.ts';
import { findAuthorizedGoogleStaff, findUserByEmail, getOwnerVaultAccess } from './src/db/repository.ts';

async function startServer(): Promise<void> {
  const app = express();
  const server = http.createServer(app);
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 66_000;
  server.maxConnections = 4000;

  const io = new Server(server, {
    perMessageDeflate: false,
    pingInterval: 25_000,
    pingTimeout: 20_000,
    maxHttpBufferSize: 64 * 1024,
    allowRequest: (req, callback) => {
      if (isAllowedRequestOrigin(req)) {
        callback(null, true);
        return;
      }
      callback('Cross-origin WebSocket connection rejected', false);
    },
  });

  mountApiRoutes(app, io);

  // --- AUTHENTICATED SOCKET.IO CHANNELS ---
  io.on('connection', async (socket) => {
    try {
      const vaultSession = verifySocketOwnerVault(socket);
      if (vaultSession) {
        const vaultRow = await getOwnerVaultAccess();
        if (vaultRow && vaultRow.email.toLowerCase() === vaultSession.email.toLowerCase()) {
          socket.join('role:owner_vault');
        }
      }

      let joined = false;
      const bearerToken = typeof socket.handshake.auth?.token === 'string' ? socket.handshake.auth.token : '';
      if (bearerToken) {
        const decoded = await adminAuth.verifyIdToken(bearerToken).catch(() => null);
        if (decoded?.email && decoded.email_verified) {
          const lookup = await findAuthorizedGoogleStaff(decoded.uid, decoded.email);
          if (lookup.reason === 'ok' && lookup.user) {
            socket.join(`role:${lookup.user.role}`);
            joined = true;
          }
        }
      }
      if (!joined) {
        const cookieUser = verifySocketToken(socket);
        if (cookieUser) {
          const liveUser = await findUserByEmail(cookieUser.email);
          if (liveUser && liveUser.verificationStatus === 'approved' && liveUser.active) {
            socket.join(`role:${liveUser.role}`);
          }
        }
      }
    } catch {
      // Ignore unauthorized socket handshake
    }

    socket.on('track:order', (payload: { orderId?: string; trackingToken?: string }) => {
      if (
        payload &&
        typeof payload.orderId === 'string' &&
        typeof payload.trackingToken === 'string' &&
        verifyOrderTrackToken(payload.trackingToken, payload.orderId)
      ) {
        socket.join(`order:${payload.orderId}`);
      }
    });

    socket.on('track:table', (payload: { tableNumber?: number }) => {
      const tbl = Number(payload?.tableNumber);
      if (!Number.isInteger(tbl) || tbl < 0 || tbl > 500) return;
      for (const room of socket.rooms) {
        if (room.startsWith('table:')) {
          socket.leave(room);
        }
      }
      socket.join(`table:${tbl}`);
    });

    socket.on('track:stamp-card', (payload: { cardCode?: string }) => {
      const code = typeof payload?.cardCode === 'string' ? payload.cardCode.trim().toUpperCase() : '';
      if (!/^AGM-[A-Z0-9]{4,10}$/.test(code)) return;
      for (const room of socket.rooms) {
        if (room.startsWith('stamp-card:')) {
          socket.leave(room);
        }
      }
      socket.join(`stamp-card:${code}`);
    });
  });

  // --- VITE / STATIC FRONTEND SERVING ---
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir, { maxAge: '1h' }));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const PORT = Number(process.env.PORT) || 3000;
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`AGM Hotel Canteen server running on port ${PORT}`);
  });
}

startServer();
