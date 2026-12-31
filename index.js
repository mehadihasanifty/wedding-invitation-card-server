import 'dotenv/config';
import express from 'express';
import { randomBytes } from 'node:crypto';
import { MongoClient, ObjectId } from 'mongodb';
import cors from 'cors';
import { betterAuth } from 'better-auth';
import { mongodbAdapter } from '@better-auth/mongo-adapter';
import { fromNodeHeaders } from 'better-auth/node';
import { z } from 'zod';


const templateIdSchema = z.enum(['royal-burgundy', 'ivory-vow', 'rose-garden', 'heritage-arch', 'sage-form', 'midnight-foil']);
const invitationSlugSchema = z.string().regex(/^[a-f0-9]{32}$/);

function createInvitationSlug() {
  return randomBytes(16).toString('hex');
}

function validDateOnly(value) {
  if (value === '') return true;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

const localizedNameFieldsSchema = z.object({
  bride: z.string().trim().max(120),
  groom: z.string().trim().max(120),
  brideParents: z.string().trim().max(240),
  groomParents: z.string().trim().max(240),
}).strict();

const localizedNamesSchema = z.object({
  en: localizedNameFieldsSchema,
  bn: localizedNameFieldsSchema,
}).strict();

const invitationDataSchema = z.object({
  // Legacy single-language aliases remain accepted for existing clients and drafts.
  bride: z.string().trim().max(120),
  groom: z.string().trim().max(120),
  brideParents: z.string().trim().max(240),
  groomParents: z.string().trim().max(240),
  localizedNames: localizedNamesSchema.optional(),
  date: z.string().trim().max(10).refine(validDateOnly, 'Use a valid YYYY-MM-DD date.'),
  time: z.string().trim().max(5).refine((value) => value === '' || /^([01]\d|2[0-3]):[0-5]\d$/.test(value), 'Use a valid HH:mm time.'),
  venue: z.string().trim().max(160),
  address: z.string().trim().max(500),
  content: z.object({
    en: z.object({
      heading: z.string().trim().max(180),
      message: z.string().trim().max(2000),
      closing: z.string().trim().max(500),
    }).strict(),
    bn: z.object({
      heading: z.string().trim().max(180),
      message: z.string().trim().max(2000),
      closing: z.string().trim().max(500),
    }).strict(),
  }).strict(),
  language: z.enum(['en', 'bn']),
}).strict();
const invitationPayloadSchema = z.object({
  templateId: templateIdSchema,
  title: z.string().trim().min(1).max(160).optional(),
  invitationData: invitationDataSchema,
}).strict();

const invitationPatchSchema = invitationPayloadSchema.partial().strict().refine(
  (value) => Object.keys(value).length > 0,
  'Provide at least one editable field.',
);

function invitationIdFromParam(value) {
  return typeof value === 'string' && /^[0-9a-fA-F]{24}$/.test(value) ? new ObjectId(value) : null;
}

function invitationTitle(title, invitationData) {
  if (title) return title;
  const names = [invitationData.bride, invitationData.groom].filter(Boolean);
  return names.length ? names.join(' & ').slice(0, 160) : 'Untitled invitation';
}

function serializeInvitation(invitation) {
  const { _id, userId, ...safeFields } = invitation;
  return { ...safeFields, id: _id.toHexString() };
}

function sendInvitationError(res, error) {
  if (error instanceof z.ZodError) {
    return res.status(400).json({
      success: false,
      message: 'Invalid invitation data.',
      errors: error.issues.map((issue) => ({ field: issue.path.join('.'), message: issue.message })),
    });
  }
  console.error('Invitation API operation failed.');
  return res.status(500).json({ success: false, message: 'Invitation request failed.' });
}
function readConfig() {
  const required = [
    'MONGODB_URI',
    'DB_NAME',
    'CLIENT_URL',
    'BETTER_AUTH_SECRET',
    'BETTER_AUTH_URL',
  ];
  const missing = required.filter((name) => !process.env[name]?.trim());
  if (missing.length) {
    throw new Error(`Missing required environment variables: ${missing.join(', ')}`);
  }

  const port = Number(process.env.PORT || 5000);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('PORT must be an integer between 1 and 65535.');
  }

  let authUrl;
  try {
    authUrl = new URL(process.env.BETTER_AUTH_URL);
  } catch {
    throw new Error('BETTER_AUTH_URL must be a valid absolute URL.');
  }
  if (!['http:', 'https:'].includes(authUrl.protocol)) {
    throw new Error('BETTER_AUTH_URL must use HTTP or HTTPS.');
  }

  return {
    port,
    mongoUri: process.env.MONGODB_URI,
    dbName: process.env.DB_NAME.trim(),
    authSecret: process.env.BETTER_AUTH_SECRET,
    authUrl: process.env.BETTER_AUTH_URL.trim(),
  };
}

function errorCategory(error) {
  const known = new Set([
    'MongoServerSelectionError', 'MongoServerError', 'MongoParseError',
    'MongoNetworkError', 'MongoNetworkTimeoutError', 'MongoInvalidArgumentError',
  ]);
  if (known.has(error?.name)) return error.name;
  if (error?.code === 'EADDRINUSE') return 'EADDRINUSE';
  if (error?.code === 'EACCES') return 'EACCES';
  return 'StartupError';
}

let client;
let db;
let auth;
let server;
let shuttingDown = false;

async function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  const deadline = setTimeout(() => {
    console.error('Shutdown timed out.');
    process.exit(1);
  }, 10000);
  deadline.unref();

  try {
    if (server?.listening) {
      await new Promise((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
    }
  } catch {
    console.error('HTTP server shutdown failed.');
    process.exitCode = 1;
  } finally {
    try {
      await client?.close();
    } catch {
      console.error('MongoDB shutdown failed.');
      process.exitCode = 1;
    }
    clearTimeout(deadline);
  }
}

async function requireSession(req, res, next) {
  try {
    const session = await auth.api.getSession({
      headers: fromNodeHeaders(req.headers),
    });
    if (!session?.user?.id) {
      return res.status(401).json({
        success: false,
        authenticated: false,
        message: 'Authentication required.',
      });
    }
    req.authenticatedUserId = session.user.id;
    return next();
  } catch {
    return res.status(401).json({
      success: false,
      authenticated: false,
      message: 'Authentication required.',
    });
  }
}

process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);

async function start() {
  let config;
  try {
    config = readConfig();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
    return;
  }

  try {
    client = new MongoClient(config.mongoUri, { serverSelectionTimeoutMS: 5000 });
    await client.connect();
    db = client.db(config.dbName);
    await db.command({ ping: 1 });
    if (shuttingDown) return;
    console.log('MongoDB connected.');

    auth = betterAuth({
      database: mongodbAdapter(db, { client }),
      secret: config.authSecret,
      baseURL: config.authUrl,
      emailAndPassword: { enabled: true },
    });

    const app = express();
    app.use(
      cors({
        origin: process.env.CLIENT_URL,
        methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
        allowedHeaders: ['Content-Type', 'Authorization'],
      }),
    );
    app.use(express.json({ limit: '32kb' }));

    app.get('/', (req, res) => {
      res.json({ success: true, message: 'Wedding Invitation Builder API' });
    });

    app.get('/api/health', async (req, res) => {
      try {
        await db.command({ ping: 1 });
        res.json({
          success: true,
          message: 'API is healthy.',
          server: 'running',
          database: 'connected',
        });
      } catch {
        res.status(503).json({
          success: false,
          message: 'Database is unavailable.',
          server: 'running',
          database: 'disconnected',
        });
      }
    });

    app.get('/api/auth/session-check', requireSession, (req, res) => {
      res.json({ success: true, authenticated: true });
    });


    const invitations = db.collection('invitations');

    await invitations.createIndex(
      { slug: 1 },
      {
        name: 'unique_invitation_slug',
        unique: true,
        partialFilterExpression: { slug: { $type: 'string' } },
      },
    );

    app.post('/api/invitations', requireSession, async (req, res) => {
      const parsed = invitationPayloadSchema.safeParse(req.body);
      if (!parsed.success) return sendInvitationError(res, parsed.error);
      try {
        const now = new Date();
        const invitation = {
          _id: new ObjectId(),
          userId: req.authenticatedUserId,
          templateId: parsed.data.templateId,
          title: invitationTitle(parsed.data.title, parsed.data.invitationData),
          status: 'DRAFT',
          slug: null,
          publishedAt: null,
          invitationData: parsed.data.invitationData,
          createdAt: now,
          updatedAt: now,
        };
        await invitations.insertOne(invitation);
        return res.status(201).json({ success: true, invitation: serializeInvitation(invitation) });
      } catch (error) {
        return sendInvitationError(res, error);
      }
    });

    app.get('/api/invitations', requireSession, async (req, res) => {
      try {
        const records = await invitations.find({ userId: req.authenticatedUserId }).sort({ updatedAt: -1, _id: -1 }).toArray();
        return res.json({ success: true, invitations: records.map(serializeInvitation) });
      } catch (error) {
        return sendInvitationError(res, error);
      }
    });

    app.get('/api/invitations/:id', requireSession, async (req, res) => {
      const id = invitationIdFromParam(req.params.id);
      if (!id) return res.status(400).json({ success: false, message: 'Invalid invitation ID.' });
      try {
        const invitation = await invitations.findOne({ _id: id, userId: req.authenticatedUserId });
        if (!invitation) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        return res.json({ success: true, invitation: serializeInvitation(invitation) });
      } catch (error) {
        return sendInvitationError(res, error);
      }
    });

    app.patch('/api/invitations/:id', requireSession, async (req, res) => {
      const id = invitationIdFromParam(req.params.id);
      if (!id) return res.status(400).json({ success: false, message: 'Invalid invitation ID.' });
      const parsed = invitationPatchSchema.safeParse(req.body);
      if (!parsed.success) return sendInvitationError(res, parsed.error);
      try {
        const ownerFilter = { _id: id, userId: req.authenticatedUserId };
        const current = await invitations.findOne(ownerFilter);
        if (!current) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        if (current.status !== 'DRAFT' && current.status !== 'PUBLISHED') {
          return res.status(409).json({ success: false, message: 'This invitation cannot be edited in its current state.' });
        }
        const result = await invitations.updateOne(
          ownerFilter,
          { $set: { ...parsed.data, updatedAt: new Date() } },
        );
        if (result.matchedCount !== 1) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        const updated = await invitations.findOne(ownerFilter);
        if (!updated) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        return res.json({ success: true, invitation: serializeInvitation(updated) });
      } catch (error) {
        return sendInvitationError(res, error);
      }
    });

    app.post('/api/invitations/:id/publish', requireSession, async (req, res) => {
      const id = invitationIdFromParam(req.params.id);
      if (!id) return res.status(400).json({ success: false, message: 'Invalid invitation ID.' });

      try {
        const ownerFilter = { _id: id, userId: req.authenticatedUserId };
        const current = await invitations.findOne(ownerFilter);
        if (!current) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        if (current.status !== 'DRAFT') {
          return res.status(409).json({ success: false, message: 'Only drafts can be published.' });
        }

        const data = current.invitationData ?? {};
        const names = data.localizedNames;
        const isReady = [
          names?.en?.bride,
          names?.en?.groom,
          names?.bn?.bride,
          names?.bn?.groom,
          data.date,
          data.venue,
        ].every((value) => typeof value === 'string' && value.trim().length > 0);
        if (!isReady) {
          return res.status(400).json({
            success: false,
            message: 'Add both names in English and Bengali, a wedding date, and a venue before publishing.',
          });
        }

        const readinessFilter = {
          ...ownerFilter,
          status: 'DRAFT',
          updatedAt: current.updatedAt,
        };
        for (let attempt = 0; attempt < 5; attempt += 1) {
          const slug = createInvitationSlug();
          const now = new Date();
          try {
            const result = await invitations.updateOne(readinessFilter, {
              $set: { status: 'PUBLISHED', slug, publishedAt: now, updatedAt: now },
            });
            if (result.matchedCount !== 1) {
              const latest = await invitations.findOne(ownerFilter, { projection: { status: 1 } });
              if (!latest) return res.status(404).json({ success: false, message: 'Invitation not found.' });
              return res.status(409).json({ success: false, message: 'The invitation changed. Reload it before publishing.' });
            }
            const published = await invitations.findOne(ownerFilter);
            if (!published) return res.status(404).json({ success: false, message: 'Invitation not found.' });
            return res.json({ success: true, invitation: serializeInvitation(published) });
          } catch (error) {
            const slugCollision = error?.code === 11000 && error?.keyPattern?.slug;
            if (!slugCollision) throw error;
          }
        }
        return res.status(503).json({ success: false, message: 'A public link could not be created. Please try again.' });
      } catch (error) {
        return sendInvitationError(res, error);
      }
    });

    app.post('/api/invitations/:id/unpublish', requireSession, async (req, res) => {
      const id = invitationIdFromParam(req.params.id);
      if (!id) return res.status(400).json({ success: false, message: 'Invalid invitation ID.' });
      try {
        const ownerFilter = { _id: id, userId: req.authenticatedUserId };
        const current = await invitations.findOne(ownerFilter);
        if (!current) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        if (current.status !== 'PUBLISHED') {
          return res.status(409).json({ success: false, message: 'Only published invitations can be unpublished.' });
        }
        const result = await invitations.updateOne(
          { ...ownerFilter, status: 'PUBLISHED' },
          { $set: { status: 'DRAFT', publishedAt: null, updatedAt: new Date() } },
        );
        if (result.matchedCount !== 1) {
          return res.status(409).json({ success: false, message: 'The invitation state changed. Reload it and try again.' });
        }
        const unpublished = await invitations.findOne(ownerFilter);
        if (!unpublished) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        return res.json({ success: true, invitation: serializeInvitation(unpublished) });
      } catch (error) {
        return sendInvitationError(res, error);
      }
    });

    app.get('/api/public/invitations/:slug', async (req, res) => {
      const parsedSlug = invitationSlugSchema.safeParse(req.params.slug);
      res.set('Cache-Control', 'no-store');
      if (!parsedSlug.success) return res.status(404).json({ success: false, message: 'Invitation not found.' });
      try {
        const invitation = await invitations.findOne(
          { slug: parsedSlug.data, status: 'PUBLISHED' },
          { projection: { _id: 1, templateId: 1, title: 1, status: 1, slug: 1, publishedAt: 1, invitationData: 1 } },
        );
        if (!invitation) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        return res.json({
          success: true,
          invitation: {
            id: invitation._id.toHexString(),
            templateId: invitation.templateId,
            title: invitation.title,
            status: invitation.status,
            slug: invitation.slug,
            publishedAt: invitation.publishedAt,
            invitationData: invitation.invitationData,
          },
        });
      } catch (error) {
        return sendInvitationError(res, error);
      }
    });

    app.delete('/api/invitations/:id', requireSession, async (req, res) => {
      const id = invitationIdFromParam(req.params.id);
      if (!id) return res.status(400).json({ success: false, message: 'Invalid invitation ID.' });
      try {
        const ownerFilter = { _id: id, userId: req.authenticatedUserId };
        const current = await invitations.findOne(ownerFilter);
        if (!current) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        if (current.status !== 'DRAFT') return res.status(409).json({ success: false, message: 'Only drafts can be deleted.' });
        const result = await invitations.deleteOne({ ...ownerFilter, status: 'DRAFT' });
        if (result.deletedCount !== 1) return res.status(404).json({ success: false, message: 'Invitation not found.' });
        return res.json({ success: true });
      } catch (error) {
        return sendInvitationError(res, error);
      }
    });

    app.use((req, res) => {
      res.status(404).json({ success: false, message: 'Route not found.' });
    });

    app.use((error, req, res, next) => {
      if (res.headersSent) return next(error);
      const status = error.type === 'entity.parse.failed' ? 400 : error.type === 'entity.too.large' ? 413 : 500;
      const message = status === 400 ? 'Invalid JSON.' : status === 413 ? 'Request body is too large.' : 'Internal server error.';
      res.status(status).json({ success: false, message });
    });

    await new Promise((resolve, reject) => {
      server = app.listen(config.port);
      const onError = (error) => reject(error);
      server.once('error', onError);
      server.once('listening', () => {
        server.off('error', onError);
        resolve();
      });
    });
    console.log(`Wedding Invitation Builder API listening on port ${config.port}.`);
  } catch (error) {
    console.error(`Startup failed: ${errorCategory(error)}.`);
    process.exitCode = 1;
    await shutdown();
  }
}

await start();



