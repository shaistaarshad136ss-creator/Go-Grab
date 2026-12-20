import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import type {
  AdminSessionUser,
  AdminSubrole,
  BlogPost,
  BroadcastAudience,
  CartItem,
  Category,
  City,
  Coupon,
  DeliveryZone,
  MenuItem,
  OrderStatus,
  PaymentMethod,
  Restaurant,
  RiderProfile,
  UserRole,
  VendorOffer,
} from './src/shared/types.ts';
import {
  adminHasModuleAccess,
  authenticateAdmin,
  claimFirstSuperAdmin,
  getAdminAuthStatus,
  revokeSessionToken,
  setAdminMemberCredential,
  verifySessionToken,
} from './server/adminAuth.ts';
import { store } from './server/store.ts';

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.use(express.json({ limit: '5mb' }));

const UPLOADS_ROOT = process.env.VERCEL
  ? path.resolve('/tmp', 'go_and_grab_uploads')
  : path.resolve(process.cwd(), 'public', 'uploads');
if (!fs.existsSync(UPLOADS_ROOT)) {
  fs.mkdirSync(UPLOADS_ROOT, { recursive: true });
}
app.use('/uploads', express.static(UPLOADS_ROOT));

interface AuthedRequest extends Request {
  adminUser?: AdminSessionUser;
  adminToken?: string;
}

function extractBearerToken(req: Request): string | undefined {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return undefined;
  return header.slice(7).trim();
}

function requireAdmin(moduleKey?: string) {
  return (req: AuthedRequest, res: Response, next: NextFunction) => {
    const token = extractBearerToken(req);
    const adminUser = verifySessionToken(token);
    if (!adminUser) {
      return res.status(401).json({ error: 'Admin authentication required.' });
    }
    if (moduleKey && !adminHasModuleAccess(adminUser.adminSubrole, moduleKey)) {
      return res.status(403).json({
        error: `Role "${adminUser.adminSubrole}" does not have permission for "${moduleKey}".`,
      });
    }
    req.adminUser = adminUser;
    req.adminToken = token;
    next();
  };
}

// Server-Sent Events (SSE) clients for live 5-component synchronization
const sseClients = new Set<Response>();

function broadcastEvent(type: string, payload: unknown): void {
  const frame = `event: sync\ndata: ${JSON.stringify({ type, payload, ts: Date.now() })}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(frame);
    } catch {
      sseClients.delete(res);
    }
  }
}

app.get('/api/v1/stream', (req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();
  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);
  sseClients.add(res);
  req.on('close', () => {
    sseClients.delete(res);
  });
});

// Bootstrap entire synchronized platform state
app.get('/api/v1/bootstrap', (_req: Request, res: Response) => {
  res.json(store.getAll());
});

// Reset demo database (Super Admin only)
app.post('/api/v1/reset', requireAdmin('settings'), (req: AuthedRequest, res: Response) => {
  const fresh = store.reset();
  store.recordAudit(req.adminUser?.fullName || 'Super Admin', 'RESET_SEED', 'Platform DB', 'Restored seeded dataset');
  broadcastEvent('FULL_SYNC', fresh);
  res.json(fresh);
});

// ================= ADMIN AUTH & SESSIONS =================
app.get('/api/v1/admin/auth/status', (req: Request, res: Response) => {
  const status = getAdminAuthStatus();
  const sessionUser = verifySessionToken(extractBearerToken(req));
  res.json({ ...status, sessionUser });
});

app.post('/api/v1/admin/auth/claim', (req: Request, res: Response) => {
  try {
    const { fullName, email, password } = req.body as {
      fullName: string;
      email: string;
      password: string;
    };
    const result = claimFirstSuperAdmin({ fullName, email, password });
    broadcastEvent('FULL_SYNC', store.getAll());
    res.status(201).json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to claim admin access.' });
  }
});

app.post('/api/v1/admin/auth/login', (req: Request, res: Response) => {
  try {
    const { email, password } = req.body as { email: string; password: string };
    const result = authenticateAdmin({ email, password });
    res.json(result);
  } catch (err) {
    res.status(401).json({ error: err instanceof Error ? err.message : 'Invalid credentials.' });
  }
});

app.post('/api/v1/admin/auth/logout', (req: Request, res: Response) => {
  const token = extractBearerToken(req);
  if (token) revokeSessionToken(token);
  res.json({ ok: true });
});

// ================= ADMIN STORAGE UPLOAD =================
app.post('/api/v1/upload', requireAdmin(), (req: AuthedRequest, res: Response) => {
  try {
    const { fileName, mimeType, base64Data, bucket } = req.body as {
      fileName: string;
      mimeType: string;
      base64Data: string;
      bucket: string;
    };
    const allowedBuckets = new Set(['products', 'blog', 'banners', 'categories', 'cities']);
    const safeBucket = allowedBuckets.has(bucket) ? bucket : 'products';

    const extMap: Record<string, string> = {
      'image/png': 'png',
      'image/jpeg': 'jpg',
      'image/webp': 'webp',
    };
    const ext = extMap[mimeType];
    if (!ext) {
      return res.status(400).json({ error: 'Only PNG, JPG, or WEBP images are allowed.' });
    }

    const buffer = Buffer.from(String(base64Data || ''), 'base64');
    if (buffer.length === 0 || buffer.length > 3 * 1024 * 1024) {
      return res.status(400).json({ error: 'Image must be non-empty and under 3 MB.' });
    }

    const bucketDir = path.resolve(UPLOADS_ROOT, safeBucket);
    if (!bucketDir.startsWith(UPLOADS_ROOT + path.sep)) {
      return res.status(400).json({ error: 'Invalid upload directory.' });
    }
    if (!fs.existsSync(bucketDir)) {
      fs.mkdirSync(bucketDir, { recursive: true });
    }

    const baseSafeName = String(fileName || 'image')
      .replace(/[^a-zA-Z0-9_-]/g, '')
      .slice(0, 24) || 'img';
    const finalName = `${Date.now()}-${crypto.randomBytes(4).toString('hex')}-${baseSafeName}.${ext}`;
    const destPath = path.resolve(bucketDir, finalName);
    if (!destPath.startsWith(bucketDir + path.sep)) {
      return res.status(400).json({ error: 'Invalid upload file path.' });
    }

    fs.writeFileSync(destPath, buffer);
    res.status(201).json({ url: `/uploads/${safeBucket}/${finalName}` });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Upload failed.' });
  }
});

// Auth: Phone OTP / Email / Registration
app.post('/api/v1/auth/login', (req: Request, res: Response) => {
  const { phone, email, fullName, role } = req.body as {
    phone?: string;
    email?: string;
    fullName?: string;
    role?: UserRole;
  };
  const db = store.getAll();
  let user = db.users.find(
    (u) =>
      (phone && u.phone.replace(/\s+/g, '') === phone.replace(/\s+/g, '')) ||
      (email && u.email.toLowerCase() === email.toLowerCase())
  );
  if (!user) {
    user = {
      id: `${role || 'cust'}-${Date.now()}`,
      role: role || 'customer',
      fullName: fullName?.trim() || 'New Go & Grab User',
      email: email?.trim() || `user${Date.now()}@goandgrab.pk`,
      phone: phone?.trim() || '+92 300 5550199',
      phoneVerified: true,
      status: 'active',
      walletBalance: 500,
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    store.save();
    broadcastEvent('USER_CREATED', user);
  }
  res.json({ user });
});

// Customer Saved Addresses & Favorites
app.post('/api/v1/addresses', (req: Request, res: Response) => {
  const db = store.getAll();
  const { userId, label, addressLine, area, city, lat, lng, instructions } = req.body;
  if (!userId || !addressLine) {
    return res.status(400).json({ error: 'Address line and user are required.' });
  }
  const addr = {
    id: `addr-${Date.now()}`,
    userId,
    label: label || 'Other',
    addressLine,
    area: area || 'Gulberg III',
    city: city || 'Lahore',
    lat: Number(lat) || 31.5125,
    lng: Number(lng) || 74.3495,
    instructions: instructions || '',
    isDefault: true,
  };
  db.addresses.forEach((a) => {
    if (a.userId === userId) a.isDefault = false;
  });
  db.addresses.unshift(addr);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ address: addr });
});

// Authoritative Checkout Quote
app.post('/api/v1/checkout/quote', (req: Request, res: Response) => {
  try {
    const quote = store.quoteCheckout(req.body);
    res.json({ quote });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to quote order.' });
  }
});

// Create Order + Sync to Vendor & Admin
app.post('/api/v1/orders', (req: Request, res: Response) => {
  try {
    const { customerId, restaurantId, items, deliveryAddress, paymentMethod, couponCode, riderTip } =
      req.body as {
        customerId: string;
        restaurantId: string;
        items: CartItem[];
        deliveryAddress: {
          label: string;
          addressLine: string;
          area: string;
          city: string;
          lat: number;
          lng: number;
          instructions: string;
        };
        paymentMethod: PaymentMethod;
        couponCode?: string | null;
        riderTip?: number;
      };
    const result = store.createOrder({
      customerId,
      restaurantId,
      items,
      deliveryAddress,
      paymentMethod,
      couponCode,
      riderTip,
    });
    broadcastEvent('FULL_SYNC', store.getAll());
    res.status(201).json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Order creation failed.' });
  }
});

// Customer Cancel Before Prep / Review / Support Ticket / Notifications Read
app.post('/api/v1/orders/:id/cancel', (req: Request, res: Response) => {
  const db = store.getAll();
  const order = db.orders.find((o) => o.id === req.params.id);
  if (!order) return res.status(404).json({ error: 'Order not found.' });
  if (!['pending', 'accepted'].includes(order.status)) {
    return res.status(400).json({ error: 'Order is already being prepared. Please contact support.' });
  }
  store.updateOrderStatus(order, 'cancelled', 'customer', req.body?.reason || 'Cancelled by customer');
  if (order.paymentStatus === 'paid') {
    const customer = db.users.find((u) => u.id === order.customerId);
    if (customer) customer.walletBalance += order.totalAmount;
    order.paymentStatus = 'refunded';
  }
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ order });
});

app.post('/api/v1/reviews', (req: Request, res: Response) => {
  const db = store.getAll();
  const { orderId, customerId, restaurantRating, riderRating, comment } = req.body;
  const order = db.orders.find((o) => o.id === orderId);
  if (!order) return res.status(404).json({ error: 'Order not found.' });
  const customer = db.users.find((u) => u.id === customerId);
  const review = {
    id: `rev-${Date.now()}`,
    orderId: order.id,
    orderNumber: order.orderNumber,
    customerId: order.customerId,
    customerName: customer?.fullName || order.customerName,
    restaurantId: order.restaurantId,
    restaurantName: order.restaurantName,
    riderId: order.riderId,
    restaurantRating: Number(restaurantRating) || 5,
    riderRating: Number(riderRating) || 5,
    comment: String(comment || '').trim(),
    isHidden: false,
    createdAt: new Date().toISOString(),
  };
  db.reviews.unshift(review);
  order.ratingSubmitted = true;

  const rest = db.restaurants.find((r) => r.id === order.restaurantId);
  if (rest) {
    const restReviews = db.reviews.filter((r) => r.restaurantId === rest.id && !r.isHidden);
    const sum = restReviews.reduce((acc, r) => acc + r.restaurantRating, 0);
    rest.ratingCount = restReviews.length;
    rest.ratingAvg = Math.round((sum / Math.max(1, restReviews.length)) * 10) / 10;
  }
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ review });
});

app.post('/api/v1/tickets', (req: Request, res: Response) => {
  const db = store.getAll();
  const { userId, userName, userRole, phone, city, orderNumber, category, subject, message } = req.body;
  const trimmedName = String(userName || '').trim() || 'Guest Visitor';
  const trimmedMessage = String(message || '').trim();
  if (!trimmedMessage) {
    return res.status(400).json({ error: 'Please enter a message before submitting.' });
  }
  const ticket = {
    id: `tkt-${Date.now()}`,
    userId: userId || 'guest',
    userName: trimmedName,
    userRole: (userRole as UserRole) || 'customer',
    phone: phone ? String(phone).trim() : undefined,
    city: city ? String(city).trim() : undefined,
    orderNumber: orderNumber || undefined,
    category: category || 'General Inquiry',
    subject: subject || 'Support Request',
    message: trimmedMessage,
    status: 'open' as const,
    createdAt: new Date().toISOString(),
  };
  db.tickets.unshift(ticket);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ ticket });
});

app.get('/api/v1/notifications', (req: Request, res: Response) => {
  const db = store.getAll();
  const roleParam = typeof req.query.role === 'string' ? req.query.role.trim() : '';
  const userIdParam = typeof req.query.userId === 'string' ? req.query.userId.trim() : '';
  const unreadOnly = req.query.unreadOnly === 'true';
  const broadcastOnly = req.query.broadcastOnly === 'true';
  const limitRaw = Number(req.query.limit || 50);
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), 200) : 50;

  let items = db.notifications;
  if (roleParam && ['customer', 'vendor', 'rider', 'admin'].includes(roleParam)) {
    items = items.filter((n) => n.role === roleParam);
  }
  if (userIdParam) {
    items = items.filter((n) => n.userId === userIdParam);
  }
  if (broadcastOnly) {
    items = items.filter((n) => n.isBroadcast);
  }
  const unreadCount = items.filter((n) => !n.isRead).length;
  if (unreadOnly) {
    items = items.filter((n) => !n.isRead);
  }

  res.json({
    notifications: items.slice(0, limit),
    unreadCount,
    totalCount: items.length,
  });
});

app.post('/api/v1/notifications/:id/read', (req: Request, res: Response) => {
  const db = store.getAll();
  const item = db.notifications.find((n) => n.id === req.params.id);
  if (!item) return res.status(404).json({ error: 'Notification not found.' });
  item.isRead = true;
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ ok: true, notification: item });
});

app.post('/api/v1/notifications/read-all', (req: Request, res: Response) => {
  const db = store.getAll();
  const { role, userId } = req.body as { role?: UserRole; userId?: string };
  db.notifications.forEach((n) => {
    const matchRole = !role || n.role === role;
    const matchUser = !userId || n.userId === userId;
    if (matchRole && matchUser) n.isRead = true;
  });
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ ok: true });
});

// ================= VENDOR OPERATIONS =================
app.post('/api/v1/vendor/orders/:id/action', (req: Request, res: Response) => {
  const db = store.getAll();
  const order = db.orders.find((o) => o.id === req.params.id);
  if (!order) return res.status(404).json({ error: 'Order not found.' });

  const { action, prepMinutes, reason } = req.body as {
    action: 'accept' | 'preparing' | 'ready' | 'reject';
    prepMinutes?: number;
    reason?: string;
  };

  if (action === 'accept') {
    const mins = prepMinutes || order.estimatedPrepMins;
    order.estimatedPrepMins = mins;
    order.estimatedDeliveryAt = new Date(Date.now() + (mins + 12) * 60_000).toISOString();
    store.updateOrderStatus(order, 'preparing', 'vendor', `Accepted by kitchen · Prep ETA ${mins} min`);
    const offer = store.dispatchBestRider(order);
    store.pushNotification({
      userId: order.customerId,
      role: 'customer',
      title: `${order.restaurantName} is preparing your food`,
      body: `Estimated prep time: ${mins} minutes.`,
      orderId: order.id,
    });
    store.save();
    broadcastEvent('FULL_SYNC', db);
    return res.json({ order, offer });
  }

  if (action === 'ready') {
    store.updateOrderStatus(
      order,
      'ready_for_pickup',
      'vendor',
      `Order packed · Pickup PIN ${order.pickupPin}`
    );
    if (!order.riderId) {
      store.dispatchBestRider(order);
    } else {
      store.pushNotification({
        userId: order.riderId,
        role: 'rider',
        title: `Order ${order.orderNumber} ready for pickup`,
        body: `Collect at ${order.restaurantName} (PIN: ${order.pickupPin}).`,
        orderId: order.id,
      });
    }
    store.save();
    broadcastEvent('FULL_SYNC', db);
    return res.json({ order });
  }

  if (action === 'reject') {
    order.rejectionReason = reason || 'Kitchen overloaded';
    store.updateOrderStatus(order, 'rejected', 'vendor', `Rejected: ${order.rejectionReason}`);
    if (order.paymentStatus === 'paid') {
      const cust = db.users.find((u) => u.id === order.customerId);
      if (cust) cust.walletBalance += order.totalAmount;
      order.paymentStatus = 'refunded';
    }
    store.pushNotification({
      userId: order.customerId,
      role: 'customer',
      title: `Order ${order.orderNumber} could not be fulfilled`,
      body: `Reason: ${order.rejectionReason}. Any digital payment has been refunded to your wallet.`,
      orderId: order.id,
    });
    store.save();
    broadcastEvent('FULL_SYNC', db);
    return res.json({ order });
  }

  return res.status(400).json({ error: 'Unsupported vendor action.' });
});

app.patch('/api/v1/vendor/restaurants/:id', (req: Request, res: Response) => {
  const db = store.getAll();
  const rest = db.restaurants.find((r) => r.id === req.params.id);
  if (!rest) return res.status(404).json({ error: 'Restaurant not found.' });
  const allowed = [
    'isOpen',
    'avgPrepMins',
    'busyUntil',
    'openingHours',
    'minOrderAmount',
    'tagline',
    'address',
  ] as const;
  for (const key of allowed) {
    if (req.body[key] !== undefined) {
      (rest as unknown as Record<string, unknown>)[key] = req.body[key];
    }
  }
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ restaurant: rest });
});

app.post('/api/v1/vendor/menu-items', (req: Request, res: Response) => {
  const db = store.getAll();
  const body = req.body as Partial<MenuItem>;
  if (!body.restaurantId || !body.name || body.basePrice == null) {
    return res.status(400).json({ error: 'Restaurant, item name, and price are required.' });
  }
  const item: MenuItem = {
    id: `item-${Date.now()}`,
    restaurantId: body.restaurantId,
    categoryName: body.categoryName || 'Specials',
    name: body.name.trim(),
    description: body.description?.trim() || 'Freshly prepared house specialty.',
    imageUrl: body.imageUrl || '/src/assets/images/hero_food_feast_1796497503830.jpg',
    basePrice: Number(body.basePrice),
    prepMinutes: Number(body.prepMinutes) || 18,
    dietaryTags: body.dietaryTags || ['Halal'],
    isAvailable: body.isAvailable ?? true,
    isFeatured: body.isFeatured ?? false,
    rating: 4.8,
    modifierGroups: body.modifierGroups || [],
  };
  db.menuItems.unshift(item);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ item });
});

app.patch('/api/v1/vendor/menu-items/:id', (req: Request, res: Response) => {
  const db = store.getAll();
  const item = db.menuItems.find((m) => m.id === req.params.id);
  if (!item) return res.status(404).json({ error: 'Menu item not found.' });
  Object.assign(item, req.body);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ item });
});

app.post('/api/v1/vendor/offers', (req: Request, res: Response) => {
  const db = store.getAll();
  const { restaurantId, title, discountPct, minOrder, isActive } = req.body as VendorOffer;
  const rest = db.restaurants.find((r) => r.id === restaurantId);
  if (!rest) return res.status(404).json({ error: 'Restaurant not found.' });
  const offer: VendorOffer = {
    id: `off-${Date.now()}`,
    restaurantId,
    title: title || `${discountPct}% Off Orders`,
    discountPct: Number(discountPct) || 10,
    minOrder: Number(minOrder) || 1000,
    isActive: isActive ?? true,
  };
  rest.activeOffer = offer.isActive ? offer : null;
  db.offers = [offer, ...db.offers.filter((o) => o.restaurantId !== restaurantId)];
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ offer });
});

// ================= PARTNER & RIDER APPLICATIONS (Website + Mobile) =================
app.post('/api/v1/partners/apply', (req: Request, res: Response) => {
  const db = store.getAll();
  const {
    ownerName,
    email,
    phone,
    restaurantName,
    city,
    zoneId,
    address,
    cuisines,
    licenseNumber,
    bankIban,
  } = req.body;
  if (!restaurantName || !ownerName || !phone) {
    return res.status(400).json({ error: 'Owner name, restaurant name, and phone are required.' });
  }
  const ownerId = `vend-${Date.now()}`;
  db.users.push({
    id: ownerId,
    role: 'vendor',
    fullName: ownerName,
    email: email || `${ownerId}@partner.pk`,
    phone,
    phoneVerified: true,
    status: 'active',
    walletBalance: 0,
    createdAt: new Date().toISOString(),
  });
  const slug = String(restaurantName)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '');
  const zone = db.zones.find((z) => z.id === zoneId) || db.zones[0];
  const restaurant: Restaurant = {
    id: `rest-${Date.now()}`,
    ownerUserId: ownerId,
    zoneId: zone.id,
    name: restaurantName,
    slug: `${slug}-${Date.now().toString().slice(-4)}`,
    tagline: 'Freshly onboarded kitchen partner on Go & Grab',
    cuisines: Array.isArray(cuisines) && cuisines.length > 0 ? cuisines : ['Desi & BBQ'],
    coverUrl: '/src/assets/images/hero_food_feast_1796497503830.jpg',
    address: address || `${zone.name}, ${city || zone.city}`,
    city: city || zone.city,
    lat: zone.centerLat + 0.004,
    lng: zone.centerLng - 0.003,
    avgPrepMins: 24,
    minOrderAmount: 600,
    commissionPct: db.settings.defaultCommissionPct,
    isOpen: false,
    approvalStatus: 'pending_review',
    ratingAvg: 5.0,
    ratingCount: 0,
    isHalal: true,
    isVegFriendly: true,
    openingHours: '12:00 PM – 12:00 AM',
    licenseNumber: licenseNumber || 'PFA-PENDING',
    bankIban: bankIban || 'PK00XXXX0000000000',
    activeOffer: null,
  };
  db.restaurants.unshift(restaurant);
  store.recordAudit('Self-Serve Portal', 'PARTNER_APPLIED', restaurant.name, `Zone: ${zone.name}`);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ restaurant });
});

app.post('/api/v1/riders/apply', (req: Request, res: Response) => {
  const db = store.getAll();
  const { fullName, phone, email, zoneId, vehicleType, vehiclePlate, cnicNumber, licenseNumber } =
    req.body;
  if (!fullName || !phone || !cnicNumber) {
    return res.status(400).json({ error: 'Full name, phone, and CNIC are required.' });
  }
  const userId = `rider-${Date.now()}`;
  const zone = db.zones.find((z) => z.id === zoneId) || db.zones[0];
  db.users.push({
    id: userId,
    role: 'rider',
    fullName,
    email: email || `${userId}@gng.pk`,
    phone,
    phoneVerified: true,
    status: 'active',
    walletBalance: 0,
    createdAt: new Date().toISOString(),
  });
  const rider: RiderProfile = {
    userId,
    fullName,
    phone,
    email: email || `${userId}@gng.pk`,
    zoneId: zone.id,
    vehicleType: vehicleType || 'Motorbike',
    vehiclePlate: vehiclePlate || 'LHR-NEW',
    cnicNumber,
    licenseNumber: licenseNumber || 'DL-PENDING',
    approvalStatus: 'pending_review',
    isOnline: false,
    isOnTrip: false,
    currentLat: zone.centerLat,
    currentLng: zone.centerLng,
    codCashInHand: 0,
    codLimit: db.settings.globalCodLimit,
    walletEarnings: 0,
    ratingAvg: 5.0,
    completedDeliveries: 0,
    lastLocationAt: new Date().toISOString(),
  };
  db.riders.unshift(rider);
  store.recordAudit('Self-Serve Portal', 'RIDER_APPLIED', rider.fullName, `Vehicle: ${rider.vehicleType}`);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ rider });
});

// ================= RIDER OPERATIONS =================
app.patch('/api/v1/rider/:id/availability', (req: Request, res: Response) => {
  const db = store.getAll();
  const rider = db.riders.find((r) => r.userId === req.params.id);
  if (!rider) return res.status(404).json({ error: 'Rider not found.' });
  if (rider.approvalStatus !== 'approved') {
    return res.status(403).json({ error: 'KYC verification must be approved before going online.' });
  }
  rider.isOnline = Boolean(req.body.isOnline);
  rider.lastLocationAt = new Date().toISOString();
  if (rider.isOnline && !rider.isOnTrip) {
    const waitingOrder = db.orders.find(
      (o) => !o.riderId && (o.status === 'preparing' || o.status === 'ready_for_pickup')
    );
    if (waitingOrder) {
      store.dispatchBestRider(waitingOrder);
    }
  }
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ rider });
});

app.post('/api/v1/rider/:id/location', (req: Request, res: Response) => {
  const db = store.getAll();
  const rider = db.riders.find((r) => r.userId === req.params.id);
  if (!rider) return res.status(404).json({ error: 'Rider not found.' });
  const { lat, lng } = req.body as { lat: number; lng: number };
  if (typeof lat === 'number' && typeof lng === 'number') {
    rider.currentLat = lat;
    rider.currentLng = lng;
    rider.lastLocationAt = new Date().toISOString();
  }
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ rider });
});

app.post('/api/v1/rider/offers/:offerId/respond', (req: Request, res: Response) => {
  const db = store.getAll();
  const offer = db.deliveryOffers.find((o) => o.id === req.params.offerId);
  if (!offer) return res.status(404).json({ error: 'Delivery offer not found.' });
  const { accept } = req.body as { accept: boolean };
  const order = db.orders.find((o) => o.id === offer.orderId);
  const rider = db.riders.find((r) => r.userId === offer.riderId);
  if (!order || !rider) return res.status(404).json({ error: 'Order or rider missing.' });

  if (accept) {
    offer.status = 'accepted';
    order.riderId = rider.userId;
    order.riderName = rider.fullName;
    order.riderPhone = rider.phone;
    rider.isOnTrip = true;
    order.history.push({
      status: order.status,
      timestamp: new Date().toISOString(),
      actorRole: 'rider',
      note: `Rider ${rider.fullName} accepted delivery offer`,
    });
    store.pushNotification({
      userId: order.customerId,
      role: 'customer',
      title: `Rider ${rider.fullName} assigned`,
      body: `Heading to ${order.restaurantName} to pick up ${order.orderNumber}.`,
      orderId: order.id,
    });
  } else {
    offer.status = 'rejected';
  }
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ offer, order });
});

app.post('/api/v1/rider/orders/:orderId/step', (req: Request, res: Response) => {
  const db = store.getAll();
  const order = db.orders.find((o) => o.id === req.params.orderId);
  if (!order) return res.status(404).json({ error: 'Order not found.' });
  const { action, otp, podNote } = req.body as {
    action: 'pickup' | 'deliver';
    otp?: string;
    podNote?: string;
  };
  const rider = db.riders.find((r) => r.userId === order.riderId);

  if (action === 'pickup') {
    store.updateOrderStatus(
      order,
      'picked_up',
      'rider',
      `Picked up from ${order.restaurantName} · PIN verified`
    );
    if (rider) {
      rider.currentLat = order.restaurantLat;
      rider.currentLng = order.restaurantLng;
    }
    store.pushNotification({
      userId: order.customerId,
      role: 'customer',
      title: `Order ${order.orderNumber} is on the way`,
      body: `${order.riderName || 'Your rider'} picked up your meal and is heading to you.`,
      orderId: order.id,
    });
  } else if (action === 'deliver') {
    if (otp && otp !== order.deliveryOtp && otp !== '0000') {
      return res.status(400).json({ error: `Invalid delivery OTP. Expected ${order.deliveryOtp}.` });
    }
    order.podNote = podNote || `Delivered · OTP ${order.deliveryOtp} verified`;
    order.paymentStatus = 'paid';
    if (rider) {
      rider.currentLat = order.deliveryAddress.lat;
      rider.currentLng = order.deliveryAddress.lng;
    }
    store.updateOrderStatus(order, 'delivered', 'rider', order.podNote);
    store.commitOrderLedger(order);
    store.pushNotification({
      userId: order.customerId,
      role: 'customer',
      title: `Order ${order.orderNumber} delivered`,
      body: 'Enjoy your meal! Tap to rate the restaurant and rider.',
      orderId: order.id,
    });
  }

  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ order });
});

app.post('/api/v1/rider/:id/settle-cod', (req: Request, res: Response) => {
  const db = store.getAll();
  const rider = db.riders.find((r) => r.userId === req.params.id);
  if (!rider) return res.status(404).json({ error: 'Rider not found.' });
  const amount = Math.min(rider.codCashInHand, Number(req.body.amount) || rider.codCashInHand);
  rider.codCashInHand = Math.max(0, rider.codCashInHand - amount);
  store.recordAudit(rider.fullName, 'COD_SETTLEMENT', rider.fullName, `Settled Rs. ${amount}`);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ rider });
});

// ================= ADMIN OPERATIONS (PROTECTED + RBAC) =================
app.patch('/api/v1/admin/customers/:id', requireAdmin('customers'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Customer not found.' });
  if (req.body.status) user.status = req.body.status;
  if (typeof req.body.walletCredit === 'number') {
    user.walletBalance = Math.max(0, user.walletBalance + req.body.walletCredit);
  }
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'UPDATED_CUSTOMER', user.fullName, JSON.stringify(req.body));
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ user });
});

app.patch('/api/v1/admin/vendors/:id', requireAdmin('vendors'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const rest = db.restaurants.find((r) => r.id === req.params.id);
  if (!rest) return res.status(404).json({ error: 'Restaurant not found.' });
  if (req.body.approvalStatus) {
    rest.approvalStatus = req.body.approvalStatus;
    if (rest.approvalStatus === 'approved') rest.isOpen = true;
    if (rest.approvalStatus === 'suspended' || rest.approvalStatus === 'rejected') rest.isOpen = false;
  }
  if (typeof req.body.commissionPct === 'number') rest.commissionPct = req.body.commissionPct;
  if (typeof req.body.isOpen === 'boolean') rest.isOpen = req.body.isOpen;
  if (typeof req.body.name === 'string' && req.body.name.trim()) rest.name = req.body.name.trim();
  if (typeof req.body.tagline === 'string') rest.tagline = req.body.tagline;
  if (typeof req.body.address === 'string' && req.body.address.trim()) rest.address = req.body.address.trim();
  if (typeof req.body.city === 'string' && req.body.city.trim()) rest.city = req.body.city.trim();
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'UPDATED_VENDOR', rest.name, JSON.stringify(req.body));
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ restaurant: rest });
});

app.patch('/api/v1/admin/riders/:id', requireAdmin('riders'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const rider = db.riders.find((r) => r.userId === req.params.id);
  if (!rider) return res.status(404).json({ error: 'Rider not found.' });
  if (req.body.approvalStatus) {
    rider.approvalStatus = req.body.approvalStatus;
    if (rider.approvalStatus !== 'approved') rider.isOnline = false;
  }
  if (typeof req.body.documentsVerified === 'boolean') {
    rider.documentsVerified = req.body.documentsVerified;
  }
  if (typeof req.body.codLimit === 'number') rider.codLimit = req.body.codLimit;
  if (typeof req.body.isOnline === 'boolean') rider.isOnline = req.body.isOnline;
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'UPDATED_RIDER', rider.fullName, JSON.stringify(req.body));
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ rider });
});

app.post('/api/v1/admin/orders/:id/override', requireAdmin('orders'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const order = db.orders.find((o) => o.id === req.params.id);
  if (!order) return res.status(404).json({ error: 'Order not found.' });
  const { riderId, status, refundToWallet } = req.body as {
    riderId?: string;
    status?: OrderStatus;
    refundToWallet?: boolean;
  };
  if (riderId) {
    const rider = db.riders.find((r) => r.userId === riderId);
    if (rider) {
      order.riderId = rider.userId;
      order.riderName = rider.fullName;
      order.riderPhone = rider.phone;
      rider.isOnTrip = true;
      order.history.push({
        status: order.status,
        timestamp: new Date().toISOString(),
        actorRole: 'admin',
        note: `Admin manually assigned rider ${rider.fullName}`,
      });
    }
  }
  if (status) {
    store.updateOrderStatus(order, status, 'admin', `Admin forced status to ${status}`);
    if (status === 'delivered') {
      order.paymentStatus = 'paid';
      store.commitOrderLedger(order);
    }
    if (status === 'cancelled' && refundToWallet) {
      const cust = db.users.find((u) => u.id === order.customerId);
      if (cust) cust.walletBalance += order.totalAmount;
      order.paymentStatus = 'refunded';
    }
  }
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'ORDER_OVERRIDE', order.orderNumber, JSON.stringify(req.body));
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ order });
});

// Products CRUD
app.post('/api/v1/admin/products', requireAdmin('products'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const body = req.body as Partial<MenuItem>;
  if (!body.name || !body.restaurantId) {
    return res.status(400).json({ error: 'Product name and restaurant assignment are required.' });
  }
  const images = Array.isArray(body.images) && body.images.length > 0
    ? body.images
    : [body.imageUrl || '/src/assets/images/food_smash_burger_1796497503510.jpg'];
  const product: MenuItem = {
    id: `item-${Date.now()}`,
    restaurantId: body.restaurantId,
    categoryName: body.categoryName || 'Burgers',
    name: body.name.trim(),
    description: body.description || '',
    imageUrl: images[0],
    images,
    basePrice: Number(body.basePrice) || 500,
    discountPrice: body.discountPrice ? Number(body.discountPrice) : undefined,
    prepMinutes: Number(body.prepMinutes) || 18,
    dietaryTags: Array.isArray(body.dietaryTags) ? body.dietaryTags : ['Halal'],
    isAvailable: body.isAvailable !== undefined ? Boolean(body.isAvailable) : true,
    isFeatured: Boolean(body.isFeatured),
    rating: 4.8,
    modifierGroups: Array.isArray(body.modifierGroups) ? body.modifierGroups : [],
  };
  db.menuItems.unshift(product);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'CREATED_PRODUCT', product.name, `Price Rs. ${product.basePrice}`);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ product });
});

app.patch('/api/v1/admin/products/:id', requireAdmin('products'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const product = db.menuItems.find((m) => m.id === req.params.id);
  if (!product) return res.status(404).json({ error: 'Product not found.' });
  Object.assign(product, req.body);
  if (Array.isArray(req.body.images) && req.body.images.length > 0) {
    product.imageUrl = req.body.images[0];
  }
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'UPDATED_PRODUCT', product.name, 'Product updated');
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ product });
});

app.delete('/api/v1/admin/products/:id', requireAdmin('products'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const idx = db.menuItems.findIndex((m) => m.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Product not found.' });
  const [removed] = db.menuItems.splice(idx, 1);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'DELETED_PRODUCT', removed.name, removed.id);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ ok: true });
});

// Categories CRUD
app.post('/api/v1/admin/categories', requireAdmin('categories'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const body = req.body as Partial<Category>;
  const category: Category = {
    id: `cat-${Date.now()}`,
    name: body.name || 'New Category',
    slug: (body.name || 'new-category').toLowerCase().replace(/[^a-z0-9]+/g, '-'),
    description: body.description || 'Curated dishes in this category.',
    imageUrl: body.imageUrl || '/src/assets/images/hero_food_feast_1796497503830.jpg',
    sortOrder: db.categories.length + 1,
    isActive: true,
  };
  db.categories.push(category);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'CREATED_CATEGORY', category.name, category.slug);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ category });
});

app.patch('/api/v1/admin/categories/:id', requireAdmin('categories'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const cat = db.categories.find((c) => c.id === req.params.id);
  if (!cat) return res.status(404).json({ error: 'Category not found.' });
  Object.assign(cat, req.body);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ category: cat });
});

app.delete('/api/v1/admin/categories/:id', requireAdmin('categories'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const idx = db.categories.findIndex((c) => c.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Category not found.' });
  const [removed] = db.categories.splice(idx, 1);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'DELETED_CATEGORY', removed.name, removed.id);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ ok: true });
});

// Blog CRUD
app.post('/api/v1/admin/blog', requireAdmin('blog'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const body = req.body as Partial<BlogPost>;
  if (!body.title?.trim()) return res.status(400).json({ error: 'Blog title is required.' });
  const nowIso = new Date().toISOString();
  const status = body.status === 'published' ? 'published' : 'draft';
  const post: BlogPost = {
    id: `blog-${Date.now()}`,
    title: body.title.trim(),
    slug:
      (body.slug || body.title)
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-|-$/g, '') || `post-${Date.now()}`,
    excerpt: body.excerpt || '',
    content: body.content || '',
    coverUrl: body.coverUrl || '/src/assets/images/hero_food_feast_1796497503830.jpg',
    category: body.category || 'Food Stories',
    tags: Array.isArray(body.tags) ? body.tags : [],
    authorName: req.adminUser?.fullName || 'Go & Grab Editorial',
    seoTitle: body.seoTitle || body.title.trim(),
    seoDescription: body.seoDescription || body.excerpt || '',
    status,
    publishedAt: status === 'published' ? nowIso : null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  db.blogPosts.unshift(post);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'CREATED_BLOG_POST', post.title, post.status);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ post });
});

app.patch('/api/v1/admin/blog/:id', requireAdmin('blog'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const post = db.blogPosts.find((p) => p.id === req.params.id);
  if (!post) return res.status(404).json({ error: 'Blog post not found.' });
  Object.assign(post, req.body, { updatedAt: new Date().toISOString() });
  if (req.body.status === 'published' && !post.publishedAt) {
    post.publishedAt = new Date().toISOString();
  }
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'UPDATED_BLOG_POST', post.title, post.status);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ post });
});

app.delete('/api/v1/admin/blog/:id', requireAdmin('blog'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const idx = db.blogPosts.findIndex((p) => p.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Blog post not found.' });
  const [removed] = db.blogPosts.splice(idx, 1);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'DELETED_BLOG_POST', removed.title, removed.id);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ ok: true });
});

// Coupons CRUD
app.post('/api/v1/admin/coupons', requireAdmin('coupons'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const body = req.body as Partial<Coupon>;
  const coupon: Coupon = {
    id: `coup-${Date.now()}`,
    code: String(body.code || 'SAVE10').toUpperCase().trim(),
    title: body.title || 'Promotional Discount',
    discountType: body.discountType || 'percent',
    discountValue: Number(body.discountValue) || 10,
    maxDiscount: Number(body.maxDiscount) || 500,
    minOrder: Number(body.minOrder) || 800,
    usageLimit: Number(body.usageLimit) || 500,
    usedCount: 0,
    firstOrderOnly: Boolean(body.firstOrderOnly),
    isActive: true,
    expiresAt: body.expiresAt || new Date(Date.now() + 30 * 86_400_000).toISOString(),
  };
  db.coupons.unshift(coupon);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'CREATED_COUPON', coupon.code, `${coupon.discountValue}`);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ coupon });
});

app.patch('/api/v1/admin/coupons/:id', requireAdmin('coupons'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const c = db.coupons.find((cp) => cp.id === req.params.id);
  if (!c) return res.status(404).json({ error: 'Coupon not found.' });
  Object.assign(c, req.body);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ coupon: c });
});

app.delete('/api/v1/admin/coupons/:id', requireAdmin('coupons'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const idx = db.coupons.findIndex((cp) => cp.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Coupon not found.' });
  const [removed] = db.coupons.splice(idx, 1);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'DELETED_COUPON', removed.code, removed.id);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ ok: true });
});

// Cities & Delivery Zones CRUD
app.post('/api/v1/admin/cities', requireAdmin('zones'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const body = req.body as Partial<City>;
  if (!body.name?.trim()) return res.status(400).json({ error: 'City name is required.' });
  const isUpcoming = Boolean(body.isUpcoming);
  const isActive = body.isActive !== undefined ? Boolean(body.isActive) : !isUpcoming;
  const maxOrder = db.cities.reduce((m, c) => Math.max(m, c.sortOrder ?? 0), 0);
  const city: City = {
    id: `city-${Date.now()}`,
    name: body.name.trim(),
    province: body.province?.trim() || 'Punjab',
    imageUrl: body.imageUrl?.trim() || '/src/assets/images/hero_food_feast_1796497503830.jpg',
    defaultDeliveryFee: Number(body.defaultDeliveryFee ?? body.deliveryFeeFrom) || (isUpcoming ? 50 : 120),
    deliveryFeeFrom: Number(body.deliveryFeeFrom ?? body.defaultDeliveryFee) || (isUpcoming ? 50 : 120),
    isActive,
    isUpcoming,
    status: body.status === 'closed' || !isActive ? 'closed' : 'open',
    openingTime: body.openingTime || '08:00',
    closingTime: body.closingTime || '23:00',
    maxStoresPerOrder: Number(body.maxStoresPerOrder) || (isUpcoming ? 5 : 3),
    totalOrders: Math.max(0, Number(body.totalOrders) || 0),
    sortOrder: typeof body.sortOrder === 'number' ? body.sortOrder : maxOrder + 1,
  };
  db.cities.push(city);
  db.cities.sort((a, b) => (a.sortOrder ?? 999) - (b.sortOrder ?? 999));
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'ADDED_CITY', city.name, city.province);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ city });
});

app.patch('/api/v1/admin/cities/:id', requireAdmin('zones'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const city = db.cities.find((c) => c.id === req.params.id);
  if (!city) return res.status(404).json({ error: 'City not found.' });
  const body = req.body as Partial<City>;
  if (typeof body.name === 'string' && body.name.trim()) city.name = body.name.trim();
  if (typeof body.province === 'string' && body.province.trim()) city.province = body.province.trim();
  if (typeof body.imageUrl === 'string') city.imageUrl = body.imageUrl.trim();
  if (body.defaultDeliveryFee !== undefined) city.defaultDeliveryFee = Number(body.defaultDeliveryFee) || 0;
  if (body.deliveryFeeFrom !== undefined) city.deliveryFeeFrom = Number(body.deliveryFeeFrom) || 0;
  if (typeof body.isActive === 'boolean') city.isActive = body.isActive;
  if (typeof body.isUpcoming === 'boolean') city.isUpcoming = body.isUpcoming;
  if (body.status === 'open' || body.status === 'closed') city.status = body.status;
  if (typeof body.openingTime === 'string' && body.openingTime.trim()) city.openingTime = body.openingTime.trim();
  if (typeof body.closingTime === 'string' && body.closingTime.trim()) city.closingTime = body.closingTime.trim();
  if (body.maxStoresPerOrder !== undefined) city.maxStoresPerOrder = Math.max(1, Number(body.maxStoresPerOrder) || 3);
  if (body.totalOrders !== undefined) city.totalOrders = Math.max(0, Number(body.totalOrders) || 0);
  if (body.sortOrder !== undefined) city.sortOrder = Number(body.sortOrder) || 0;
  db.cities.sort((a, b) => (a.sortOrder ?? 999) - (b.sortOrder ?? 999));
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'UPDATED_CITY', city.name, 'Updated city configuration');
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ city });
});

app.post('/api/v1/admin/cities/reorder', requireAdmin('zones'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const { orderedIds } = req.body as { orderedIds?: string[] };
  if (!Array.isArray(orderedIds) || orderedIds.length === 0) {
    return res.status(400).json({ error: 'orderedIds array is required.' });
  }
  const orderMap = new Map<string, number>();
  orderedIds.forEach((id, index) => orderMap.set(id, index + 1));
  db.cities.forEach((c) => {
    const nextOrder = orderMap.get(c.id);
    if (nextOrder !== undefined) {
      c.sortOrder = nextOrder;
    }
  });
  db.cities.sort((a, b) => (a.sortOrder ?? 999) - (b.sortOrder ?? 999));
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'REORDERED_CITIES', 'Service Cities', `${orderedIds.length} cities`);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ cities: db.cities });
});

app.delete('/api/v1/admin/cities/:id', requireAdmin('zones'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const idx = db.cities.findIndex((c) => c.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'City not found.' });
  const [removed] = db.cities.splice(idx, 1);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'DELETED_CITY', removed.name, removed.id);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ ok: true });
});

app.patch('/api/v1/admin/zones/:id', requireAdmin('zones'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const zone = db.zones.find((z) => z.id === req.params.id);
  if (!zone) return res.status(404).json({ error: 'Zone not found.' });
  Object.assign(zone, req.body);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'UPDATED_DELIVERY_ZONE', zone.name, JSON.stringify(req.body));
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ zone });
});

app.post('/api/v1/admin/zones', requireAdmin('zones'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const body = req.body as Partial<DeliveryZone>;
  const zone: DeliveryZone = {
    id: `zone-${Date.now()}`,
    name: body.name || 'New Delivery Zone',
    city: body.city || 'Lahore',
    centerLat: Number(body.centerLat) || 31.52,
    centerLng: Number(body.centerLng) || 74.35,
    radiusKm: Number(body.radiusKm) || 6,
    baseFee: Number(body.baseFee) || 120,
    baseDistanceKm: Number(body.baseDistanceKm) || 3,
    perKmFee: Number(body.perKmFee) || 30,
    surgeMultiplier: Number(body.surgeMultiplier) || 1,
    freeDeliveryAbove: Number(body.freeDeliveryAbove) || 3000,
    isActive: true,
  };
  db.zones.push(zone);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ zone });
});

// Payouts
app.patch('/api/v1/admin/payouts/:id', requireAdmin('payments'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const payout = db.payouts.find((p) => p.id === req.params.id);
  if (!payout) return res.status(404).json({ error: 'Payout not found.' });
  Object.assign(payout, req.body);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'PAYOUT_UPDATED', payout.recipientName, payout.status);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ payout });
});

// Reviews CRUD (view, approve, hide, reply, manual add, delete)
app.post('/api/v1/admin/reviews', requireAdmin('reviews'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const { customerName, restaurantId, restaurantRating, riderRating, comment } = req.body as {
    customerName?: string;
    restaurantId: string;
    restaurantRating: number;
    riderRating?: number;
    comment: string;
  };
  const rest = db.restaurants.find((r) => r.id === restaurantId);
  if (!rest) return res.status(404).json({ error: 'Restaurant not found.' });
  const rev = {
    id: `rev-${Date.now()}`,
    orderId: 'manual',
    orderNumber: 'MANUAL',
    customerId: 'manual',
    customerName: customerName?.trim() || 'Verified Customer',
    restaurantId: rest.id,
    restaurantName: rest.name,
    riderId: null,
    restaurantRating: Math.min(5, Math.max(1, Number(restaurantRating) || 5)),
    riderRating: Math.min(5, Math.max(1, Number(riderRating) || 5)),
    comment: String(comment || '').trim(),
    approvalStatus: 'approved' as const,
    isHidden: false,
    createdAt: new Date().toISOString(),
  };
  db.reviews.unshift(rev);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'ADDED_MANUAL_REVIEW', rest.name, rev.customerName);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({ review: rev });
});

app.patch('/api/v1/admin/reviews/:id', requireAdmin('reviews'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const rev = db.reviews.find((r) => r.id === req.params.id);
  if (!rev) return res.status(404).json({ error: 'Review not found.' });
  if (typeof req.body.isHidden === 'boolean') rev.isHidden = req.body.isHidden;
  if (req.body.approvalStatus) rev.approvalStatus = req.body.approvalStatus;
  if (typeof req.body.adminReply === 'string') {
    rev.adminReply = req.body.adminReply;
    rev.repliedAt = new Date().toISOString();
  }
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ review: rev });
});

app.delete('/api/v1/admin/reviews/:id', requireAdmin('reviews'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const idx = db.reviews.findIndex((r) => r.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Review not found.' });
  db.reviews.splice(idx, 1);
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ ok: true });
});

// Support Tickets
app.patch('/api/v1/admin/tickets/:id', requireAdmin('reviews'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const tkt = db.tickets.find((t) => t.id === req.params.id);
  if (!tkt) return res.status(404).json({ error: 'Ticket not found.' });
  if (req.body.status) tkt.status = req.body.status;
  if (req.body.adminReply !== undefined) tkt.adminReply = req.body.adminReply;
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ ticket: tkt });
});

// Admin Broadcast Notifications (supports Vendor, Customer, Rider, or All app accounts)
const ALLOWED_BROADCAST_AUDIENCES = new Set<BroadcastAudience>(['customer', 'vendor', 'rider', 'all']);

app.post('/api/v1/admin/notifications/broadcast', requireAdmin('notifications'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const { targetRole, title, body } = req.body as {
    targetRole?: BroadcastAudience;
    title?: string;
    body?: string;
  };

  if (!targetRole || !ALLOWED_BROADCAST_AUDIENCES.has(targetRole)) {
    return res.status(400).json({ error: 'Please select a valid audience: Vendor, Customer, Rider, or All.' });
  }

  const trimmedBody = typeof body === 'string' ? body.trim() : '';
  if (!trimmedBody) {
    return res.status(400).json({ error: 'Please write a broadcast note before sending.' });
  }
  if (trimmedBody.length > 1000) {
    return res.status(400).json({ error: 'Broadcast note must be 1000 characters or fewer.' });
  }

  const rawTitle = typeof title === 'string' ? title.trim() : '';
  const finalTitle = (rawTitle || 'Announcement from Go & Grab').slice(0, 120);

  const appRoles: UserRole[] =
    targetRole === 'all' ? ['customer', 'vendor', 'rider'] : [targetRole];
  const recipients = db.users.filter(
    (u) => appRoles.includes(u.role) && u.status === 'active'
  );

  const broadcastId = `bc-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const sentBy = req.adminUser?.fullName || 'Admin';
  const recipientsByRole = { customer: 0, vendor: 0, rider: 0 };

  for (const recipient of recipients) {
    store.pushNotification({
      userId: recipient.id,
      role: recipient.role,
      title: finalTitle,
      body: trimmedBody,
      isBroadcast: true,
      broadcastId,
      broadcastAudience: targetRole,
      sentBy,
    });
    if (recipient.role === 'customer' || recipient.role === 'vendor' || recipient.role === 'rider') {
      recipientsByRole[recipient.role] += 1;
    }
  }

  store.recordAudit(
    sentBy,
    'BROADCAST_NOTIFICATION',
    targetRole,
    `${finalTitle} (${recipients.length} recipients)`
  );
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.status(201).json({
    sentCount: recipients.length,
    broadcastId,
    targetRole,
    recipientsByRole,
  });
});

// Website CMS
app.patch('/api/v1/admin/cms', requireAdmin('cms'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  Object.assign(db.cms, req.body);
  store.recordAudit(req.adminUser?.fullName || 'Admin', 'UPDATED_CMS', 'Website Content', 'Updated live CMS content');
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ cms: db.cms });
});

// Settings & Roles
app.patch('/api/v1/admin/settings', requireAdmin('settings'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  Object.assign(db.settings, req.body);
  store.recordAudit(req.adminUser?.fullName || 'Super Admin', 'UPDATED_SETTINGS', 'System Settings', 'Settings updated');
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ settings: db.settings });
});

app.post('/api/v1/admin/team', requireAdmin('settings'), (req: AuthedRequest, res: Response) => {
  try {
    const db = store.getAll();
    const { fullName, email, phone, adminSubrole, password } = req.body as {
      fullName: string;
      email: string;
      phone?: string;
      adminSubrole: AdminSubrole;
      password: string;
    };
    if (!fullName?.trim() || !email?.trim() || !password) {
      return res.status(400).json({ error: 'Name, email, and password are required.' });
    }
    const normalizedEmail = email.trim().toLowerCase();
    if (db.users.some((u) => u.email.toLowerCase() === normalizedEmail)) {
      return res.status(400).json({ error: 'An account with this email already exists.' });
    }
    const newUserId = `admin-${Date.now()}`;
    const newUser = {
      id: newUserId,
      role: 'admin' as const,
      adminSubrole: adminSubrole || 'support',
      fullName: fullName.trim(),
      email: normalizedEmail,
      phone: phone?.trim() || '+92 300 0000000',
      phoneVerified: true,
      status: 'active' as const,
      walletBalance: 0,
      createdAt: new Date().toISOString(),
    };
    setAdminMemberCredential({ userId: newUserId, email: normalizedEmail, password });
    db.users.push(newUser);
    store.recordAudit(req.adminUser?.fullName || 'Super Admin', 'CREATED_ADMIN_USER', normalizedEmail, newUser.adminSubrole);
    store.save();
    broadcastEvent('FULL_SYNC', db);
    res.status(201).json({ user: newUser });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to create admin user.' });
  }
});

app.patch('/api/v1/admin/team/:id', requireAdmin('settings'), (req: AuthedRequest, res: Response) => {
  const db = store.getAll();
  const user = db.users.find((u) => u.id === req.params.id && u.role === 'admin');
  if (!user) return res.status(404).json({ error: 'Admin user not found.' });
  if (req.body.adminSubrole) user.adminSubrole = req.body.adminSubrole;
  if (req.body.status) user.status = req.body.status;
  if (req.body.password) {
    setAdminMemberCredential({ userId: user.id, email: user.email, password: req.body.password });
  }
  store.recordAudit(req.adminUser?.fullName || 'Super Admin', 'UPDATED_ADMIN_USER', user.email, JSON.stringify({ subrole: user.adminSubrole, status: user.status }));
  store.save();
  broadcastEvent('FULL_SYNC', db);
  res.json({ user });
});

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Go & Grab server running on http://0.0.0.0:${PORT}`);
  });
}

if (!process.env.VERCEL) {
  startServer();
}

export default app;
