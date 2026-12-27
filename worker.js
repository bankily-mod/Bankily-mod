const DAY_MS = 24 * 60 * 60 * 1000;
const LICENSE_DAYS = 30;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, PATCH, PUT, OPTIONS",
      "access-control-allow-headers": "Content-Type, Authorization"
    }
  });
}

function iso(ms) {
  return ms == null ? null : new Date(ms).toISOString();
}

function validDeviceId(value) {
  return typeof value === "string" &&
    value.length >= 8 &&
    value.length <= 128 &&
    /^[A-Za-z0-9._:-]+$/.test(value);
}

function validLicenseKey(value) {
  return typeof value === "string" && /^\d{16}$/.test(value);
}

async function sha256Hex(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function licenseHash(key, env) {
  if (!env.LICENSE_PEPPER || env.LICENSE_PEPPER.length < 32) {
    throw new Error("LICENSE_PEPPER is not configured correctly");
  }
  return sha256Hex(`${env.LICENSE_PEPPER}:${key}`);
}

function randomLicenseKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return [...bytes].map(b => String(b % 10)).join("");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function isAllowedAppHash(appHash, env) {
  const raw = env.ALLOWED_APP_HASHES;
  if (!raw || !raw.trim()) return true;
  if (typeof appHash !== "string" || !/^[0-9a-fA-F]{16}$/.test(appHash)) {
    return false;
  }
  const normalized = appHash.toLowerCase();
  const allowed = raw.split(",").map(s => s.trim().toLowerCase()).filter(Boolean);
  return allowed.some(expected => safeEqual(normalized, expected));
}

function isAdmin(request, env) {
  const expected = env.ADMIN_TOKEN;
  const header = request.headers.get("authorization") || "";
  if (!expected || expected.length < 32) return false;
  if (!header.startsWith("Bearer ")) return false;
  return safeEqual(header.slice(7), expected);
}

async function readJson(request) {
  const type = request.headers.get("content-type") || "";
  if (!type.includes("application/json")) {
    throw new Error("Content-Type must be application/json");
  }
  const length = Number(request.headers.get("content-length") || 0);
  if (length > 16_384) throw new Error("Request body too large");
  return await request.json();
}

async function getLicense(db, keyHash) {
  return await db.prepare(`
    SELECT id, device_id, created_at, activated_at, expires_at, status, label
    FROM licenses
    WHERE key_hash = ?
    LIMIT 1
  `).bind(keyHash).first();
}

async function activate(request, env) {
  const body = await readJson(request);
  const key = body.key;
  const deviceId = body.device_id;

  if (!isAllowedAppHash(body.app_hash, env)) {
    return json({ ok: false, code: "APP_TAMPERED", message: "تم اكتشاف تعديل غير مصرح به في التطبيق." }, 403);
  }
  if (!validLicenseKey(key)) {
    return json({ ok: false, code: "INVALID_KEY_FORMAT", message: "مفتاح التفعيل يجب أن يتكون من 16 رقماً." }, 400);
  }
  if (!validDeviceId(deviceId)) {
    return json({ ok: false, code: "INVALID_DEVICE_ID", message: "معرّف الجهاز غير صالح." }, 400);
  }

  const hash = await licenseHash(key, env);
  let license = await getLicense(env.DB, hash);

  if (!license) {
    return json({ ok: false, code: "LICENSE_NOT_FOUND", message: "مفتاح التفعيل غير صحيح." }, 404);
  }
  if (license.status !== "active") {
    return json({ ok: false, code: "LICENSE_BLOCKED", message: "هذا المفتاح موقوف أو ملغى." }, 403);
  }

  const now = Date.now();

  if (license.device_id && license.device_id !== deviceId) {
    return json({ ok: false, code: "DEVICE_MISMATCH", message: "هذا المفتاح مرتبط بجهاز آخر." }, 403);
  }

  if (!license.device_id) {
    const expiresAt = now + LICENSE_DAYS * DAY_MS;
    await env.DB.prepare(`
      UPDATE licenses
      SET device_id = ?, activated_at = ?, expires_at = ?, updated_at = ?
      WHERE id = ? AND device_id IS NULL AND status = 'active'
    `).bind(deviceId, now, expiresAt, now, license.id).run();

    license = await env.DB.prepare(`
      SELECT id, device_id, created_at, activated_at, expires_at, status, label
      FROM licenses WHERE id = ? LIMIT 1
    `).bind(license.id).first();

    if (!license || license.device_id !== deviceId) {
      return json({ ok: false, code: "DEVICE_MISMATCH", message: "تم تفعيل المفتاح على جهاز آخر." }, 403);
    }
  }

  if (license.expires_at && now >= license.expires_at) {
    return json({
      ok: false,
      code: "LICENSE_EXPIRED",
      message: "انتهت صلاحية هذا المفتاح.",
      expires_at: iso(license.expires_at)
    }, 403);
  }

  await env.DB.prepare(
    "UPDATE licenses SET last_seen_at = ?, updated_at = ? WHERE id = ?"
  ).bind(now, now, license.id).run();

  return json({
    ok: true,
    code: "ACTIVATED",
    message: "تم التفعيل بنجاح.",
    license: {
      status: license.status,
      device_id: license.device_id,
      created_at: iso(license.created_at),
      activated_at: iso(license.activated_at),
      expires_at: iso(license.expires_at),
      days_remaining: Math.max(0, Math.ceil((license.expires_at - now) / DAY_MS))
    }
  });
}

async function verify(request, env) {
  const body = await readJson(request);
  const key = body.key;
  const deviceId = body.device_id;

  if (!isAllowedAppHash(body.app_hash, env)) {
    return json({ ok: false, code: "APP_TAMPERED", message: "تم اكتشاف تعديل غير مصرح به في التطبيق." }, 403);
  }
  if (!validLicenseKey(key) || !validDeviceId(deviceId)) {
    return json({ ok: false, code: "INVALID_REQUEST", message: "بيانات التحقق غير صالحة." }, 400);
  }

  const hash = await licenseHash(key, env);
  const license = await getLicense(env.DB, hash);

  if (!license) {
    return json({ ok: false, code: "LICENSE_NOT_FOUND", message: "المفتاح غير موجود." }, 404);
  }
  if (license.status !== "active") {
    return json({ ok: false, code: "LICENSE_BLOCKED", message: "الترخيص موقوف." }, 403);
  }
  if (!license.device_id || license.device_id !== deviceId) {
    return json({ ok: false, code: "DEVICE_MISMATCH", message: "الجهاز غير مرتبط بهذا المفتاح." }, 403);
  }

  const now = Date.now();
  if (!license.expires_at || now >= license.expires_at) {
    return json({
      ok: false,
      code: "LICENSE_EXPIRED",
      message: "انتهت صلاحية الترخيص.",
      expires_at: iso(license.expires_at)
    }, 403);
  }

  await env.DB.prepare(
    "UPDATE licenses SET last_seen_at = ?, updated_at = ? WHERE id = ?"
  ).bind(now, now, license.id).run();

  return json({
    ok: true,
    code: "LICENSE_VALID",
    license: {
      status: license.status,
      created_at: iso(license.created_at),
      activated_at: iso(license.activated_at),
      expires_at: iso(license.expires_at),
      days_remaining: Math.max(0, Math.ceil((license.expires_at - now) / DAY_MS))
    }
  });
}

async function getUpdates(request, env) {
  const url = new URL(request.url);
  const current = Number(url.searchParams.get("version") || 0);

  if (!Number.isSafeInteger(current) || current < 0) {
    return json({ ok: false, code: "INVALID_VERSION" }, 400);
  }

  const settings = await env.DB.prepare(`
    SELECT latest_version, minimum_version, version_name, download_url,
           force_update, update_message, updated_at
    FROM app_updates WHERE id = 1
  `).first();

  if (!settings) {
    return json({ ok: false, code: "UPDATE_CONFIG_MISSING", message: "لم يتم إعداد معلومات التحديث بعد." }, 503);
  }

  const available = current < settings.latest_version;
  const required = current < settings.minimum_version ||
    (settings.force_update === 1 && available);

  return json({
    ok: true,
    current_version: current,
    latest_version: settings.latest_version,
    minimum_version: settings.minimum_version,
    version_name: settings.version_name,
    update_available: available,
    update_required: required,
    download_url: settings.download_url,
    message: settings.update_message,
    updated_at: iso(settings.updated_at)
  });
}

async function adminCreateLicense(request, env) {
  const body = await readJson(request);
  const count = Number(body.count ?? 1);
  const label = typeof body.label === "string" ? body.label.slice(0, 100) : null;

  if (!Number.isInteger(count) || count < 1 || count > 50) {
    return json({ ok: false, code: "INVALID_COUNT", message: "count يجب أن يكون من 1 إلى 50." }, 400);
  }

  const createdAt = Date.now();
  const created = [];

  for (let i = 0; i < count; i++) {
    let inserted = false;
    for (let attempt = 0; attempt < 5 && !inserted; attempt++) {
      const key = randomLicenseKey();
      const hash = await licenseHash(key, env);
      const result = await env.DB.prepare(`
        INSERT OR IGNORE INTO licenses
          (key_hash, created_at, status, label, updated_at)
        VALUES (?, ?, 'active', ?, ?)
      `).bind(hash, createdAt, label, createdAt).run();

      if (result.meta?.changes === 1) {
        created.push(key);
        inserted = true;
      }
    }
    if (!inserted) {
      return json({ ok: false, code: "KEY_GENERATION_FAILED", message: "تعذر إنشاء مفتاح فريد. أعد المحاولة." }, 500);
    }
  }

  return json({
    ok: true,
    created: created.length,
    note: "احفظ المفاتيح الآن؛ لن يتم عرضها مرة أخرى.",
    keys: created
  }, 201);
}

async function adminListLicenses(env) {
  const result = await env.DB.prepare(`
    SELECT id, device_id, created_at, activated_at, expires_at, status,
           label, last_seen_at, updated_at
    FROM licenses
    ORDER BY created_at DESC
    LIMIT 200
  `).all();

  return json({
    ok: true,
    licenses: (result.results || []).map(row => ({
      ...row,
      created_at: iso(row.created_at),
      activated_at: iso(row.activated_at),
      expires_at: iso(row.expires_at),
      last_seen_at: iso(row.last_seen_at),
      updated_at: iso(row.updated_at)
    }))
  });
}

async function adminLicenseAction(request, env, id, action) {
  const license = await env.DB.prepare(
    "SELECT id FROM licenses WHERE id = ?"
  ).bind(id).first();

  if (!license) return json({ ok: false, code: "NOT_FOUND" }, 404);

  const now = Date.now();

  if (action === "block") {
    await env.DB.prepare(
      "UPDATE licenses SET status = 'blocked', updated_at = ? WHERE id = ?"
    ).bind(now, id).run();
  } else if (action === "enable") {
    await env.DB.prepare(
      "UPDATE licenses SET status = 'active', updated_at = ? WHERE id = ?"
    ).bind(now, id).run();
  } else if (action === "unbind") {
    await env.DB.prepare(`
      UPDATE licenses
      SET device_id = NULL, activated_at = NULL, expires_at = NULL,
          last_seen_at = NULL, updated_at = ?
      WHERE id = ?
    `).bind(now, id).run();
  } else if (action === "revoke") {
    await env.DB.prepare(
      "UPDATE licenses SET status = 'revoked', updated_at = ? WHERE id = ?"
    ).bind(now, id).run();
  } else {
    return json({ ok: false, code: "UNKNOWN_ACTION" }, 404);
  }

  return json({ ok: true, message: "تم تنفيذ العملية." });
}

async function adminSetUpdates(request, env) {
  const body = await readJson(request);
  const latest = Number(body.latest_version);
  const minimum = Number(body.minimum_version);
  const versionName = String(body.version_name || "").slice(0, 30);
  const downloadUrl = String(body.download_url || "");
  const force = body.force_update === true;
  const message = String(body.update_message || "").slice(0, 300);

  if (!Number.isSafeInteger(latest) || latest < 1 ||
      !Number.isSafeInteger(minimum) || minimum < 1 || minimum > latest) {
    return json({ ok: false, code: "INVALID_VERSION_CONFIG" }, 400);
  }
  if (downloadUrl && !/^https:\/\/(github\.com|objects\.githubusercontent\.com|githubusercontent\.com)\//i.test(downloadUrl)) {
    return json({ ok: false, code: "INVALID_DOWNLOAD_URL", message: "رابط التنزيل يجب أن يكون HTTPS ومن GitHub." }, 400);
  }

  const now = Date.now();
  await env.DB.prepare(`
    INSERT INTO app_updates
      (id, latest_version, minimum_version, version_name, download_url,
       force_update, update_message, updated_at)
    VALUES (1, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      latest_version = excluded.latest_version,
      minimum_version = excluded.minimum_version,
      version_name = excluded.version_name,
      download_url = excluded.download_url,
      force_update = excluded.force_update,
      update_message = excluded.update_message,
      updated_at = excluded.updated_at
  `).bind(latest, minimum, versionName, downloadUrl, force ? 1 : 0, message, now).run();

  return json({ ok: true, message: "تم تحديث إعدادات الإصدار." });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, PATCH, PUT, OPTIONS",
          "access-control-allow-headers": "Content-Type, Authorization",
          "access-control-max-age": "86400"
        }
      });
    }

    try {
      if (!env.DB) return json({ ok: false, code: "DATABASE_BINDING_MISSING" }, 500);

      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, "") || "/";

      if (request.method === "GET" && path === "/") {
        return json({ ok: true, service: "App License API", version: "1.0.0" });
      }
      if (request.method === "GET" && path === "/health") {
        await env.DB.prepare("SELECT 1 AS ok").first();
        return json({ ok: true, database: "connected" });
      }
      if (request.method === "POST" && path === "/v1/activate") {
        return await activate(request, env);
      }
      if (request.method === "POST" && path === "/v1/verify") {
        return await verify(request, env);
      }
      if (request.method === "GET" && path === "/v1/updates") {
        return await getUpdates(request, env);
      }

      if (path.startsWith("/admin/")) {
        if (!isAdmin(request, env)) {
          return json({ ok: false, code: "UNAUTHORIZED", message: "غير مصرح." }, 401);
        }

        if (request.method === "POST" && path === "/admin/licenses") {
          return await adminCreateLicense(request, env);
        }
        if (request.method === "GET" && path === "/admin/licenses") {
          return await adminListLicenses(env);
        }
        if (request.method === "PUT" && path === "/admin/updates") {
          return await adminSetUpdates(request, env);
        }

        const match = path.match(/^\/admin\/licenses\/(\d+)\/(block|enable|unbind|revoke)$/);
        if (request.method === "PATCH" && match) {
          return await adminLicenseAction(request, env, Number(match[1]), match[2]);
        }
      }

      return json({ ok: false, code: "NOT_FOUND" }, 404);
    } catch (error) {
      return json({
        ok: false,
        code: "INTERNAL_ERROR",
        message: "حدث خطأ داخلي. تحقق من إعدادات الخادم."
      }, 500);
    }
  }
};
