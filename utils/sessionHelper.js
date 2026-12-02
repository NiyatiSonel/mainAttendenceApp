const db = require('../db');

/**
 * Automatically closes any active sessions (status = 1) whose end_time has passed.
 */
async function autoCloseExpiredSessions() {
  try {
    const now = new Date();

    // 1. Fetch currently active sessions
    const { data: activeSessions, error } = await db
      .from('SESSIONS')
      .select('session_ID, end_time')
      .eq('status', 1);

    if (error) {
      console.error('[AUTO-CLOSE] Error fetching active sessions:', error.message);
      return;
    }

    if (!activeSessions || activeSessions.length === 0) return;

    const expiredIds = [];
    for (const s of activeSessions) {
      if (!s.end_time) continue;
      const endTimeDate = new Date(s.end_time);
      if (!isNaN(endTimeDate.getTime()) && endTimeDate <= now) {
        expiredIds.push(s.session_ID);
      }
    }

    if (expiredIds.length > 0) {
      const { error: updateErr } = await db
        .from('SESSIONS')
        .update({ status: 0 })
        .in('session_ID', expiredIds);

      if (updateErr) {
        console.error('[AUTO-CLOSE] Error updating expired sessions:', updateErr.message);
        return;
      }

      console.log(`[AUTO-CLOSE] Successfully auto-closed expired sessions: ${expiredIds.join(', ')}`);
    }
  } catch (err) {
    console.error('[AUTO-CLOSE] Error auto-closing expired sessions:', err.message);
  }
}

/**
 * Resolves optional deviceId or macAddress from request query, body, or headers.
 * Returns { deviceId: number | null, notFound?: boolean, invalid?: boolean }.
 */
async function resolveDeviceId(req) {
  const rawDeviceId = req.query?.deviceId ?? req.query?.device_id ?? req.body?.deviceId ?? req.body?.device_id ?? req.headers['x-device-id'];
  const rawMac = req.query?.macAddress ?? req.query?.mac_address ?? req.body?.macAddress ?? req.body?.mac_address ?? req.headers['x-mac-address'];

  if (rawDeviceId !== undefined && rawDeviceId !== null && String(rawDeviceId).trim() !== '') {
    const parsedDev = parseInt(String(rawDeviceId).trim(), 10);
    if (isNaN(parsedDev) || parsedDev <= 0) {
      return { deviceId: null, invalid: true };
    }
    return { deviceId: parsedDev };
  }

  if (rawMac && String(rawMac).trim() !== '') {
    const { data: devRow, error } = await db
      .from('DEVICES')
      .select('device_ID')
      .ilike('mac_address', String(rawMac).trim())
      .maybeSingle();

    if (error) throw error;
    if (!devRow) return { deviceId: null, notFound: true };
    return { deviceId: devRow.device_ID };
  }

  return { deviceId: null };
}

/**
 * Fetches live active sessions (status = 1, start_time <= now < end_time),
 * closing any expired sessions found along the way.
 */
async function getLiveSessions(targetDeviceId = null) {
  let query = db
    .from('SESSIONS')
    .select('session_ID, sub_ID, device_ID, start_time, end_time')
    .eq('status', 1)
    .order('session_ID', { ascending: false });

  if (targetDeviceId !== null) {
    query = query.eq('device_ID', targetDeviceId);
  }

  const { data: sessions, error } = await query;
  if (error) throw error;

  const now = new Date();
  const expiredIds = [];
  const liveSessions = [];

  for (const s of (sessions || [])) {
    if (s.end_time && new Date(s.end_time) <= now) {
      expiredIds.push(s.session_ID);
      continue;
    }
    if (!s.start_time || new Date(s.start_time) <= now) {
      liveSessions.push(s);
    }
  }

  if (expiredIds.length > 0) {
    const { error: closeErr } = await db
      .from('SESSIONS')
      .update({ status: 0 })
      .in('session_ID', expiredIds);
    if (closeErr) {
      console.error('[SESSION] Failed closing expired sessions:', closeErr.message);
    }
  }

  return liveSessions;
}

module.exports = { autoCloseExpiredSessions, resolveDeviceId, getLiveSessions };
