const db = require('../db');

/**
 * Parses a strictly positive integer from string/number input.
 * Returns null if the value is missing, non-numeric, or <= 0.
 */
function parsePositiveInt(val) {
  if (val === undefined || val === null) return null;
  const trimmed = String(val).trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const num = parseInt(trimmed, 10);
  return num > 0 ? num : null;
}

/**
 * Inserts a row into a Supabase table, automatically recovering if the
 * PostgreSQL primary-key sequence is desynchronized (23505 on *_pkey).
 */
async function insertWithSeqRecovery(tableName, pkColumn, payload, maxAttempts = 3) {
  const { data, error } = await db
    .from(tableName)
    .insert(payload)
    .select()
    .single();

  const isPkCollision =
    error &&
    error.code === '23505' &&
    (error.message?.includes(`${tableName}_pkey`) || error.message?.includes('_pkey'));

  if (!isPkCollision) {
    return { data, error };
  }

  console.warn(`[DB] Sequence collision (${tableName}_pkey). Recovering next ${pkColumn}...`);

  let lastError = error;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const { data: maxRow, error: maxErr } = await db
      .from(tableName)
      .select(pkColumn)
      .order(pkColumn, { ascending: false })
      .limit(1)
      .maybeSingle();

    if (maxErr) {
      return { data: null, error: maxErr };
    }

    const nextId = (maxRow?.[pkColumn] || 0) + 1 + attempt;
    const retry = await db
      .from(tableName)
      .insert({ [pkColumn]: nextId, ...payload })
      .select()
      .single();

    if (!retry.error) {
      return { data: retry.data, error: null };
    }

    lastError = retry.error;
    if (retry.error.code !== '23505') {
      break;
    }
  }

  return { data: null, error: lastError };
}

module.exports = {
  parsePositiveInt,
  insertWithSeqRecovery
};
