const { createClient } = require('@supabase/supabase-js');
const path = require('path');
const dotenv = require('dotenv');

// Load environment variables
dotenv.config({ path: path.join(__dirname, '.env') });

const supabaseUrl = process.env.SUPABASE_URL?.trim();
const supabaseKey = process.env.SUPABASE_SECRET_KEY?.trim();

/**
 * Creates a fallback query builder when Supabase env vars are missing so the
 * server can still boot (e.g., /api/health) and return structured query errors.
 */
function createMissingEnvClient() {
  const missingErr = new Error('Missing SUPABASE_URL or SUPABASE_SECRET_KEY in environment variables');
  const buildChain = () => {
    const result = { data: null, count: null, error: missingErr };
    const chain = {
      then: (resolve, reject) => Promise.resolve(result).then(resolve, reject)
    };
    return new Proxy(chain, {
      get(target, prop) {
        if (prop in target) return target[prop];
        return () => chain;
      }
    });
  };
  return {
    from: () => buildChain()
  };
}

let supabase;
if (!supabaseUrl || !supabaseKey) {
  console.error('[ERROR] Missing SUPABASE_URL or SUPABASE_SECRET_KEY in environment variables!');
  supabase = createMissingEnvClient();
} else {
  supabase = createClient(supabaseUrl, supabaseKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false
    }
  });
}

module.exports = supabase;
