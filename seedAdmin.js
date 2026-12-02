const db = require('./db');
const bcrypt = require('bcryptjs');

const seedAdmin = async () => {
  const { data: existing, error: selectErr } = await db
    .from('ADMIN')
    .select('admin_ID, email')
    .limit(1)
    .maybeSingle();

  if (selectErr) {
    throw new Error(`Failed to check existing admins: ${selectErr.message}`);
  }

  if (!existing) {
    const email = 'admin@attendance.com';
    const rawPass = 'Niyati@12345';
    const hash = bcrypt.hashSync(rawPass, 10);

    const { error: insertErr } = await db
      .from('ADMIN')
      .insert({
        name: 'System Administrator',
        email,
        pass_hash: hash
      });

    if (insertErr) {
      throw new Error(`Failed to seed admin account: ${insertErr.message}`);
    }

    console.log('Admin account created with pass_hash.');
  } else {
    console.log('Admin already exists.');
  }
};

if (require.main === module) {
  seedAdmin().catch((err) => {
    console.error('Seed admin error:', err.message);
    process.exit(1);
  });
}

module.exports = seedAdmin;